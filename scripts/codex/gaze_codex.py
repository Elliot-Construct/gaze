# /// script
# requires-python = ">=3.11"
# dependencies = ["PyJWT[crypto]>=2.13,<3"]
# ///
"""Run local Codex sessions through Gaze with user-authorized ChatGPT plan usage."""

import argparse
import fcntl
import hashlib
import json
import os
import re
import secrets
import selectors
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from contextlib import contextmanager
from pathlib import Path

import chatgpt_oauth as oauth

MAX_WORKERS = 32


class AccountUnavailable(oauth.SignInError):
    """A missing, revoked or disabled grant that should stop this session."""


def private_dir(path):
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if (
        path.is_symlink()
        or path.stat().st_uid != os.getuid()
        or path.stat().st_mode & 0o077
    ):
        raise oauth.SignInError("Gaze Codex state directories must be owner-only.")
    return path


def read_record(path):
    try:
        with path.open(encoding="utf-8") as stream:
            return json.load(stream)
    except FileNotFoundError:
        return None
    except ValueError:
        raise oauth.SignInError("A Gaze Codex state file is invalid.") from None


def write_record(path, record):
    with tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, delete=False
    ) as stream:
        temporary = Path(stream.name)
        try:
            json.dump(record, stream, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
            temporary.replace(path)
        finally:
            temporary.unlink(missing_ok=True)


@contextmanager
def lock(path, *, blocking=True):
    flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW
    with os.fdopen(os.open(path, flags, 0o600), "rb") as stream:
        fcntl.flock(stream, fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
        yield


@contextmanager
def lease(path, message):
    with lease_handle(path) as stream:
        try:
            fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise oauth.SignInError(message) from None
        yield


def lease_handle(path):
    return os.fdopen(os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600), "rb")


class State:
    def __init__(self, path):
        self.path = private_dir(path)
        self.accounts = private_dir(path / "accounts")
        self.sessions = private_dir(path / "sessions")

    def account_path(self, label):
        return private_dir(self.accounts / label)

    def host_id(self):
        path = self.path / "host.json"
        with lock(self.path / "host.lock"):
            stored = read_record(path)
            if stored is None:
                stored = {"id": f"urn:uuid:{uuid.uuid4()}"}
                write_record(path, stored)
            return stored["id"]

    def login(self, label, workers):
        account = self.account_path(label)
        profile_path = account / "profile.json"
        with lock(account / "profile.lock"):
            previous = read_record(profile_path)
            if previous and workers is not None and workers != previous["workers"]:
                raise oauth.SignInError(
                    "Set worker capacity when first registering this account label."
                )
            print(
                f"Continue with ChatGPT to authorise account {label}.", file=sys.stderr
            )
            profile = oauth.authorize(self.host_id(), previous)
            profile["workers"] = previous["workers"] if previous else (workers or 2)
            write_record(profile_path, profile)
        if accepted(profile):
            print(f"ChatGPT plan enabled for {label}. Usage and limits: {oauth.USAGE}")
        else:
            print(
                f"Signed in as {label}. Enable ChatGPT plan usage to start inference."
            )

    def logout(self, label):
        account = self.account_path(label)
        path = account / "profile.json"
        remote = True
        with lock(account / "profile.lock"):
            profile = required_record(path, "Unknown account label.")
            if profile.get("refresh_token"):
                try:
                    oauth.revoke(profile)
                except oauth.SignInError:
                    remote = False
            write_record(path, without_tokens(profile))
        print(f"Signed out of {label}.")
        if not remote:
            print(
                f"Remote revocation could not be confirmed. Disconnect Gaze at {oauth.USAGE}."
            )

    def access(self, label):
        account = self.account_path(label)
        path = account / "profile.json"
        with lock(account / "profile.lock"):
            profile = required_record(path, "Unknown account label.")
            if not accepted(profile):
                raise AccountUnavailable(
                    f"Continue with ChatGPT for {label} to enable plan usage."
                )
            if profile["expires_at"] <= time.time() + 90:
                try:
                    updated = oauth.refresh(profile)
                except oauth.EndpointError as error:
                    if error.code in oauth.UNUSABLE_REFRESH:
                        write_record(path, without_tokens(profile))
                        raise AccountUnavailable(
                            f"Sign in again to renew account {label}."
                        ) from None
                    raise
                profile = {**without_tokens(profile, retain_hint=True), **updated}
                write_record(path, profile)
                if not accepted(profile):
                    raise AccountUnavailable(
                        f"ChatGPT plan usage is disabled for {label}."
                    )
            return {key: profile[key] for key in ("access_token", "expires_at")}

    def select_account(self, labels):
        labels = sorted(set(labels))
        if len(labels) == 1:
            return labels[0]
        profiles = [
            required_record(
                self.account_path(label) / "profile.json", f"Unknown account {label}."
            )
            for label in labels
        ]
        if len({profile["subject"] for profile in profiles}) != 1:
            raise oauth.SignInError(
                "A worker pool must belong to one verified ChatGPT identity."
            )
        if len({profile["client_id"] for profile in profiles}) != len(profiles):
            raise oauth.SignInError("Choose a single label per ChatGPT registration.")
        if not all(accepted(profile) for profile in profiles):
            raise oauth.SignInError(
                "Enable ChatGPT plan usage for every selected account."
            )
        pool = hashlib.sha256(",".join(labels).encode("ascii")).hexdigest()
        path = self.path / "routing.json"
        with lock(self.path / "routing.lock"):
            offsets = read_record(path) or {}
            index = offsets.get(pool, 0) % len(labels)
            offsets[pool] = (index + 1) % len(labels)
            write_record(path, offsets)
        return labels[index]

    def new_session(self, label, cwd):
        profile = required_record(
            self.account_path(label) / "profile.json", "Unknown account label."
        )
        if not accepted(profile):
            raise AccountUnavailable(f"ChatGPT plan usage is disabled for {label}.")
        session = str(uuid.uuid4())
        path = private_dir(self.sessions / session)
        write_record(
            path / "session.json",
            {
                "account": label,
                "client_id": profile["client_id"],
                "cwd": str(cwd),
            },
        )
        return session

    def profile_for_session(self, session):
        account = self.account_path(session["account"])
        profile = required_record(
            account / "profile.json", "This session's account is unavailable."
        )
        if profile["client_id"] != session["client_id"]:
            raise oauth.SignInError(
                "This session's original ChatGPT registration is unavailable."
            )
        return account, profile

    @contextmanager
    def worker(self, account, capacity):
        # Rotate the starting index so separate launches spread across the slots.
        start = secrets.randbelow(capacity)
        for offset in range(capacity):
            slot = (start + offset) % capacity
            with lease_handle(account / f"worker-{slot}.lock") as stream:
                try:
                    fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    continue
                yield slot + 1
                return
        raise oauth.SignInError(
            "All workers for this ChatGPT account are busy. Try again when a session exits."
        )


def required_record(path, message):
    record = read_record(path)
    if not isinstance(record, dict):
        raise oauth.SignInError(message)
    return record


def accepted(profile):
    return bool(
        profile.get("access_token")
        and oauth.PLAN_SCOPE in profile.get("scope", "").split()
    )


def without_tokens(profile, *, retain_hint=False):
    keys = ["client_id", "subject", "email", "workers"]
    if retain_hint and "id_token" in profile:
        keys.append("id_token")
    return {key: profile[key] for key in keys}


def wait_for_proxy(proxy):
    with selectors.DefaultSelector() as selector:
        selector.register(proxy.stdout, selectors.EVENT_READ)
        if not selector.select(timeout=120):
            raise oauth.SignInError("Gaze did not start within 120 seconds.")
    address = proxy.stdout.readline().strip()
    if (
        not re.fullmatch(r"127\.0\.0\.1:[1-9][0-9]{0,4}", address)
        or proxy.poll() is not None
    ):
        raise oauth.SignInError("Could not start the isolated Gaze proxy.")
    return address


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def codex_command(args, address, codex_home):
    provider = "model_providers.gaze_plan."
    config = {
        "model_provider": "gaze_plan",
        "model": args.model,
        provider + "name": "Gaze ChatGPT plan",
        provider + "base_url": f"http://{address}/v1",
        provider + "env_key": "GAZE_PLAN_LOCAL_CAPABILITY",
        provider + "wire_api": "responses",
        provider + "requires_openai_auth": False,
        provider + "supports_websockets": False,
        provider + "request_max_retries": 0,
        provider + "stream_max_retries": 0,
        "shell_environment_policy.exclude": ["GAZE_PLAN_*"],
        "features.tool_search": False,
    }
    argv = ["codex"]
    for key, value in config.items():
        argv.extend(("-c", f"{key}={json.dumps(value)}"))
    if args.command == "exec":
        argv.append("exec")
    if args.resume:
        if not (codex_home / "sessions").is_dir():
            raise oauth.SignInError(
                "No saved Codex conversation exists in this session."
            )
        argv.extend(("resume", "--last"))
    if args.command == "exec":
        argv.extend(("--", args.prompt))
    return argv


def renew_access(state, account, token_path, current, stopped):
    while not stopped.wait(15):
        try:
            latest = state.access(account)
        except AccountUnavailable:
            token_path.unlink(missing_ok=True)
            return
        except (OSError, oauth.SignInError):
            # Recover a transient refresh failure until the published token expires.
            # The proxy checks the expiry for every request.
            if time.time() >= current["expires_at"]:
                token_path.unlink(missing_ok=True)
            continue
        if latest != current:
            write_record(token_path, latest)
            current = latest


def run_session(state, args):
    path = private_dir(state.sessions / args.session)
    session = required_record(path / "session.json", "Unknown session ID.")
    account, profile = state.profile_for_session(session)
    with (
        lease(path / "running.lock", "This session is already running."),
        state.worker(account, profile["workers"]) as worker,
    ):
        codex_home = private_dir(path / "codex")
        current = state.access(session["account"])
        with tempfile.TemporaryDirectory(prefix="run-", dir=path) as run_dir:
            token_path = Path(run_dir) / "access.json"
            write_record(token_path, current)
            capability = secrets.token_hex(32)
            proxy_env = {
                **os.environ,
                "GAZE_PLAN_LOCAL_CAPABILITY": capability,
                "GAZE_PLAN_TOKEN_PATH": str(token_path),
            }
            with subprocess.Popen(
                [
                    "gaze",
                    "proxy",
                    "serve",
                    "--_chatgpt-plan",
                    "--bind",
                    "127.0.0.1:0",
                    "--policy",
                    str(args.policy),
                ],
                env=proxy_env,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
                text=True,
            ) as proxy:
                stopped = threading.Event()
                renewal = None
                try:
                    address = wait_for_proxy(proxy)
                    argv = codex_command(args, address, codex_home)
                    child_env = {
                        key: value
                        for key, value in os.environ.items()
                        if not key.startswith(("OPENAI_", "CHATGPT_", "GAZE_PLAN_"))
                        and key
                        not in (
                            "CODEX_AUTH_TOKEN",
                            "CODEX_API_KEY",
                            "CODEX_INTERNAL_ORIGINATOR_OVERRIDE",
                        )
                    }
                    child_env.update(
                        {
                            "CODEX_HOME": str(codex_home),
                            "CODEX_INTERNAL_ORIGINATOR_OVERRIDE": "gaze",
                            "GAZE_PLAN_LOCAL_CAPABILITY": capability,
                            "NO_PROXY": "127.0.0.1,localhost",
                            "no_proxy": "127.0.0.1,localhost",
                        }
                    )
                    renewal = threading.Thread(
                        target=renew_access,
                        args=(state, session["account"], token_path, current, stopped),
                        daemon=True,
                    )
                    renewal.start()
                    print(
                        f"Session {args.session} · ChatGPT account {session['account']} · worker {worker}",
                        file=sys.stderr,
                    )
                    with subprocess.Popen(
                        argv, cwd=session["cwd"], env=child_env
                    ) as codex:
                        try:
                            return codex.wait()
                        finally:
                            stop(codex)
                finally:
                    stopped.set()
                    stop(proxy)
                    if renewal is not None:
                        renewal.join()


def account_label(value):
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,39}", value):
        raise argparse.ArgumentTypeError(
            "use 1–40 lowercase letters, digits or hyphens"
        )
    return value


def worker_count(value):
    count = int(value)
    if not 1 <= count <= MAX_WORKERS:
        raise argparse.ArgumentTypeError(
            f"use a worker count from 1 through {MAX_WORKERS}"
        )
    return count


def session_id(value):
    try:
        parsed = uuid.UUID(value)
    except ValueError:
        raise argparse.ArgumentTypeError("use the UUID printed by new") from None
    if str(parsed) != value or parsed.version != 4:
        raise argparse.ArgumentTypeError("use the UUID printed by new")
    return value


def cli():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    login = commands.add_parser(
        "login", help="Continue with ChatGPT or renew a saved account"
    )
    login.add_argument("account", type=account_label)
    login.add_argument("--workers", type=worker_count)
    logout = commands.add_parser("logout", help="Revoke an account's renewable session")
    logout.add_argument("account", type=account_label)
    commands.add_parser("accounts", help="List local account labels and plan access")
    models = commands.add_parser(
        "models", help="List models available to a saved account"
    )
    models.add_argument("account", type=account_label)
    new = commands.add_parser(
        "new", help="Create a session pinned to one ChatGPT account"
    )
    new.add_argument(
        "--account",
        required=True,
        type=account_label,
        action="append",
        help="Select the session account. Repeat for round-robin scheduling within one verified identity.",
    )
    new.add_argument("--cwd", type=Path, default=Path.cwd())
    for command in ("run", "exec"):
        run = commands.add_parser(
            command, help="Start Codex on a worker for the session's account"
        )
        run.add_argument("session", type=session_id)
        run.add_argument("--resume", action="store_true")
        run.add_argument("--policy", type=Path, required=True)
        run.add_argument("--model", required=True)
        if command == "exec":
            run.add_argument("prompt")
    return parser.parse_args()


def main():
    args = cli()
    state_dir = Path(
        os.environ.get("XDG_CONFIG_HOME") or (Path.home() / ".config")
    ).resolve()
    state = State(state_dir / "gaze-codex")
    if args.command == "login":
        state.login(args.account, args.workers)
    elif args.command == "logout":
        state.logout(args.account)
    elif args.command == "accounts":
        for account in sorted(state.accounts.iterdir()):
            if account.is_dir():
                profile = read_record(account / "profile.json")
                if profile:
                    status = (
                        "plan enabled"
                        if accepted(profile)
                        else "sign-in or consent required"
                    )
                    print(
                        f"{account.name}\t{status}\t{profile['workers']} worker slots"
                    )
    elif args.command == "models":
        grant = state.access(args.account)
        catalog = oauth.request(
            f"{oauth.RESOURCE}/models", bearer=grant["access_token"]
        )
        for model in catalog.get("models", []):
            if isinstance(model, dict) and model.get("visibility") == "list":
                slug = model.get("slug")
                if isinstance(slug, str) and re.fullmatch(r"[a-zA-Z0-9._-]+", slug):
                    print(slug)
    elif args.command == "new":
        cwd = args.cwd.resolve(strict=True)
        if not cwd.is_dir():
            raise oauth.SignInError(
                "The session working directory must be a directory."
            )
        print(state.new_session(state.select_account(args.account), cwd))
    else:
        return run_session(state, args)
    return 0


if __name__ == "__main__":

    def terminate(_signal, _frame):
        raise KeyboardInterrupt

    signal.signal(signal.SIGTERM, terminate)
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
    except (OSError, oauth.SignInError) as error:
        print(f"gaze-codex: {error}", file=sys.stderr)
        sys.exit(1)
