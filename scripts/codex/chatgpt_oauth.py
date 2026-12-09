"""Sign in with ChatGPT for a local open-source client."""

import base64
import hashlib
import hmac
import json
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, HTTPServer

import jwt

ISSUER = "https://auth.openai.com"
RESOURCE = "https://api.openai.com/v1"
AUTHORIZE = f"{ISSUER}/api/accounts/authorize"
TOKEN = f"{ISSUER}/api/accounts/oauth/token"
DISCOVERY = f"{ISSUER}/.well-known/openid-configuration"
USAGE = "https://chatgpt.com/settings/usage"
DYNAMIC = "dynamic_agent_client"
PLAN_SCOPE = "chatgpt.tokens.use.direct"
SCOPES = f"openid profile email offline_access resource.invoke {PLAN_SCOPE}"
UNUSABLE_REFRESH = {
    "invalid_grant",
    "invalid_refresh_token",
    "token_expired",
    "refresh_token_expired",
    "refresh_token_invalidated",
    "refresh_token_reused",
}


class SignInError(Exception):
    """A CLI-safe error containing no credentials."""


class EndpointError(SignInError):
    def __init__(self, status, code):
        self.status = status
        self.code = code
        super().__init__(
            f"OpenAI returned HTTP {status}. Manage ChatGPT plan use at {USAGE}."
        )


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())


def request(endpoint, *, form=None, bearer=None, empty=False):
    data = urllib.parse.urlencode(form).encode() if form is not None else None
    req = urllib.request.Request(endpoint, data=data, headers={"User-Agent": "gaze"})
    if bearer is not None:
        req.add_header("Authorization", f"Bearer {bearer}")
    try:
        with HTTP.open(req, timeout=15) as response:
            if empty:
                return {}
            return json_body(response.read(2 * 1024 * 1024 + 1))
    except urllib.error.HTTPError as error:
        with error:
            try:
                payload = json_body(error.read(8192))
            except (SignInError, OSError):
                payload = {}
        code = payload.get("error")
        if isinstance(code, dict):
            code = code.get("code")
        raise EndpointError(
            error.code, code if isinstance(code, str) else None
        ) from None
    except (OSError, urllib.error.URLError):
        raise SignInError("Could not reach the OpenAI endpoint.") from None


def json_body(body):
    try:
        parsed = json.loads(body)
    except (ValueError, UnicodeError):
        parsed = None
    if not isinstance(parsed, dict) or len(body) > 2 * 1024 * 1024:
        raise SignInError("OpenAI returned an invalid response.")
    return parsed


def endpoint_from_discovery(field):
    discovery = request(DISCOVERY)
    endpoint = discovery.get(field)
    if discovery.get("issuer") != ISSUER or not isinstance(endpoint, str):
        raise SignInError("Invalid OpenAI issuer metadata.")
    parts = urllib.parse.urlsplit(endpoint)
    if parts.scheme != "https" or parts.netloc != "auth.openai.com" or parts.fragment:
        raise SignInError("Invalid OpenAI issuer endpoint.")
    return endpoint


def verify_identity(id_token, client_id, nonce):
    if not isinstance(id_token, str):
        raise SignInError("OpenAI did not return an ID token.")
    jwks = request(endpoint_from_discovery("jwks_uri"))
    try:
        header = jwt.get_unverified_header(id_token)
        candidates = [
            key
            for key in jwks["keys"]
            if header.get("kid")
            and key.get("kid") == header["kid"]
            and key.get("kty") == "RSA"
        ]
        if len(candidates) != 1:
            raise ValueError
        identity = jwt.decode(
            id_token,
            jwt.PyJWK.from_dict(candidates[0], algorithm="RS256").key,
            algorithms=["RS256"],
            audience=client_id,
            issuer=ISSUER,
            options={"require": ["exp", "iss", "aud", "sub", "nonce"]},
        )
        audiences = identity["aud"]
        if (
            isinstance(audiences, list)
            and len(audiences) != 1
            and identity.get("azp") != client_id
        ):
            raise ValueError
        if identity.get("azp", client_id) != client_id:
            raise ValueError
        if not isinstance(identity["nonce"], str) or not hmac.compare_digest(
            identity["nonce"].encode(), nonce.encode()
        ):
            raise ValueError
        if not identity["sub"]:
            raise ValueError
        return identity
    except (jwt.PyJWTError, TypeError, ValueError, KeyError):
        raise SignInError("OpenAI account identity could not be verified.") from None


def authorization_url(
    host_id, client_id, redirect_uri, state, nonce, verifier, previous
):
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
    params = {
        "client_id": client_id,
        "ext_agent_host_id": host_id,
        "response_type": "code",
        "redirect_uri": redirect_uri,
        "scope": SCOPES,
        "resource": RESOURCE,
        "state": state,
        "nonce": nonce,
        "code_challenge_method": "S256",
        "code_challenge": challenge.rstrip(b"=").decode("ascii"),
    }
    if previous is None:
        params["agent_name_hint"] = "gaze"
    else:
        if previous.get("id_token"):
            params["id_token_hint"] = previous["id_token"]
        if previous.get("email"):
            params["login_hint"] = previous["email"]
    return f"{AUTHORIZE}?{urllib.parse.urlencode(params)}"


def callback_parameters(path, state, existing_client):
    parts = urllib.parse.urlsplit(path)
    if parts.path != "/auth/callback" or parts.netloc or parts.scheme:
        return None
    params = urllib.parse.parse_qs(
        parts.query, keep_blank_values=True, max_num_fields=20
    )
    if any(len(values) != 1 for values in params.values()):
        return None
    received = params.get("state", [""])[0]
    if not hmac.compare_digest(received.encode(), state.encode()):
        return None
    if "error" in params:
        raise SignInError("ChatGPT sign-in was declined or could not be completed.")
    client_id = params.get("client_id", [existing_client])[0]
    code = params.get("code", [""])[0]
    if (
        not code
        or not client_id
        or client_id == DYNAMIC
        or (existing_client and client_id != existing_client)
    ):
        raise SignInError("ChatGPT sign-in did not return the expected registration.")
    return client_id, code


def authorize(host_id, previous):
    state, nonce, verifier = (secrets.token_urlsafe(32) for _ in range(3))
    existing_client = previous["client_id"] if previous else None
    result = None
    callback_error = None

    class Callback(BaseHTTPRequestHandler):
        def setup(self):
            self.request.settimeout(5)
            super().setup()

        def log_message(self, *_args):
            pass

        def do_GET(self):
            nonlocal result, callback_error
            if self.headers.get_all("Host") == [f"127.0.0.1:{self.server.server_port}"]:
                try:
                    result = callback_parameters(self.path, state, existing_client)
                except ValueError:
                    pass
                except SignInError as error:
                    callback_error = error
            received = result is not None or callback_error is not None
            self.send_response(200 if received else 400)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.end_headers()
            self.wfile.write(
                b"Return to the Gaze terminal to check sign-in."
                if received
                else b"Invalid callback."
            )

    with HTTPServer(("127.0.0.1", 0), Callback) as server:
        server.timeout = 1
        redirect_uri = f"http://127.0.0.1:{server.server_port}/auth/callback"
        url = authorization_url(
            host_id,
            existing_client or DYNAMIC,
            redirect_uri,
            state,
            nonce,
            verifier,
            previous,
        )
        if not webbrowser.open(url):
            raise SignInError("Could not open a browser on this host.")
        deadline = time.monotonic() + 180
        while result is None and callback_error is None and time.monotonic() < deadline:
            server.handle_request()
        if callback_error is not None:
            raise callback_error
        if result is None:
            raise SignInError("ChatGPT sign-in timed out.")
    client_id, code = result
    response = request(
        TOKEN,
        form={
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code,
            "code_verifier": verifier,
            "redirect_uri": redirect_uri,
            "resource": RESOURCE,
        },
    )
    identity = verify_identity(response.get("id_token"), client_id, nonce)
    if previous and previous["subject"] != identity["sub"]:
        raise SignInError("Sign-in returned a different ChatGPT account.")
    return {
        "subject": identity["sub"],
        "email": identity.get("email")
        if isinstance(identity.get("email"), str)
        else None,
        "client_id": client_id,
        "id_token": response["id_token"],
        **token_fields(response),
    }


def token_fields(response, previous=None):
    previous = previous or {}
    scope = response.get("scope", previous.get("scope", ""))
    if not isinstance(scope, str):
        raise SignInError("OpenAI returned an invalid grant.")
    if PLAN_SCOPE not in scope.split():
        return {"scope": scope}
    access = response.get("access_token")
    refresh = response.get("refresh_token", previous.get("refresh_token"))
    expires_in = response.get("expires_in")
    if (
        not isinstance(access, str)
        or not access
        or not isinstance(refresh, str)
        or not refresh
        or type(expires_in) is not int
        or expires_in <= 0
        or str(response.get("token_type", "")).lower() != "bearer"
    ):
        raise SignInError("OpenAI returned incomplete access or renewal credentials.")
    return {
        "access_token": access,
        "refresh_token": refresh,
        "scope": scope,
        "expires_at": int(time.time()) + expires_in,
    }


def refresh(profile):
    return token_fields(
        request(
            TOKEN,
            form={
                "grant_type": "refresh_token",
                "client_id": profile["client_id"],
                "refresh_token": profile["refresh_token"],
                "resource": RESOURCE,
            },
        ),
        profile,
    )


def revoke(profile):
    request(
        endpoint_from_discovery("revocation_endpoint"),
        form={
            "token": profile["refresh_token"],
            "token_type_hint": "refresh_token",
            "client_id": profile["client_id"],
        },
        empty=True,
    )
