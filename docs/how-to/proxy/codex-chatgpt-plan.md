# Run Codex through Gaze with a ChatGPT plan

This local runner opens OpenAI’s Sign in with ChatGPT flow and sends eligible
Codex Responses requests through the Gaze policy you select. Run it on a Linux
or macOS workstation with a browser on the same host. Each ChatGPT registration
has its own OAuth grant, worker capacity and sign-out command.

## Install

From the fork checkout, install the proxy-enabled Gaze CLI using the repository’s
Rust toolchain. Install the official Codex CLI and [uv](https://docs.astral.sh/uv/)
and make sure all three commands are on your PATH. The runner uses Python 3.11
or later. The browser needs to reach the callback on the same machine.

```sh
cargo install --locked --path crates/gaze-cli --no-default-features --features proxy
uv run scripts/codex/gaze_codex.py --help
```

For policies with optional safety nets, build Gaze with the corresponding
features as well. See [Set up the proxy](set-up-proxy.md) for a starter policy.

## Authorise accounts and create sessions

Register each account or workspace with a distinct label. Select the intended
account and workspace in OpenAI’s browser flow, then consent to ChatGPT plan
usage. Pick the model from the selected account’s catalog.

```sh
uv run scripts/codex/gaze_codex.py login personal --workers 2
uv run scripts/codex/gaze_codex.py login studio --workers 2
uv run scripts/codex/gaze_codex.py accounts
uv run scripts/codex/gaze_codex.py models personal
```

Create a session from the project directory. Supply the path to your Gaze
policy and a model slug returned by `models`.

```sh
runner=/path/to/gaze/scripts/codex/gaze_codex.py
session=$(uv run "$runner" new --account personal)
uv run "$runner" run "$session" --policy ./policy.toml --model gpt-6.2-sol
uv run "$runner" run "$session" --resume --policy ./policy.toml --model gpt-6.2-sol
```

Use `exec SESSION --policy PATH --model MODEL "PROMPT"` for a non-interactive
turn. Each session has a dedicated Codex home for local history.

To distribute **new sessions** across two workspace registrations under the
same verified ChatGPT identity, use
`new --account personal --account studio`. Gaze assigns these sessions in
round-robin order. Use a single explicit account label for sessions owned by
distinct ChatGPT identities. An existing session keeps its original registration
even if the available workers or pool membership change. Each launch leases one
free worker slot on the session’s account. If all slots are busy, wait for a
session on that account to exit. Upstream authentication errors and usage limits
return to the caller with the originating HTTP status and request ID when
available. Manage consent and limits in [ChatGPT Settings → Usage](https://chatgpt.com/settings/usage).

Run `logout LABEL` to revoke the renewable session and remove its local tokens.
Run `login LABEL` to reauthorise a saved registration. The original session
bindings work again once the same registration has a valid grant.

## Transport and scope

- The runner keeps profiles under `$XDG_CONFIG_HOME/gaze-codex` or
  `~/.config/gaze-codex`, using owner-only directories and atomic credential
  writes. OAuth access and renewal credentials belong to the local OS user.
- Each active Codex process uses a capability-protected loopback proxy. Gaze
  injects the account’s current access token at the fixed OpenAI Responses API
  origin. It sends no caller-supplied headers upstream. OAuth is separate from
  Codex’s native login and the legacy API-key proxy.
- The proxy applies the selected Gaze policy to stateless text Responses
  requests and restores the response with the same in-memory manifest. The
  existing Responses adapter buffers SSE before returning it to Codex. The
  integration discards internal transport metadata and omits opaque reasoning
  ciphertext from replayed history. It refuses media, hosted MCP/tools that
  cannot be inspected, and server-side continuation or compaction routes.
- Each proxy lives for one runner invocation. Codex retains the conversation in
  the session’s isolated local history and resubmits it through the policy when
  you resume. Use a trusted local user account and keep the profile and session
  directories out of version control.
- Sign in with ChatGPT is an OpenAI preview. Model eligibility and usage follow
  the selected registration. See the [open-source sign-in guide](https://developers.openai.com/siwc/token-sharing-open-source)
  and [current preview limits](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations).
