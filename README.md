# Kittengrid CLI

The `kittengrid` executable is the developer-facing command-line interface for Kittengrid.

## Authentication

```sh
kittengrid login
kittengrid whoami
kittengrid whoami --json
kittengrid logout
```

`login` opens the browser and waits for a one-time localhost callback. Use `login --no-browser` to open the printed URL yourself, or `login --manual` on a remote machine to paste the JSON handoff instead of starting a listener. Only paste the handoff into the CLI that requested it.

The CLI uses [kittengrid-core](https://github.com/kittengrid/agent/tree/main/crates/kittengrid-core) for OAuth Authorization Code + PKCE, private credential storage, rotating refresh tokens, and revocation. Its public client ID is `kittengrid-cli`. It does not share OAuth sessions with Kitten. The standalone Agent accepts organization API keys only. Operators must run `bin/rails oauth:register_cli` once on their Kittengrid server before using OAuth.

`whoami` checks the active bearer against `GET /api/v1/me`. It reports the user and organization for OAuth, or just the organization for an API key. `--json` writes the identity to stdout without credentials. A missing or rejected credential exits nonzero; the CLI does not start a browser automatically.

`logout` revokes the saved CLI OAuth pair and then removes it from disk. If the server cannot confirm revocation, the session is retained so you can retry. Logout does not revoke API keys or sign you out of your browser.

### API keys and CI

Supply `KITTENGRID_API_KEY` through your secret manager. No interactive login is necessary:

```sh
# KITTENGRID_API_KEY is already set in the environment.
kittengrid whoami --no-global-config --no-auth-file --json
```

An explicit API key takes precedence over saved credentials, even after `login`. Unset it to use OAuth. You can also use a private `authn.json` containing `{"api_key":"<organization-api-key>"}`. Login replaces the credential in the selected file, so keep saved keys and OAuth sessions in separate files. Prefer an environment variable or a private file over `--api-key`, which can be visible in process listings.

## List kittens

```sh
kittengrid kitten list
kittengrid kitten list --json
```

```text
ID            NAME     SCOPE         STATUS
7ia79uwdfc4j  builder  organization  online
ab12cd34ef56  laptop   personal      offline
```

With OAuth, you see your personal kittens and your organization's shared kittens. An API key lists only shared kittens in its organization. Both online and offline nodes are included, ordered by name. `online` means the node registered or sent a heartbeat within the last 90 seconds; it does not guarantee network reachability or free capacity.

`--json` prints the `GET /api/v1/kittens` array with `kitten_id` (public ID), `name`, `scope` and a boolean `online`. No visible nodes is a successful result: `No kittens found.` in the terminal or `[]` in JSON.

## Local development

Start the services defined in your project's `kittengrid.yml` or `kittengrid.yaml`, then run:

```sh
kittengrid dev                       # Reuse this checkout and branch
kittengrid dev --name my-feature     # Find or create a named environment
kittengrid dev --project-id <id>     # Skip Git discovery
kittengrid dev --start-services      # Opt into managing configured processes
kittengrid dev --auth none           # Anyone with a service URL can access it
```

The CLI embeds the Agent runtime and userspace WireGuard tunnels; no Agent installation, VPN setup or terminal server is needed. By default only organization members can access published services. The CLI never starts or stops processes unless you pass `--start-services`, even if the project or server requests it. Ctrl-C marks the environment sleeping and leaves external processes alone. A newer registration replaces the old one.

Use a trusted checkout: `dev` publishes the configured service hosts and ports. For this command `--config` selects the project YAML, not CLI settings. Project YAML cannot override the API origin, credentials, listener, public access or startup policy. Use `--global-config`, environment variables or flags for CLI settings. `dev` uses your CLI login or an organization API key. For unattended sessions log in first or pass `--manual` or `--no-browser` explicitly.

The project must already exist. Selection order is `--project-id`, `--repository`, `vcs_provider` plus `project_vcs_path`, then Git discovery (`--remote`, default `origin`). Unnamed runs reuse the checkout, repository and branch (commit for detached HEAD). The mapping lives in `workspaces.json` under the CLI configuration directory; override it with `--workspaces-file` or `KITTENGRID_WORKSPACES_FILE`. A missing environment is reallocated. Explicit names are owner-scoped; the CLI does not import Agent credentials or workspace state.

## Manage sandboxes

Use `kittengrid login` and unset any organization API key. Sandboxes belong to you, even on a shared Kitten. **Commands default to your projectless sandboxes**, including inside a Git checkout. Projectless snapshots have `"project_id": null`.

```sh
kittengrid kitten list
kittengrid sandbox create --kitten node12345678 --cpu 2 --memory 2048
kittengrid sandbox list
kittengrid sandbox describe sand12345678 --json
kittengrid sandbox tunnel sand12345678
kittengrid sandbox ssh sand12345678
kittengrid sandbox exec sand12345678 -- uname -a
kittengrid sandbox exec sand12345678 -- docker compose version
printf 'hello\n' | kittengrid sandbox exec sand12345678 -- cat
kittengrid sandbox destroy sand12345678
```

- To target a project, pass `--project-id <public-id>`, `--repository git@gitlab.com:team/app.git` or `--remote origin` (local Git lookup, no fetch). The corresponding environment variables are `KITTENGRID_PROJECT_ID`, `KITTENGRID_REPOSITORY` and `KITTENGRID_GIT_REMOTE`. Use only one selector, and use the same scope for subsequent commands. For example, `kittengrid sandbox list --project-id <public-id>` lists only that project's sandboxes. Project association does **not** clone the repository.
- Use public IDs only. Replace `node12345678` with the ID from `kitten list` and `sand12345678` with the ID from `sandbox create` or `sandbox list`. Names are labels, never selectors.
- `create` requires `--kitten <kitten-id>`. The server generates a name unless you supply one, e.g. `kittengrid sandbox create dev --kitten node12345678`. There is no automatic placement or fallback. Defaults are 2 logical CPUs and 2048 MiB of memory. Use 1–255 CPUs and at least 512 MiB. Names use 1–63 lowercase letters, digits or internal hyphens and must be unique among your projectless sandboxes or across the selected project.
- `create` waits for Docker and Compose readiness. `destroy` permanently deletes the machine and its data, including Docker volumes. It also works during provisioning. Both commands wait up to five minutes by default. Use `--no-wait` to return after the server accepts the operation. Interrupting the CLI or reaching the timeout does **not** cancel the operation.
- `list` and `describe` show the last reconciled state, not a live connectivity check. After a timeout, check the state before retrying. Destroy a `failed` machine to free its name. For `cleanup_failed`, retry `destroy`.
- `sandbox exec <sandbox-id> -- <program> [args...]` runs once as `root` over SSH without a PTY. It streams stdin to the command and continues reading output after local EOF. Use `</dev/null` for a command that should receive no input. Arguments are literal; use `-- sh -c '...'` for shell expressions. Stdout and stderr are separate. The CLI returns the remote exit code (255 for values above 255). If the connection drops before exit status arrives, check the sandbox before retrying: the command may have run.
- `sandbox ssh <sandbox-id>` opens an interactive root shell. Run it from a terminal; use `sandbox exec` for pipes. The CLI requests a PTY with your terminal type and dimensions, forwards resizes and keyboard input (including Ctrl-C), and restores local terminal settings on exit or disconnection. Type `exit` to leave the shell without destroying the sandbox.
- Both commands use a fresh, in-memory Ed25519 key and a single-use grant over WSS. The CLI verifies the SSH host key pinned by the API before authenticating. A mismatch fails without a trust prompt. No system OpenSSH client or public SSH port is required.
- `sandbox tunnel <sandbox-id> [--transport auto|relay] [--port PORT]` listens on `127.0.0.1` for one connection, using an available port by default. Run the printed `ssh` command in another terminal. Verify the SHA256 host fingerprint against the one printed by the CLI and authenticate with a key linked to your GitHub or GitLab account. Both transports use the WSS relay. The tunnel runs in the foreground and exits after that connection closes. Press Ctrl+C to cancel.
- The four lifecycle commands accept `--json`. `list` prints an array; the others print one snapshot. A completed `destroy` reports `destroyed` locally; `destroy --no-wait` reports `stopping`. The server does not keep a history of removed machines.

## Configuration

The CLI reads optional settings from `config.yaml` and stores credentials separately in `authn.json` under:

- Linux: `$XDG_CONFIG_HOME/kittengrid-cli/` (default `~/.config/kittengrid-cli/`)
- macOS: `~/Library/Application Support/kittengrid-cli/`

Protect `authn.json` with `chmod 600` on Unix. It contains plaintext secrets. Never commit it or any settings file containing an API key.

| Flag | Environment | YAML |
| --- | --- | --- |
| `--api-url` | `KITTENGRID_API_URL` | `api_url` |
| `--api-key` | `KITTENGRID_API_KEY` | `api_key` |
| `--auth-file` | `KITTENGRID_AUTH_FILE` | `auth_file` |
| `--log-level` | `KITTENGRID_LOG_LEVEL` | `log_level` |

Flags override environment variables, then an explicitly selected `--config` (`KITTENGRID_CONFIG_PATH`), then per-user settings. Use `--global-config` (`KITTENGRID_GLOBAL_CONFIG`) to select another per-user file or `--no-global-config` to ignore it. Only `dev` discovers project YAML from the current checkout, as described above. `--no-auth-file` disables saved credentials and cannot be used for login or logout.

The default server is `https://app.kittengrid.com`. Supply a server origin without a path, query, credentials or fragment. OAuth requires HTTPS except on localhost. New OAuth credentials are bound to that origin; use `--auth-file` to keep different servers separate. API keys are not origin-bound, so only select a server you trust.

## Releases

The [release workflow](.github/workflows/release-kittengrid-cli.yml) follows the Agent release channels:

| Event | `kittengrid --version` | Published artifacts |
| --- | --- | --- |
| Pull request to `main` | `kittengrid dev (<commit>)` | CI artifacts only |
| Push to `main` | `kittengrid canary (<commit>)` | Rolling [canary prerelease](https://github.com/kittengrid/cli/releases/tag/canary) |
| Push a version tag, e.g. `v0.0.1` | `kittengrid v0.0.1` | Stable [GitHub release](https://github.com/kittengrid/cli/releases) and `ghcr.io/kittengrid/cli:v0.0.1` |

Every release contains three archives, each with a single executable named `kittengrid`:

- `kittengrid-linux-amd64.tar.gz` — Linux x86-64, static musl
- `kittengrid-linux-arm64.tar.gz` — Linux ARM64, static musl
- `kittengrid-macos-arm64.tar.gz` — macOS Apple Silicon

Extract the archive for your platform, put `kittengrid` on your `PATH` and run `kittengrid --version`. The stable container image uses the same Linux binaries and selects AMD64 or ARM64 automatically.

Only `canary` moves. Maintainers choose the next stable version by pushing a new `v*` Git tag. A merge to `main` does not increment a version or publish a stable release. The version is embedded at compile time, so `Cargo.toml` does not need a release commit.

## Development

Use a current stable Rust toolchain. Unversioned local builds report `0.0.0-dev`.

```sh
cargo run --locked -- --version
cargo fmt --all -- --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
```

To build and smoke-test an archive locally, use a native target. For example, on Linux x86-64:

```sh
rustup target add x86_64-unknown-linux-musl
KITTENGRID_CLI_VERSION="canary ($(git rev-parse HEAD))" ./script/package x86_64-unknown-linux-musl
```

`script/package` writes to `dist/` and verifies the extracted executable. It never pushes tags or publishes assets.
