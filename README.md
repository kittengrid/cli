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

The CLI uses [kittengrid-core](https://github.com/kittengrid/agent/tree/main/crates/kittengrid-core) for OAuth Authorization Code + PKCE, private credential storage, rotating refresh tokens, and revocation. Its public client ID is `kittengrid-cli`. It does not share OAuth sessions with Agent or Kitten. Operators must run `bin/rails oauth:register_cli` once on their Kittengrid server before using OAuth.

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

Flags override environment variables, then an explicitly selected `--config` (`KITTENGRID_CONFIG_PATH`), then per-user settings. Use `--global-config` (`KITTENGRID_GLOBAL_CONFIG`) to select another per-user file or `--no-global-config` to ignore it. The CLI does **not** automatically read YAML from the current checkout. `--no-auth-file` disables saved credentials and cannot be used for login or logout.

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
