# Kittengrid CLI

The `kittengrid` executable is the developer-facing command-line interface for Kittengrid. This initial build provides `--help` and `--version`.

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
