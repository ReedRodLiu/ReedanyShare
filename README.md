# ReedanyShare

**English** | [简体中文](README.zh-CN.md)

Independent AnyShare file synchronization engine (Rust mainline) with a desktop GUI, daemon, and native on-demand mount prototypes for macOS (File Provider) and Windows (Cloud Files API).

> **Disclaimer:** ReedanyShare is an unofficial independent project and is not affiliated with, endorsed by, or sponsored by AISHU. No proprietary client binaries, deployment certificates, credentials, or server addresses are included in this repository.

## Components

| Path | Description |
| --- | --- |
| [`core/`](core/) | Rust sync core (`anyshare-core`): daemon, HTTP contract, TLS/TOFU, auth, durable state, and no-delete bidirectional engine. |
| [`gui/`](gui/) | Tauri desktop GUI (`anyshare-gui`) with onboarding, dedicated sync-root wizard, activity/conflicts/settings views. |
| [`packaging/rust/`](packaging/rust/) | Unified macOS `.app`/`.DMG`, Windows NSIS installer, version checks, and updater archive scripts. |
| [`docs/contract/core-contract-v1.md`](docs/contract/core-contract-v1.md) | Core external IPC contract (semantics and directory; field types are defined by `core/` serde structures and `anyshare-core contract export`). |
| [`anyshare_bidir_sync/`](anyshare_bidir_sync/) | **Frozen Python reference archive** (read-only): bidirectional and versioned sync CLI (`direct` and `versioned` modes), strict TLS verification with optional leaf-certificate pinning, durable SQLite remote-write intent journal, and Windows Credential Manager support. New features land in the Rust mainline above. |
| [`anyshare_sync_probe/`](anyshare_sync_probe/) | Reusable AnyShare web REST client and small-file transport probe primitives used by `anyshare_bidir_sync`. |
| [`macOS/AnyShareNativeMac/`](macOS/AnyShareNativeMac/) | Native macOS replicated `NSFileProviderReplicatedExtension` prototype with on-demand download, `Keep Downloaded` / `Stop Keeping Downloaded` actions, eviction, and versioned catalog bridge support. |
| [`windows/AnyShareNativeWindows/`](windows/AnyShareNativeWindows/) | Native Windows Cloud Files API (`cfapi`) prototype with Explorer placeholder hydration/dehydration, package identity checks, and versioned catalog bridge support. |
| [`packaging/`](packaging/) | PyInstaller `onedir` build specification, PowerShell build script, and non-secret `config.example.json`. |
| [`tests/`](tests/) | Offline unit and cross-language bridge tests using synthetic fixtures and ephemeral keys/certificates. |

## Key Design Properties

- **Independent session:** authenticates with ordinary user credentials via `eac-user` or `web-oauth` without reusing tokens, cookies, or background services from the official desktop client.
- **Strict TLS by default:** verifies server certificates via the bundled CA set, an explicit `--ca-bundle`, or a separately verified pinned leaf certificate + SHA-256 + `--connect-to-host`. No insecure TLS switch is exposed in `anyshare_bidir_sync`.
- **No bundled secrets or deployment keys:** supply your own deployment's sign-in RSA public key via `ANYSHARE_SIGNIN_PUBLIC_KEY` (or place `signin-public.pem` / `signin-web-public.pem` locally under `anyshare_bidir_sync/assets/`).
- **Crash-safe direct writes:** records remote write intents in a durable `.remote-intents.sqlite3` journal before issuing writes; ambiguous interrupted writes stop cleanly for inspection via `pending-writes`.
- **Mode isolation:** `direct` and `versioned` sync modes validate the remote root layout before writing local files or state.

## Quick Start (Rust mainline)

Requires Rust (stable), Node.js/npm, and platform toolchains (Xcode command-line tools on macOS; Visual Studio Build Tools + Strawberry Perl + NSIS on Windows).

```bash
# Build and test the Rust workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Desktop GUI tests and build
cd gui && npm test && npm run build && cd ..

# Unified macOS app + DMG (optional Developer ID signing via --sign-identity/--team-id)
packaging/rust/macos/build_unified_app.sh

# Windows NSIS installer (bundles anyshare-core.exe next to anyshare-gui.exe)
powershell -NoProfile -ExecutionPolicy Bypass -File packaging/rust/windows/build_nsis.ps1
```

See [`packaging/rust/README.md`](packaging/rust/README.md) for signing, notarization, and updater details.

## Quick Start (frozen Python reference)

### 1. Install Python dependencies

Python 3.9+ (CPython 3.12 recommended for Windows packaging):

```bash
python3 -m pip install -r requirements.txt
```

### 2. Run the test suite

```bash
python3 -m unittest discover -s tests -v
```

### 3. Configure and run `anyshare_bidir_sync`

Provide your deployment's sign-in RSA public key via environment variable (or place it locally in `anyshare_bidir_sync/assets/`):

```bash
export ANYSHARE_SIGNIN_PUBLIC_KEY='/path/to/your-signin-public.pem'
```

Inspect CLI commands:

```bash
python3 -m anyshare_bidir_sync --help
```

Copy [`packaging/config.example.json`](packaging/config.example.json), fill in your own server origin, username, and local sync root, and run diagnostics:

```bash
python3 -m anyshare_bidir_sync --config /path/to/config.json doctor
python3 -m anyshare_bidir_sync --config /path/to/config.json login-test
python3 -m anyshare_bidir_sync --config /path/to/config.json sync --once
```

For Windows standalone packaging and Credential Manager usage, see [`docs/windows-build-and-launch.md`](docs/windows-build-and-launch.md).

## Native On-Demand Prototypes

- **macOS (File Provider):** build and test instructions are in [`macOS/AnyShareNativeMac/README.md`](macOS/AnyShareNativeMac/README.md).
- **Windows (Cloud Files API):** build, registration, and test instructions are in [`windows/AnyShareNativeWindows/README.md`](windows/AnyShareNativeWindows/README.md).

## Security

Please see [`SECURITY.md`](SECURITY.md) before deploying or reporting a security issue.

## License

This project is licensed under the **MIT + NO CLAUDE License (MITNC-1.0)** (`SPDX-License-Identifier: LicenseRef-MITNC-1.0`). See [`LICENSE`](LICENSE) for the full text.

Note: Because MITNC-1.0 excludes Anthropic, PBC and its affiliates (including Claude), it is a custom *source-available* license rather than an OSI-approved open-source license.
