# Windows build and launch

This guide describes the Windows packaging and launch flow for the
`anyshare_bidir_sync` command-line application. It creates its own HTTPS
session using the configured AnyShare username and a password prompted at
launch or stored in the current Windows user's Credential Manager. No OpenAPI
SDK, application account, or official desktop client runtime is required.

## Authentication and TLS

- Supported authentication modes: `eac-user` (default) and `web-oauth`
  (`configure --auth-mode web-oauth`).
- Supply your deployment's sign-in RSA public key via the
  `ANYSHARE_SIGNIN_PUBLIC_KEY` environment variable, or place mode-specific
  keys locally under `anyshare_bidir_sync/assets/` (`signin-public.pem` for
  `eac-user`, `signin-web-public.pem` for `web-oauth`) before building.
  This repository intentionally ships no deployment-specific keys or
  certificates.
- Optional `--safe-auth-diagnostics` logs only HTTP method, route category,
  status, redirect category, request/JSON response field names, and exception
  class names; it omits hosts, queries, field values, bodies, and cookies.
- HTTPS certificates are verified by default with the Requests CA bundle, an
  explicit `--ca-bundle`, or an independently verified leaf certificate pin
  (`--tls-pinned-leaf-certificate`, `--tls-pinned-leaf-sha256`, and an explicit
  IP `--connect-to-host`). A CA bundle and leaf pin cannot be configured
  together, and no insecure-verification switch exists.
- The client does not inherit proxies, CA overrides, or credentials from
  environment variables or `.netrc`.

## Target and output

- Target: Windows amd64, 64-bit CPython 3.12.
- Bundle: PyInstaller one-folder (`onedir`) layout with a console executable.
- Runnable file: `AnyShareBidirSync.exe` inside `dist/AnyShareBidirSync/`.
  Distribute the entire folder as a unit.
- Build artifacts, isolated build venv, and caches stay below
  `packaging/build-output/windows-amd64-py312/<BuildId>/`.
- Any files present in `anyshare_bidir_sync/assets/` at build time are bundled
  as optional application data. Configuration, SQLite state, logs, passwords,
  and session cookies always remain outside the bundle under
  `%LOCALAPPDATA%\AnyShareBidirSync`.

## Build

Install 64-bit CPython 3.12 and the Python Launcher for Windows. From the
repository root, run with a fresh build ID:

```powershell
& '.\packaging\build-windows.ps1' -BuildId 'clean-a'
```

PyInstaller is not a cross-compiler, so Windows bundles must be built on
Windows. The script sets a fixed `PYTHONHASHSEED` and `SOURCE_DATE_EPOCH` for
improved determinism, though byte identity is not guaranteed across different
Python/OS installations.

## Configure and run

Start from [`packaging/config.example.json`](../packaging/config.example.json)
or use `configure`:

```powershell
.\AnyShareBidirSync.exe --config "$env:LOCALAPPDATA\AnyShareBidirSync\config.json" configure `
  --server-url 'https://<certificate-SAN-address>' `
  --username '<username>' `
  --local-root 'C:\path\to\local-sync-root' `
  --auth-mode web-oauth `
  --sync-mode direct
```

When using a private server certificate that is not in the Windows trust store,
add either `--ca-bundle` or the pinned leaf options after verifying the
certificate hash through a trusted source:

```powershell
  --tls-pinned-leaf-certificate 'C:\path\to\server-leaf.pem' `
  --tls-pinned-leaf-sha256 '<verified-leaf-sha256>' `
  --connect-to-host '<approved-route-IP>'
```

The origin remains the HTTP `Host` and TLS identity; only the TCP socket uses
`--connect-to-host`.

### Common commands

- `list-libraries`: authenticate and list the user's document libraries.
- `list-children --docid gns://...`: list child folders under a directory and
  report the count of files.
- `credential-store` / `credential-clear`: save or remove the password in the
  current user's Windows Credential Manager. Environment credentials are only
  read when explicitly passing `--credential-source environment`.
- `doctor`: run local configuration and path diagnostics.
- `login-test`: perform an independent read-only check against the configured
  remote directory.
- `sync --once`: run a single sync cycle. Omit `--once` to poll continuously
  with exponential backoff capped at five minutes.
- `pending-writes`: inspect durable remote write intents recorded in
  `.remote-intents.sqlite3` without contacting the server.

### Mode isolation and recovery

- `versioned` mode accepts only an empty dedicated root or a valid layout of
  uniquely named record/content pairs.
- `direct` mode refuses roots containing versioned record/content names.
- In `direct` mode, keep the state database and its adjacent
  `.remote-intents.sqlite3` file together. After an interrupted write, an
  unmatched cloud file halts with `UnresolvedRemoteWriteError` instead of
  replaying blindly.
- Default per-file limit is 64 MiB (configurable up to 256 MiB).
