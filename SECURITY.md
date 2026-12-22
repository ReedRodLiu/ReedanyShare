# Security Policy

## Reporting a Vulnerability

Please do not open a public GitHub issue for security vulnerabilities, credential leaks, or sensitive deployment findings.

Use GitHub's **Private vulnerability reporting** feature (Security tab -> Report a vulnerability) if enabled on this repository, or open a minimal issue asking for a private contact channel without disclosing sensitive details.

## Safe Usage Guidelines

- Never commit real server addresses, `gns://` document IDs, passwords, tokens, cookies, SQLite state databases, deployment RSA public keys, or TLS certificates.
- For `anyshare_bidir_sync`, keep TLS verification enabled via the system/bundled CA store, an explicit `--ca-bundle`, or a separately verified pinned leaf certificate (`--tls-pinned-leaf-certificate`, `--tls-pinned-leaf-sha256`, and `--connect-to-host`).
- Prefer OS credential storage (such as Windows Credential Manager via `credential-store`) over plaintext files or shell history.
- Keep `config.json`, `state.sqlite3`, and `.remote-intents.sqlite3` outside packaged application bundles and version control.
