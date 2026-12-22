# Resolved evidence locks

`cryptography`, `cffi`, and `charset-normalizer` can select different binary
artifacts by operating system, architecture, and CPython version. A single
hash-checked lock would either reject a supported runtime or permit an unbound
artifact, so the evidence runner requires the lock that exactly matches the
runtime:

- `requirements.macos-arm64.lock` for CPython 3.9 on macOS arm64
- `requirements.windows-amd64.lock` for CPython 3.9 on Windows amd64
- `requirements.windows-amd64-py312.lock` for CPython 3.12 on Windows amd64

Each file contains all direct and transitive requirements and a selected
artifact hash. The manifest fingerprint is the SHA-256 of the exact lock bytes
used by that run; it is not a manually entered replacement for the lock. A
lock for another CPython version or platform must not be substituted, even
when the pinned package versions are otherwise identical.
