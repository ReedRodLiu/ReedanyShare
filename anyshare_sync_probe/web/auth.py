from __future__ import annotations

_BOOTSTRAP_READ_ONLY_ROUTES = frozenset(
    {
        "auth.login",
        "auth.authorize",
        "auth.signin",
        "auth.signin_submit",
        "auth.verifier",
        "auth.consent",
        "auth.code",
        "auth.callback",
        "refresh",
        "owned",
        "quota",
        "directory_list",
    }
)

_AUTH_RECOVERY_ROUTES = frozenset(
    {
        "auth.login",
        "auth.authorize",
        "auth.signin",
        "auth.signin_submit",
        "auth.verifier",
        "auth.consent",
        "auth.code",
        "auth.callback",
        "refresh",
    }
)
_AUTH_RECOVERY_STATES = frozenset({"armed", "refreshing", "reauthenticating"})

__all__ = [
    "_AUTH_RECOVERY_ROUTES",
    "_AUTH_RECOVERY_STATES",
    "_BOOTSTRAP_READ_ONLY_ROUTES",
]
