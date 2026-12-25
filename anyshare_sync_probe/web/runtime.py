from __future__ import annotations

from typing import Any, Callable

_web_capability_guard: Callable[[], Any] | None = None
_web_route_specs_entry: Callable[[], Any] | None = None
_web_validate_route_binding_entry: Callable[..., Any] | None = None
_web_physical_route_policy_entry: Callable[..., Any] | None = None
_web_sink_owner_entry: Callable[..., Any] | None = None


def _ensure_hooks() -> None:
    if _web_capability_guard is None:
        from .. import anyshare_web as _facade

        if _web_capability_guard is None:
            raise RuntimeError(
                "web route capability hooks are not initialized by %r" % (_facade,)
            )


def capability_guard():
    _ensure_hooks()
    hook = _web_capability_guard
    if hook is None:
        raise RuntimeError("web capability guard hook is not initialized")
    return hook()


def route_specs_entry():
    _ensure_hooks()
    hook = _web_route_specs_entry
    if hook is None:
        raise RuntimeError("web route specs hook is not initialized")
    return hook()


def validate_route_binding_entry(*args, **kwargs):
    _ensure_hooks()
    hook = _web_validate_route_binding_entry
    if hook is None:
        raise RuntimeError("web route binding hook is not initialized")
    return hook(*args, **kwargs)


def physical_route_policy_entry(*args, **kwargs):
    _ensure_hooks()
    hook = _web_physical_route_policy_entry
    if hook is None:
        raise RuntimeError("web physical route policy hook is not initialized")
    return hook(*args, **kwargs)


def sink_owner_entry(*args, **kwargs):
    _ensure_hooks()
    hook = _web_sink_owner_entry
    if hook is None:
        raise RuntimeError("web sink owner hook is not initialized")
    return hook(*args, **kwargs)
