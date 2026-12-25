from __future__ import annotations

from typing import Callable, Dict, List, Optional, Tuple

from .manifest import (
    APPROVED_ENDPOINT_PATHS,
    ManifestGateError,
    _assert_manifest_resolver_integrity,
    route_contract_bindings,
    validate_route_contract_binding,
)
from . import manifest as _manifest_module
from . import physical_audit as _physical_audit_module
from .physical_audit import (
    _assert_physical_route_policy_resolver_integrity,
    _is_service_owned_physical_audit_sink,
    physical_route_policy,
)
from .web import runtime as _web_runtime
from .web._util import (
    _RUN_ROOT_FINGERPRINT_DOMAIN,
    _canonical_https_origin,
    _canonical_https_url_origin,
    _strict_https_authority,
    compute_run_root_fingerprint,
    root_docid_fingerprint,
    run_root_fingerprint,
)
from .web.models import (
    OPAQUE_STORAGE_PATH_TEMPLATE,
    VerifyValue,
    _FrozenList,
    _FrozenTuple,
    _HTTPStatusError,
    _PreparedPhysicalRequest,
    _ProtocolResponseError,
    _descriptor_canonical,
    _freeze_request_value,
    _is_authrequest_descriptor,
    _is_authrequest_value,
    _prepared_descriptor_digest,
    _thaw_request_value,
    _url_contract,
)
from .web.config import AnyShareWebConfig
from .web.client import AnyShareWebClient
from .web.transport import AnyShareWebTransport
from .web.auth import _AUTH_RECOVERY_ROUTES, _AUTH_RECOVERY_STATES, _BOOTSTRAP_READ_ONLY_ROUTES

def _make_web_route_capabilities(
    route_resolver: Callable[[], Tuple[object, ...]],
    route_validator: Callable[..., None],
    physical_resolver: Callable[..., object],
    manifest_guard: Callable[[], None],
    physical_guard: Callable[[], None],
    sink_owner_checker: Callable[..., bool],
):

    captured = {
        "route_resolver": route_resolver,
        "route_validator": route_validator,
        "physical_resolver": physical_resolver,
        "manifest_guard": manifest_guard,
        "physical_guard": physical_guard,
        "sink_owner_checker": sink_owner_checker,
    }
    captured_codes = {
        name: getattr(value, "__code__", None)
        for name, value in captured.items()
    }
    runtime_module = _web_runtime
    runtime_functions = {
        name: getattr(runtime_module, name)
        for name in (
            "capability_guard",
            "route_specs_entry",
            "validate_route_binding_entry",
            "physical_route_policy_entry",
            "sink_owner_entry",
        )
    }
    runtime_function_codes = {
        name: getattr(value, "__code__", None)
        for name, value in runtime_functions.items()
    }
    runtime_hook_names = (
        "_web_capability_guard",
        "_web_route_specs_entry",
        "_web_validate_route_binding_entry",
        "_web_physical_route_policy_entry",
        "_web_sink_owner_entry",
    )
    specs_ref = None
    validate_ref = None
    physical_ref = None
    sink_checker_ref = None
    guard_ref = None
    entry_refs: Dict[str, object] = {}

    def guard() -> None:
        if (
            globals().get("route_contract_bindings") is not route_resolver
            or globals().get("validate_route_contract_binding") is not route_validator
            or globals().get("physical_route_policy") is not physical_resolver
            or globals().get("_assert_manifest_resolver_integrity") is not manifest_guard
            or globals().get("_assert_physical_route_policy_resolver_integrity")
            is not physical_guard
            or globals().get("_is_service_owned_physical_audit_sink")
            is not sink_owner_checker
            or getattr(route_resolver, "__code__", None)
            is not captured_codes["route_resolver"]
            or getattr(route_validator, "__code__", None)
            is not captured_codes["route_validator"]
            or getattr(physical_resolver, "__code__", None)
            is not captured_codes["physical_resolver"]
            or getattr(manifest_guard, "__code__", None)
            is not captured_codes["manifest_guard"]
            or getattr(physical_guard, "__code__", None)
            is not captured_codes["physical_guard"]
            or getattr(sink_owner_checker, "__code__", None)
            is not captured_codes["sink_owner_checker"]
            or specs_ref is not None
            and globals().get("_WEB_ROUTE_SPECS") is not specs_ref
            or validate_ref is not None
            and globals().get("_WEB_VALIDATE_ROUTE_BINDING") is not validate_ref
            or physical_ref is not None
            and globals().get("_WEB_PHYSICAL_ROUTE_POLICY") is not physical_ref
            or sink_checker_ref is not None
            and globals().get("_WEB_SINK_OWNER_CHECKER") is not sink_checker_ref
            or guard_ref is not None
            and globals().get("_WEB_ROUTE_GUARD") is not guard_ref
            or _manifest_module.route_contract_bindings is not route_resolver
            or _manifest_module.validate_route_contract_binding is not route_validator
            or getattr(_manifest_module, "_assert_manifest_resolver_integrity", None)
            is not manifest_guard
            or _physical_audit_module.physical_route_policy is not physical_resolver
            or getattr(
                _physical_audit_module,
                "_assert_physical_route_policy_resolver_integrity",
                None,
            )
            is not physical_guard
            or getattr(_physical_audit_module, "_is_service_owned_physical_audit_sink", None)
            is not sink_owner_checker
            or globals().get("_web_runtime") is not runtime_module
            or any(
                getattr(runtime_module, name, None) is not function
                or getattr(getattr(runtime_module, name, None), "__code__", None)
                is not runtime_function_codes[name]
                for name, function in runtime_functions.items()
            )
            or any(
                getattr(runtime_module, name, None) is not globals().get(name)
                or getattr(getattr(runtime_module, name, None), "__code__", None)
                is not getattr(globals().get(name), "__code__", None)
                for name in runtime_hook_names
            )
            or any(
                globals().get(name) is not expected
                or getattr(globals().get(name), "__code__", None)
                is not getattr(expected, "__code__", None)
                for name, expected in entry_refs.items()
            )
        ):
            raise ManifestGateError("route or physical-audit capability was replaced")
        try:
            manifest_guard()
            physical_guard()
        except Exception as exc:
            raise ManifestGateError("route policy source is invalid") from exc

    def specs() -> Dict[str, Tuple[str, str, str]]:
        guard()
        bindings = route_resolver()
        result = {
            binding.endpoint_category: (  # type: ignore[attr-defined]
                binding.method,  # type: ignore[attr-defined]
                binding.path_template,  # type: ignore[attr-defined]
                binding.contract_category,  # type: ignore[attr-defined]
            )
            for binding in bindings
        }
        if len(result) != len(bindings):
            raise ManifestGateError("route contract binding set contains duplicates")
        return result

    def validate_binding(*args, **kwargs) -> None:
        guard()
        return route_validator(*args, **kwargs)

    def resolve_physical(*args, **kwargs):
        guard()
        return physical_resolver(*args, **kwargs)

    def check_sink_owner(*args, **kwargs) -> bool:
        guard()
        return bool(sink_owner_checker(*args, **kwargs))

    specs_ref = specs
    validate_ref = validate_binding
    physical_ref = resolve_physical
    sink_checker_ref = check_sink_owner
    guard_ref = guard
    return guard, specs, validate_binding, resolve_physical, check_sink_owner, entry_refs


(
    _WEB_ROUTE_GUARD,
    _WEB_ROUTE_SPECS,
    _WEB_VALIDATE_ROUTE_BINDING,
    _WEB_PHYSICAL_ROUTE_POLICY,
    _WEB_SINK_OWNER_CHECKER,
    _WEB_ROUTE_ENTRY_REFS,
) = _make_web_route_capabilities(
    route_contract_bindings,
    validate_route_contract_binding,
    physical_route_policy,
    getattr(_manifest_module, "_assert_manifest_resolver_integrity"),
    _assert_physical_route_policy_resolver_integrity,
    _is_service_owned_physical_audit_sink,
)


def _web_route_guard_entry(_guard=_WEB_ROUTE_GUARD) -> None:
    _guard()


def _web_route_specs_entry(_resolver=_WEB_ROUTE_SPECS, _guard=_WEB_ROUTE_GUARD):
    _guard()
    return _resolver()


def _web_validate_route_binding_entry(
    *args,
    _validator=_WEB_VALIDATE_ROUTE_BINDING,
    _guard=_WEB_ROUTE_GUARD,
    **kwargs,
) -> None:
    _guard()
    return _validator(*args, **kwargs)


def _web_physical_route_policy_entry(
    *args,
    _resolver=_WEB_PHYSICAL_ROUTE_POLICY,
    _guard=_WEB_ROUTE_GUARD,
    **kwargs,
):
    _guard()
    return _resolver(*args, **kwargs)


def _web_sink_owner_entry(
    *args,
    _checker=_WEB_SINK_OWNER_CHECKER,
    _guard=_WEB_ROUTE_GUARD,
    **kwargs,
) -> bool:
    _guard()
    return bool(_checker(*args, **kwargs))


def _web_capability_guard(_guard=_WEB_ROUTE_GUARD) -> None:

    _guard()


def _assert_route_resolver_integrity() -> None:

    _web_capability_guard()


_WEB_ROUTE_ENTRY_REFS.update(
    {
        "_web_route_guard_entry": _web_route_guard_entry,
        "_web_route_specs_entry": _web_route_specs_entry,
        "_web_validate_route_binding_entry": _web_validate_route_binding_entry,
        "_web_physical_route_policy_entry": _web_physical_route_policy_entry,
        "_web_sink_owner_entry": _web_sink_owner_entry,
        "_web_capability_guard": _web_capability_guard,
        "_assert_route_resolver_integrity": _assert_route_resolver_integrity,
    }
)


def _route_by_path(method: Optional[str] = None) -> Dict[str, str]:
    """Return only explicitly approved routes for a method/path pair.

    ``/oauth2/signin`` is intentionally shared by the GET sign-in page and
    POST sign-in submission.  A path-only map would let insertion order decide
    which contract wins, so ambiguous paths are omitted unless the caller
    supplies the HTTP method.
    """
    _web_capability_guard()
    specs = _web_route_specs_entry()
    if method is not None:
        if not isinstance(method, str) or not method:
            raise ManifestGateError("AnyShare endpoint method is invalid")
        method = method.upper()
    candidates: Dict[str, List[str]] = {}
    for route, (expected_method, path, contract_category) in specs.items():
        if method is not None and expected_method != method:
            continue
        paths = set()
        if path.startswith("/"):
            paths.add(path)
        for alias in APPROVED_ENDPOINT_PATHS.get(contract_category, ()):
            if isinstance(alias, str) and alias.startswith("/"):
                paths.add(alias)
        for candidate_path in paths:
            candidates.setdefault(candidate_path, []).append(route)
    return {
        path: routes[0]
        for path, routes in candidates.items()
        if len(routes) == 1
    }



_web_runtime._web_capability_guard = _web_capability_guard
_web_runtime._web_route_specs_entry = _web_route_specs_entry
_web_runtime._web_validate_route_binding_entry = _web_validate_route_binding_entry
_web_runtime._web_physical_route_policy_entry = _web_physical_route_policy_entry
_web_runtime._web_sink_owner_entry = _web_sink_owner_entry

__all__ = [
    "AnyShareWebClient",
    "AnyShareWebConfig",
    "AnyShareWebTransport",
    "ManifestGateError",
    "compute_run_root_fingerprint",
    "root_docid_fingerprint",
    "run_root_fingerprint",
    "APPROVED_ENDPOINT_PATHS",
    "route_contract_bindings",
    "validate_route_contract_binding",
    "physical_route_policy",
    "_assert_manifest_resolver_integrity",
    "_assert_physical_route_policy_resolver_integrity",
    "_is_service_owned_physical_audit_sink",
    "_manifest_module",
    "_physical_audit_module",
]
