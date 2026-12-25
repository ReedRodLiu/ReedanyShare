from __future__ import annotations
import json, math
from collections.abc import Mapping
from dataclasses import dataclass, field
from hashlib import sha256
from types import MappingProxyType
from typing import Any, Dict, Optional, Tuple, Union
from urllib.parse import parse_qsl, urlparse

from ._util import _strict_https_authority

VerifyValue = Union[bool, str]

class _ProtocolResponseError(RuntimeError):
    pass

class _HTTPStatusError(RuntimeError):
    pass

OPAQUE_STORAGE_PATH_TEMPLATE = "<opaque-signed-storage-path>"

def _is_authrequest_descriptor(descriptor: object) -> bool:

    return descriptor == {
        "type": "array",
        "items": {"type": "array", "items": "string"},
    }


def _is_authrequest_value(
    value: object,
    *,
    allow_missing_headers: bool = False,
    allow_flat_headers: bool = False,
    allow_flat_form_fields: bool = False,
) -> bool:
    """Match an approved signed-request JSON shape.

    The service's download route may omit the headers list when the signed
    GET needs no headers or return its headers as trailing strings. Upload
    begin may likewise return its multipart fields as trailing strings.
    Each compatibility is opt-in and method-scoped.
    """

    if type(value) is not list or len(value) < 2 or not isinstance(value[0], str) or not isinstance(value[1], str):
        return False
    if len(value) == 2:
        return allow_missing_headers and str.upper(value[0]) == "GET"
    if type(value[2]) is list:
        return len(value) == 3 and all(isinstance(item, str) for item in value[2])
    return (
        (allow_flat_headers and str.upper(value[0]) == "GET")
        or (allow_flat_form_fields and str.upper(value[0]) == "POST")
    ) and all(isinstance(item, str) for item in value[2:])


class _FrozenList(tuple):
    pass


class _FrozenTuple(tuple):
    pass


def _freeze_request_value(value: object) -> object:

    if isinstance(value, Mapping):
        return MappingProxyType(
            {key: _freeze_request_value(child) for key, child in value.items()}
        )
    if isinstance(value, list):
        return _FrozenList(_freeze_request_value(child) for child in value)
    if isinstance(value, tuple):
        return _FrozenTuple(_freeze_request_value(child) for child in value)
    return value


def _thaw_request_value(value: object) -> object:

    if isinstance(value, Mapping):
        return {key: _thaw_request_value(child) for key, child in value.items()}
    if isinstance(value, _FrozenList):
        return [_thaw_request_value(child) for child in value]
    if isinstance(value, _FrozenTuple):
        return tuple(_thaw_request_value(child) for child in value)
    return value


def _url_contract(value: object) -> Tuple[str, str, str, Tuple[Tuple[str, str], ...]]:

    try:
        parsed, authority = _strict_https_authority(value)
    except ValueError:
        raise
    path = parsed.path or "/"
    try:
        query = (
            tuple(
                sorted(
                    (str(key), str(item))
                    for key, item in parse_qsl(
                        parsed.query, keep_blank_values=True, strict_parsing=True
                    )
                )
            )
            if parsed.query
            else ()
        )
    except ValueError as exc:
        raise ValueError("HTTPS URL query is malformed") from exc
    return "https", f"https://{authority}", path, query


def _descriptor_canonical(value: object) -> object:
    """Return a deterministic, non-secret projection for descriptor hashing."""

    if isinstance(value, Mapping):
        entries = [
            (_descriptor_canonical(key), _descriptor_canonical(child))
            for key, child in value.items()
        ]
        entries.sort(
            key=lambda item: json.dumps(
                item[0], sort_keys=True, separators=(",", ":"), ensure_ascii=True
            )
        )
        return ["mapping", entries]
    if isinstance(value, (list, tuple)):
        return ["sequence", [_descriptor_canonical(child) for child in value]]
    if isinstance(value, bytes):
        return ["bytes", value.hex()]
    if value is None or isinstance(value, (bool, int, float, str)):
        return [type(value).__name__, value]
    return ["unsupported", type(value).__module__, type(value).__qualname__]


@dataclass(frozen=True)
class _PreparedPhysicalRequest:

    route: str
    expected_path: str
    contract_category: str
    safe_method: str
    request_fields: Dict[str, object]
    storage: bool
    request_field_types: Dict[str, object]
    payload: Optional[Dict[object, object]]
    params: Optional[Dict[object, object]]
    headers: Optional[Dict[str, str]]
    data: Optional[Dict[object, object]]
    files: Optional[Dict[str, object]]
    scheme: str
    origin: str
    normalized_path: str
    normalized_query: Tuple[Tuple[str, str], ...]
    descriptor_nonce: str = field(default="", repr=False, compare=False)
    descriptor_digest: str = field(default="", repr=False, compare=False)
    descriptor_token: object = field(default=None, repr=False, compare=False)

    def _clone_unregistered(self):
        cloned = object.__new__(type(self))
        for name in self.__dataclass_fields__:
            object.__setattr__(cloned, name, getattr(self, name))
        return cloned

    def __copy__(self):
        return self._clone_unregistered()

    def __deepcopy__(self, memo):
        del memo
        return self._clone_unregistered()

    def _legacy_values(self) -> Tuple[object, ...]:
        return (
            self.route,
            self.expected_path,
            self.contract_category,
            self.safe_method,
            self.request_fields,
            self.storage,
            self.request_field_types,
        )

    def __iter__(self):
        return iter(self._legacy_values())

    def __getitem__(self, index):
        return self._legacy_values()[index]


def _prepared_descriptor_digest(prepared: _PreparedPhysicalRequest) -> str:

    value = {
        "route": prepared.route,
        "expected_path": prepared.expected_path,
        "contract_category": prepared.contract_category,
        "safe_method": prepared.safe_method,
        "request_fields": prepared.request_fields,
        "storage": prepared.storage,
        "request_field_types": prepared.request_field_types,
        "payload": prepared.payload,
        "params": prepared.params,
        "headers": prepared.headers,
        "data": prepared.data,
        "files": prepared.files,
        "scheme": prepared.scheme,
        "origin": prepared.origin,
        "normalized_path": prepared.normalized_path,
        "normalized_query": prepared.normalized_query,
    }
    encoded = json.dumps(
        _descriptor_canonical(value),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    )
    return sha256(encoded.encode("utf-8")).hexdigest()
