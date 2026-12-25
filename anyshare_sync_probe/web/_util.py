from __future__ import annotations
import ipaddress, re, unicodedata
from hashlib import sha256
from urllib.parse import urlparse

def _canonical_https_origin(value: object) -> str:
    parsed, authority = _strict_https_authority(value)
    if parsed.path not in ("", "/") or parsed.params or parsed.query or parsed.fragment:
        raise ValueError("storage origin must not contain a path or query")
    return f"https://{authority}"


def _canonical_https_url_origin(value: object) -> str:
    parsed, authority = _strict_https_authority(value)
    if parsed.fragment:
        raise ValueError("signed URL must not contain a fragment")
    return f"https://{authority}"


_RUN_ROOT_FINGERPRINT_DOMAIN = b"anyshare-sync-probe/run-root/v1"


def compute_run_root_fingerprint(api_origin: object, root_docid: object) -> str:
    """Return a stable, non-reversible binding for one API origin and root.

    The origin is canonicalized using the same strict HTTPS parser as the web
    configuration.  The root identifier remains an exact (validated) value,
    while neither input is returned or persisted by this helper.  Explicit
    length prefixes and a domain separator prevent concatenation ambiguity and
    cross-purpose hash reuse.
    """

    origin = _canonical_https_origin(api_origin)
    if not isinstance(root_docid, str) or not root_docid.startswith("gns://"):
        raise ValueError("root_docid must be an AnyShare gns:// document id")
    origin_bytes = unicodedata.normalize("NFC", origin).encode("utf-8")
    root_bytes = root_docid.encode("utf-8")
    material = (
        _RUN_ROOT_FINGERPRINT_DOMAIN
        + len(origin_bytes).to_bytes(8, "big")
        + origin_bytes
        + len(root_bytes).to_bytes(8, "big")
        + root_bytes
    )
    return sha256(material).hexdigest()


run_root_fingerprint = compute_run_root_fingerprint
root_docid_fingerprint = compute_run_root_fingerprint


def _strict_https_authority(value: object):
    if not isinstance(value, str):
        raise ValueError("HTTPS URL must be a string")
    if any(character == "\\" or character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in value):
        raise ValueError("HTTPS URL contains unsafe whitespace or control characters")
    try:
        parsed = urlparse(value)
        scheme = parsed.scheme.lower()
        netloc = parsed.netloc
        username = parsed.username
        password = parsed.password
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise ValueError("HTTPS URL has an invalid host or port") from exc
    if scheme != "https" or not netloc:
        raise ValueError("HTTPS URL must be an absolute HTTPS URL")
    if username is not None or password is not None:
        raise ValueError("HTTPS URL must not contain userinfo")
    if not hostname:
        raise ValueError("HTTPS URL must include a host")
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("HTTPS URL has an invalid port")

    if ":" in hostname:
        if "%" in hostname:
            raise ValueError("HTTPS URL has an invalid IPv6 host")
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError as exc:
            raise ValueError("HTTPS URL has an invalid IPv6 host") from exc
        if address.version != 6:
            raise ValueError("HTTPS URL has an invalid IPv6 host")
        canonical_host = address.compressed.lower()
        canonical_authority = f"[{canonical_host}]"
    else:
        try:
            hostname.encode("ascii")
        except UnicodeEncodeError as exc:
            raise ValueError("HTTPS URL has a non-ASCII host") from exc
        if not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*", hostname):
            raise ValueError("HTTPS URL has an invalid host")
        canonical_authority = hostname.lower()

    if port not in (None, 443):
        canonical_authority = f"{canonical_authority}:{port}"
    if netloc != canonical_authority:
        raise ValueError("HTTPS URL authority is not canonical")
    return parsed, canonical_authority


