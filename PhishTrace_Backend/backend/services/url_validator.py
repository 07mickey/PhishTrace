"""Strict structural URL validation. No network access is performed."""
from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

DEFAULT_MAX_URL_LENGTH = 2048
_CONTROL_CHARS = re.compile(r"[\x00-\x20\x7f]")
_SCHEME = re.compile(r"^([A-Za-z][A-Za-z0-9+.-]*):")
_HOST_PORT = re.compile(r"^(?:\[[^\]]+\]|[^/:?#]+):(\d+)(?:[/?#]|$)")
_LABEL = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?$")


def _valid_hostname(hostname: str) -> bool:
    if not hostname or hostname.endswith(".."):
        return False

    if ":" in hostname:
        try:
            ipaddress.IPv6Address(hostname)
            return True
        except ipaddress.AddressValueError:
            return False

    try:
        ascii_host = hostname.rstrip(".").encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if not ascii_host or len(ascii_host) > 253:
        return False

    # Accept IPv4 literals and ordinary DNS names, including localhost.
    try:
        ipaddress.IPv4Address(ascii_host)
        return True
    except ipaddress.AddressValueError:
        pass

    labels = ascii_host.split(".")
    return all(0 < len(label) <= 63 and _LABEL.fullmatch(label) for label in labels)


def validate_and_normalize_url(
    value: object, *, max_length: int = DEFAULT_MAX_URL_LENGTH
) -> str:
    """Validate untrusted URL input strings and normalize to a canonical format.

    Normalization Transformations Performed:
    ----------------------------------------
    1.  Whitespace Stripping: Leading and trailing ASCII whitespace is stripped.
    2.  Scheme Defaulting: If the input lacks an explicit scheme (e.g. 'example.com/path'),
        'https://' is prepended by default.
    3.  Protocol-Relative Handling: URLs starting with '//' (e.g. '//example.com') are
        normalized to 'https://example.com'.
    4.  Scheme Lowercasing: The scheme component ('HTTP' or 'HTTPS') is lowercased.
    5.  Preservation of Case & Content: Path casing, query parameters, percent-encoding,
        and fragment strings are preserved as provided to prevent loss of forensic evidence.

    What Normalization Does NOT Do (Non-Transformations):
    ----------------------------------------------------
    - Does NOT convert domain names to lowercase or Punycode automatically (parts.netloc is preserved).
    - Does NOT decode percent-encoded octets in path or query (prevents security-bypass ambiguity).
    - Does NOT reorder, sort, or strip query parameters.
    - Does NOT resolve relative directory traversals (e.g. '/../' segments are not flattened).
    - Does NOT resolve DNS records, connect to remote servers, or verify destination reachability.

    Security & Validation Invariants:
    ---------------------------------
    - String type check: Value must be a non-empty Python str.
    - Length boundary: String length must not exceed max_length (default 2048 chars).
    - Forbidden characters: Control characters (0x00-0x20, 0x7f) and backslashes ('\\')
      are rejected to prevent header injection and path-confusion exploits.
    - Scheme whitelist: Only 'http' and 'https' schemes are accepted. All other protocols
      (e.g., 'javascript:', 'data:', 'file:', 'ftp:') are rejected.
    - Credential rejection: URLs containing userinfo ('user:pass@host') are rejected
      to mitigate credential-phishing lures and credential leaks in server logs.
    - Hostname syntax: Validates that hostnames conform to RFC 1034 / RFC 1123 DNS rules
      or valid IPv4/IPv6 literals. Max hostname length is bounded at 253 characters,
      with individual labels not exceeding 63 characters.
    - Port validation: Explicit ports must parse as numeric integers within the RFC 793
      valid TCP port range (1 to 65535).

    Parameters:
        value: Untrusted user input candidate.
        max_length: Maximum allowed string length in characters (defaults to 2048).

    Returns:
        Normalized canonical URL string (e.g., 'https://example.com/login').

    Raises:
        ValueError: If input is invalid, malformed, unsupported, or exceeds limits.
    """
    if not isinstance(value, str):
        raise ValueError("The 'url' field must be a string.")

    candidate = value.strip()
    if not candidate:
        raise ValueError("Please enter a URL.")
    if len(candidate) > max_length:
        raise ValueError(f"The URL must be {max_length} characters or fewer.")
    if _CONTROL_CHARS.search(candidate) or "\\" in candidate:
        raise ValueError("The URL must not contain spaces, control characters, or backslashes.")

    if candidate.startswith("//"):
        candidate = "https:" + candidate
    elif not candidate.lower().startswith(("http://", "https://")):
        scheme_match = _SCHEME.match(candidate)
        if scheme_match:
            scheme = scheme_match.group(1).lower()
            is_host_port = bool(_HOST_PORT.match(candidate))
            if scheme not in {"http", "https"} and not is_host_port:
                raise ValueError("Only HTTP and HTTPS URLs are supported.")
            if scheme in {"http", "https"}:
                raise ValueError("Enter a complete URL, such as https://example.com.")
        candidate = "https://" + candidate

    try:
        parts = urlsplit(candidate)
        hostname = parts.hostname
        port = parts.port  # Access validates the numeric port range.
    except ValueError as exc:
        raise ValueError("The URL has an invalid hostname or port.") from exc

    if parts.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are supported.")
    if not parts.netloc or not hostname:
        raise ValueError("The URL must include a hostname.")
    if parts.username is not None or parts.password is not None:
        raise ValueError("URLs containing embedded credentials are not supported.")
    if not _valid_hostname(hostname):
        raise ValueError("The hostname format is invalid.")

    # Preserve the original path/query/fragment and netloc, while normalizing scheme.
    return urlunsplit((parts.scheme.lower(), parts.netloc, parts.path, parts.query, parts.fragment))
