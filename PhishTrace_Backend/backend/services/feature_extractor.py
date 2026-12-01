"""Extract descriptive URL features for PhishTrace.

These features are deterministic, passive, lexical measurements extracted from the URL
string structure. They do NOT constitute a phishing verdict, risk score, or safety proof.
Absence of suspicious lexical features does NOT imply that a URL is benign.
"""
from __future__ import annotations

import ipaddress
from typing import Any
from urllib.parse import parse_qsl, urlsplit


def extract_url_features(normalized_url: str) -> dict[str, int | bool]:
    """Extract 15 passive lexical and structural features from a normalized URL.

    All features are derived deterministically from the URL string without network
    access, DNS resolution, or remote destination fetching.

    Features Extracted:
    -------------------
    1.  url_length (int, >= 0):
        Total character count of the normalized URL string. Phishing URLs often use
        excessively long paths or parameters to obscure the true domain in mobile
        browsers or encode state.

    2.  hostname_length (int, >= 0, <= 253):
        Total character count of the extracted hostname. Unusually long hostnames
        frequently indicate domain spoofing or deeply nested subdomain abuse.

    3.  dot_count (int, >= 0):
        Count of period ('.') characters across the entire URL. Multiple dots in
        the hostname or path often indicate subdomain proliferation or extension
        masking (e.g. 'paypal.com.account-update.info').

    4.  hyphen_count (int, >= 0):
        Count of hyphen ('-') characters in the URL. Hyphens are frequently used
        in brand-spoofing domains (e.g. 'login-apple-support.test') to construct
        lookalike names without triggering exact-match brand detection.

    5.  digit_count (int, >= 0):
        Count of numeric digits ('0'-'9') in the URL string. Phishing campaigns
        frequently embed random hashes, dates, or numeric tokens in domains and paths.

    6.  subdomain_count (int, >= 0):
        Heuristic subdomain count calculated as max(0, len(labels) - 2), where
        labels are dot-separated hostname components. Note: This heuristic assumes
        standard single-label top-level domains and does not evaluate multi-part
        public suffixes (e.g., '.co.uk' or '.ac.in') via the Public Suffix List.

    7.  uses_https (bool):
        True if the URL scheme is 'https' (case-insensitive), False if 'http'.
        Note: Modern phishing campaigns commonly use free automated TLS certificates;
        HTTPS guarantees encryption in transit, never destination trustworthiness.

    8.  hostname_is_ip_address (bool):
        True if the hostname parses as a valid IPv4 or IPv6 address literal via
        ipaddress.ip_address. Direct IP addresses in links are common in automated
        attacks to bypass domain-name registration and reputation tracking.

    9.  has_at_symbol (bool):
        True if the '@' character appears in parts.netloc. While embedded user
        credentials ('user:pass@host') are rejected during pre-validation, this
        feature checks the network location component for legacy credential delimiters.

    10. has_punycode_label (bool):
        True if any dot-separated hostname label begins with 'xn--', the ASCII
        Compatible Encoding (ACE) prefix for Internationalized Domain Names (IDNs).
        Punycode can be used in homograph attacks to imitate ASCII brand names using
        visually identical Unicode characters.

    11. uses_nonstandard_port (bool):
        True if an explicit port number is present in the URL that is neither 80
        (default HTTP) nor 443 (default HTTPS). Unusual ports often signal rogue
        services or temporary compromised servers.

    12. query_parameter_count (int, >= 0):
        Count of key-value pairs parsed from the URL query string via parse_qsl.
        Phishing lures frequently use query parameters to carry victim identifiers,
        one-time tokens, or open-redirect targets.

    13. path_segment_count (int, >= 0):
        Number of non-empty slash-separated path components. Deep folder hierarchies
        are often used to mimic complex enterprise authentication portals.

    14. has_percent_encoding (bool):
        True if the '%' character appears in the URL, indicating percent-encoded
        hex sequences. Attackers often use percent-encoding to evade simple keyword
        pattern matching.

    15. has_fragment (bool):
        True if a URI fragment identifier ('#...') is present. Fragments are
        processed exclusively on the client side and are sometimes abused to pass
        state to client-side phishing redirection scripts.

    Parameters:
        normalized_url: Pre-validated, canonical URL string with scheme and host.

    Returns:
        Dictionary mapping all 15 feature names to their computed boolean or integer values.
    """
    parts = urlsplit(normalized_url)
    hostname = parts.hostname or ""
    hostname_without_dot = hostname.rstrip(".")
    labels = hostname_without_dot.split(".") if hostname_without_dot else []

    try:
        ipaddress.ip_address(hostname)
        host_is_ip = True
    except ValueError:
        host_is_ip = False

    try:
        port = parts.port
    except ValueError:
        port = None  # Normally excluded by URL validation; defensive fallback.

    query_parameters = parse_qsl(parts.query, keep_blank_values=True)
    return {
        "url_length": len(normalized_url),
        "hostname_length": len(hostname),
        "dot_count": normalized_url.count("."),
        "hyphen_count": normalized_url.count("-"),
        "digit_count": sum(char.isdigit() for char in normalized_url),
        "subdomain_count": max(0, len(labels) - 2),
        "uses_https": parts.scheme.lower() == "https",
        "hostname_is_ip_address": host_is_ip,
        "has_at_symbol": "@" in parts.netloc,
        "has_punycode_label": any(label.lower().startswith("xn--") for label in labels),
        "uses_nonstandard_port": port is not None and port not in {80, 443},
        "query_parameter_count": len(query_parameters),
        "path_segment_count": len([segment for segment in parts.path.split("/") if segment]),
        "has_percent_encoding": "%" in normalized_url,
        "has_fragment": bool(parts.fragment),
    }
