"""PhishTrace Conservative Assessment Service.

Translates passive lexical features and C++ DSA engine evidence into a
conservative, principled assessment verdict.

Security & Grounding Mandates:
- Strictly passive analysis: NEVER fetches, resolves, or crawls URLs.
- Never emits 'safe' or 'clean' verdicts. The absence of positive indicators
  does NOT guarantee safety on unlisted, newly registered, or compromised sites.
- Never declares confirmed phishing based solely on generic keywords or
  isolated structural anomalies; assigns 'suspicious' instead to minimize
  false positives (averting the ~40% false-positive rate observed in naive evaluation).
- Never declares confirmed phishing based solely on heuristic similarity or
  brand lookalike candidates (e.g. edit distance <= 2); assigns 'suspicious'
  (high risk) instead to prevent conflating character similarity with malicious intent.
- Assigns 'not_assessed' whenever the C++ engine is unavailable, times out,
  or returns malformed/incomplete evidence.
- Never invents fake probabilities or presents uncalibrated scores as likelihoods.
- Strictly separates observed factual signals from inferred risk categories.
"""
from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import Any

PASSIVE_SAFETY_DISCLAIMER = (
    "PhishTrace performs strictly passive lexical and DSA analysis. "
    "This assessment is not a safety guarantee. Unlisted, newly registered, "
    "or compromised domains cannot be verified without active inspection."
)

PERMITTED_LABELS = {
    "phishing",
    "suspicious",
    "no_threat_indicators_found",
    "not_assessed",
}


@dataclass(frozen=True)
class AssessmentResult:
    """Structured assessment output."""

    label: str
    message: str
    risk_level: str
    reasons: list[str]
    observed_signals: list[str]
    disclaimer: str = PASSIVE_SAFETY_DISCLAIMER

    def to_dict(self) -> dict[str, Any]:
        """Convert to JSON-serializable dictionary."""
        return {
            "label": self.label,
            "message": self.message,
            "risk_level": self.risk_level,
            "reasons": list(self.reasons),
            "observed_signals": list(self.observed_signals),
            "disclaimer": self.disclaimer,
        }


def assess_url(
    url: str,
    features: dict[str, Any],
    engine_available: bool,
    evidence: dict[str, Any] | None,
) -> AssessmentResult:
    """Evaluate URL features and engine evidence using conservative decision policy.

    Parameters:
        url: Normalized URL string.
        features: 15 lexical features extracted from the URL.
        engine_available: Whether the C++ DSA detection engine ran successfully.
        evidence: Verified evidence dictionary conforming to phish_response_v1 schema.

    Returns:
        AssessmentResult with conservative label, qualitative risk level, and observed signals.
    """
    # -------------------------------------------------------------------------
    # Branch 1: Engine Unavailable or Incomplete Evidence
    # -------------------------------------------------------------------------
    if not engine_available or evidence is None:
        return AssessmentResult(
            label="not_assessed",
            message=(
                "URL structure features were extracted, but the phishing detection "
                "engine was unavailable. Automated assessment cannot be performed."
            ),
            risk_level="unknown",
            reasons=[
                "C++ DSA detection engine is unavailable, timed out, or produced incomplete evidence."
            ],
            observed_signals=["engine_unavailable"],
        )

    # Validate evidence structure conforms to expected schema
    if not isinstance(evidence, dict):
        return AssessmentResult(
            label="not_assessed",
            message="Engine evidence structure was invalid or unparsable. Automated assessment cannot be performed.",
            risk_level="unknown",
            reasons=["Malformed evidence object returned by engine bridge."],
            observed_signals=["malformed_evidence"],
        )

    hash_lookup = evidence.get("hash_table_lookup")
    lev_analysis = evidence.get("levenshtein_analysis")
    trie_matches = evidence.get("trie_matches", [])

    if not isinstance(hash_lookup, dict) or not isinstance(lev_analysis, dict) or not isinstance(trie_matches, list):
        return AssessmentResult(
            label="not_assessed",
            message="Evidence fields did not match expected phish_response_v1 schema.",
            risk_level="unknown",
            reasons=["Schema mismatch in core evidence containers."],
            observed_signals=["schema_mismatch"],
        )

    observed_signals: list[str] = []
    reasons: list[str] = []

    # -------------------------------------------------------------------------
    # Branch 2: Local Threat Reference Data Match (Exact Hash Hit)
    # -------------------------------------------------------------------------
    blacklist_matched = bool(hash_lookup.get("matched", False))
    if blacklist_matched:
        matched_key = hash_lookup.get("matched_key") or "domain"
        dataset_category = hash_lookup.get("dataset_category") or "known_malicious"
        observed_signals.append(f"exact_blacklist_hit:{dataset_category}:{matched_key}")
        observed_signals.append(f"reference_list_match:{dataset_category}:{matched_key}")
        reasons.append(
            f"Exact match against local threat reference list ({dataset_category}: {matched_key}). "
            "Note: Reference indicators reflect static local datasets and do not constitute a live verified threat feed."
        )
        return AssessmentResult(
            label="phishing",
            message="Local threat reference match: The URL or domain matches an entry in the local threat reference list.",
            risk_level="high",
            reasons=reasons,
            observed_signals=observed_signals,
        )

    # -------------------------------------------------------------------------
    # Branch 3: Brand Lookalike / Typosquatting (Edit Distance <= 2)
    #
    # Conservative Policy Mandate:
    # An algorithmic similarity heuristic (such as Levenshtein distance <= 2)
    # indicates a brand lookalike candidate warranting caution, but character
    # similarity alone is not definitive proof of malicious intent or active
    # phishing. Therefore, lookalikes are classified as 'suspicious' with 'high'
    # risk, NEVER as confirmed 'phishing'.
    # -------------------------------------------------------------------------
    is_typosquat = bool(lev_analysis.get("is_typosquat_candidate", False))
    target_brand = str(lev_analysis.get("closest_candidate") or "").strip()
    edit_dist = lev_analysis.get("edit_distance")
    similarity = lev_analysis.get("similarity_ratio", 0.0)

    if is_typosquat and target_brand:
        dist_str = f"edit distance {edit_dist}" if edit_dist is not None else "lookalike match"
        observed_signals.append(f"brand_lookalike:{target_brand}:dist={edit_dist}")
        reasons.append(
            f"Heuristic brand lookalike candidate: Domain character sequence is within {dist_str} of reference brand '{target_brand}' "
            f"(similarity ratio: {similarity:.2f}). Algorithmic similarity is not definitive proof of malicious intent, "
            "but represents an unverified brand lookalike candidate classified as suspicious (high risk) rather than confirmed phishing."
        )
        return AssessmentResult(
            label="suspicious",
            message=f"Suspected brand lookalike: Domain exhibits character sequence similarity to '{target_brand}'. Character similarity alone is not definitive proof of malicious intent.",
            risk_level="high",
            reasons=reasons,
            observed_signals=observed_signals,
        )

    # -------------------------------------------------------------------------
    # Branch 4: Deceptive Infrastructure with Credential Keywords
    # -------------------------------------------------------------------------
    is_ip_host = bool(features.get("hostname_is_ip_address", False))
    is_nonstandard_port = bool(features.get("uses_nonstandard_port", False))
    trie_count = len(trie_matches)

    if (is_ip_host or is_nonstandard_port) and trie_count >= 1:
        infra_type = "Raw IP address host" if is_ip_host else "Non-standard port"
        patterns = [m.get("pattern", "auth") for m in trie_matches if isinstance(m, dict)]
        observed_signals.append(f"deceptive_infrastructure:{infra_type.lower()}:keywords={len(patterns)}")
        reasons.append(
            f"{infra_type} hosting authentication or credential endpoints (matched patterns: {', '.join(patterns[:3])}). "
            "Structural anomalies alone do not prove malicious intent."
        )
        return AssessmentResult(
            label="suspicious",
            message="Suspicious infrastructure: Authentication endpoints hosted on a raw IP address or non-standard port warrant elevated caution.",
            risk_level="high",
            reasons=reasons,
            observed_signals=observed_signals,
        )

    # -------------------------------------------------------------------------
    # Branch 5: Suspicious Heuristics (Conservative: NOT Confirmed Phishing)
    #
    # Crucial Lesson from Phase 4/Held-Out Evaluation:
    # Multiple keywords or structural anomalies alone produce a ~40% false-positive
    # rate when applied to legitimate authentication portals (e.g. university SSO,
    # credit union banking, government portals).
    #
    # Therefore, we classify these as 'suspicious' rather than 'phishing'.
    # -------------------------------------------------------------------------
    heuristic_triggers: list[str] = []

    if trie_count >= 2:
        patterns = [m.get("pattern", "") for m in trie_matches if isinstance(m, dict)]
        heuristic_triggers.append(
            f"Multiple suspicious keyword patterns detected in URL ({', '.join(patterns[:4])})."
        )
        observed_signals.append(f"multiple_keywords:{trie_count}")

    if is_ip_host:
        heuristic_triggers.append("Direct IP address host without registered domain name.")
        observed_signals.append("raw_ip_host")

    if is_nonstandard_port:
        heuristic_triggers.append("Non-standard network service port.")
        observed_signals.append("nonstandard_port")

    has_punycode = bool(features.get("has_punycode_label", False))
    if has_punycode:
        heuristic_triggers.append("Internationalized Domain Name (Punycode 'xn--') label present.")
        observed_signals.append("punycode_domain")

    has_at_symbol = bool(features.get("has_at_symbol", False))
    if has_at_symbol:
        heuristic_triggers.append("Embedded user credentials (@ symbol) in URL authority.")
        observed_signals.append("embedded_at_symbol")

    has_percent = bool(features.get("has_percent_encoding", False))
    if has_percent and trie_count >= 1:
        heuristic_triggers.append("Percent-encoded characters combined with credential keywords in path.")
        observed_signals.append("encoded_keyword_path")

    if heuristic_triggers:
        reasons.extend(heuristic_triggers)
        return AssessmentResult(
            label="suspicious",
            message=(
                "Suspicious characteristics detected: URL exhibits heuristic indicators "
                "warranting caution, but structural indicators alone are not proof of malicious intent."
            ),
            risk_level="medium",
            reasons=reasons,
            observed_signals=observed_signals,
        )

    # -------------------------------------------------------------------------
    # Branch 6: Isolated Benign Keyword on Standard Domain
    # -------------------------------------------------------------------------
    if trie_count == 1:
        pattern = trie_matches[0].get("pattern", "auth") if isinstance(trie_matches[0], dict) else "auth"
        observed_signals.append(f"isolated_auth_keyword:{pattern}")
        reasons.append(
            f"Single standard authentication keyword ('{pattern}') on standard registered domain."
        )
        return AssessmentResult(
            label="no_threat_indicators_found",
            message=(
                f"No threat indicators detected. Single authentication keyword ('{pattern}') "
                "on standard domain is consistent with normal portal infrastructure. "
                "This is not a guarantee of safety."
            ),
            risk_level="low",
            reasons=reasons,
            observed_signals=observed_signals,
        )

    # -------------------------------------------------------------------------
    # Branch 7: Clean / No Threat Indicators Found
    # -------------------------------------------------------------------------
    observed_signals.append("no_passive_threat_markers")
    reasons.append(
        "No known threat indicators, brand lookalikes, or suspicious lexical markers were detected by passive DSA inspection."
    )
    return AssessmentResult(
        label="no_threat_indicators_found",
        message=(
            "No threat indicators found: Passive inspection did not match any known malicious indicators, "
            "brand lookalikes, or suspicious patterns. This is not a safety verdict."
        ),
        risk_level="none",
        reasons=reasons,
        observed_signals=observed_signals,
    )

