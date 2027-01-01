"""Multi-layer phishing URL decision engine combining overrides, threat intel, and ML."""

from __future__ import annotations

import hashlib
import json
import math
import numbers
import uuid
from datetime import datetime, timezone
from typing import Any

from .config import Settings
from .database import DetectionDatabase
from .explain import explain_random_forest_prediction
from .features import (
    FEATURE_NAMES,
    apply_fragment_policy,
    extract_url_features,
    resolve_and_validate_preprocessing_contract,
)
from .model import EXPERIMENTAL_MODEL_WARNING, ProductionModelState, score_url_features
from .reputation import ReputationCheck, ReputationProvider
from .security import ValidatedURL

LOW_RISK_ML_DISCLAIMER = (
    "Low ML lexical risk score indicates fewer syntactic phishing indicators; "
    "it is not proof that the URL is safe or benign."
)
LOW_RISK_UNVERIFIED_REPUTATION_DISCLAIMER = (
    "Low ML lexical risk score indicates fewer syntactic phishing indicators, and "
    "independent threat-intelligence verification was unavailable/not configured; "
    "this is not proof that the URL is safe or benign."
)
HIGH_RISK_ML_DISCLAIMER = (
    "Flagged as high risk by ML lexical analysis only (not verified threat intelligence)."
)
UNCERTAIN_MODEL_UNAVAILABLE_DISCLAIMER = (
    "No approved production ML model is loaded and no verified threat-intelligence "
    "verdict was available; treat this URL cautiously rather than assuming it is safe."
)
UNCERTAIN_DISCLAIMER = (
    "URL risk is uncertain based on available signals; low or moderate scores are "
    "never proof of safety."
)
VERIFIED_THREAT_DISCLAIMER = (
    "Confirmed malicious by independent threat intelligence."
)
BLOCKLIST_DISCLAIMER = (
    "Blocked by an explicit administrative blocklist rule."
)
ALLOWLIST_DISCLAIMER = (
    "Allowed by an explicit administrative allowlist rule (no malicious threat-intel match observed)."
)

# Authoritative ML phishing-probability -> display verdict mapping thresholds:
#   probability >= 0.90         -> "HIGH RISK"
#   0.10 < probability < 0.90   -> "MODERATE"
#   probability <= 0.10         -> "LOW RISK"
#   missing or invalid          -> "UNVERIFIED"
ML_HIGH_RISK_THRESHOLD = 0.90
ML_LOW_RISK_THRESHOLD = 0.10


def classify_ml_probability(
    probability: float | None,
    *,
    high_threshold: float = ML_HIGH_RISK_THRESHOLD,
    low_threshold: float = ML_LOW_RISK_THRESHOLD,
) -> str:
    """Map an ML phishing probability (P(class=1)) to its display verdict label.

    Returns ``"UNVERIFIED"`` for ``None``, booleans, non-numeric values,
    ``NaN``, infinities, or values outside ``[0.0, 1.0]``.
    """
    if (
        probability is None
        or isinstance(probability, bool)
        or not isinstance(probability, numbers.Real)
    ):
        return "UNVERIFIED"
    numeric = float(probability)
    if not math.isfinite(numeric) or numeric < 0.0 or numeric > 1.0:
        return "UNVERIFIED"
    if numeric >= high_threshold:
        return "HIGH RISK"
    if numeric <= low_threshold:
        return "LOW RISK"
    return "MODERATE"


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _extract_lexical_evidence(features: dict[str, int | float]) -> list[dict[str, Any]]:
    evidence: list[dict[str, Any]] = []
    if features["has_ip_address"] == 1:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "ip_literal_host",
                "detail": "Hostname is a literal or obfuscated IP address.",
                "value": 1,
            }
        )
    if features["has_punycode"] == 1:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "punycode_label",
                "detail": "Hostname contains an IDN ACE (xn--) punycode label.",
                "value": 1,
            }
        )
    if features["brand_impersonation_indicator"] == 1:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "brand_lookalike",
                "detail": "Hostname or userinfo resembles a monitored brand outside its allowlisted domains.",
                "value": 1,
            }
        )
    if features["at_symbol_count"] > 0:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "at_symbol_present",
                "detail": "URL contains '@' symbol (potential userinfo host obfuscation).",
                "value": int(features["at_symbol_count"]),
            }
        )
    if features["suspicious_tld"] == 1:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "suspicious_tld",
                "detail": "Public suffix belongs to a TLD frequently abused in phishing campaigns.",
                "value": 1,
            }
        )
    if features["suspicious_keyword_count"] > 0:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "suspicious_keywords",
                "detail": "URL contains phishing-associated lexical keyword(s).",
                "value": int(features["suspicious_keyword_count"]),
            }
        )
    if features["subdomain_count"] >= 3:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "deep_subdomain_nesting",
                "detail": "Hostname has 3 or more subdomain labels.",
                "value": int(features["subdomain_count"]),
            }
        )
    return evidence


def _has_high_severity_lexical_signal(features: dict[str, int | float]) -> bool:
    return bool(
        features["has_ip_address"] == 1
        or features["has_punycode"] == 1
        or features["brand_impersonation_indicator"] == 1
        or features["at_symbol_count"] > 0
    )


def _provider_signature(provider: ReputationProvider) -> str | None:
    """Stable identifier for cache keying across reputation configurations.

    Returns ``None`` for opaque custom providers without a ``cache_id`` attribute
    so mutable/mock providers never serve stale cached verdicts across changes.
    """
    if hasattr(provider, "cache_id"):
        return str(getattr(provider, "cache_id"))
    cls_name = type(provider).__name__
    if cls_name == "NotConfiguredReputationProvider":
        return cls_name
    if hasattr(provider, "feed_path"):
        feed_path = getattr(provider, "feed_path")
        try:
            st = feed_path.stat()
            stamp = f"{st.st_mtime_ns}:{st.st_size}"
        except OSError:
            stamp = "missing"
        return f"{cls_name}({feed_path}:{stamp})"
    if hasattr(provider, "providers"):
        parts: list[str] = []
        for sub in getattr(provider, "providers"):
            sig = _provider_signature(sub)
            if sig is None:
                return None
            parts.append(sig)
        return f"{cls_name}({','.join(parts)})"
    if hasattr(provider, "api_key"):
        key_hash = hashlib.sha256(str(getattr(provider, "api_key")).encode("utf-8")).hexdigest()[:8]
        return f"{cls_name}(key:{key_hash})"
    return None


def build_scan_cache_key(
    normalized_url: str,
    model_state: ProductionModelState,
    settings: Settings,
    reputation_provider: ReputationProvider,
) -> str | None:
    """Compute a deterministic cache key scoped to URL, model, thresholds, and provider."""
    provider_sig = _provider_signature(reputation_provider)
    if provider_sig is None:
        return None
    try:
        contract = resolve_and_validate_preprocessing_contract(
            model_state.metadata, allow_legacy_missing=True
        )
    except ValueError:
        return None
    key_payload = {
        "normalized_url": normalized_url,
        "model_status": model_state.status,
        "is_experimental": bool(getattr(model_state, "is_experimental", False)),
        "model_sha256": model_state.model_sha256,
        "feature_names": list(FEATURE_NAMES),
        "preprocessing_contract": contract,
        "high_risk_threshold": settings.high_risk_threshold,
        "low_risk_threshold": settings.low_risk_threshold,
        "reputation_provider": provider_sig,
    }
    encoded = json.dumps(key_payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _build_explanation_summary(
    *,
    verdict: str,
    decision_source: str,
    reputation: ReputationCheck,
    ml_risk_score: float | None,
    ml_explanation: dict[str, Any] | None,
    allow_hit: dict[str, Any] | None,
    block_hit: dict[str, Any] | None,
    evidence: list[dict[str, Any]],
    is_experimental_ml: bool = False,
) -> str:
    """Construct a plain-English explanation summary faithful to the decision source."""
    if decision_source == "threat_intelligence":
        threat = reputation.threat_type or "malicious"
        provider = reputation.provider or "independent threat intelligence"
        msg = f"High risk (verified threat intelligence): {provider} reported '{threat}'."
        if allow_hit is not None:
            msg += (
                f" An existing allowlist rule for {allow_hit['entry_value']} was "
                "overridden because confirmed malicious threat intelligence takes priority."
            )
        return msg
    if decision_source == "blocklist_override" and block_hit is not None:
        return (
            f"High risk (blocklist override): matched {block_hit['match_type']} "
            f"'{block_hit['entry_value']}' ({block_hit['reason']})."
        )
    if decision_source == "allowlist_override" and allow_hit is not None:
        return (
            f"Low risk (allowlist override): matched {allow_hit['match_type']} "
            f"'{allow_hit['entry_value']}' ({allow_hit['reason']}) with no malicious "
            "threat-intelligence match."
        )
    if ml_risk_score is None:
        return (
            "Uncertain (model unavailable): no approved production ML model is loaded "
            f"and threat-intelligence status is '{reputation.status}'."
        )
    if decision_source == "policy_fallback" and is_experimental_ml:
        base = (
            "[EXPERIMENTAL / NOT PRODUCTION-READY] Uncertain (advisory experimental ML): "
            f"raw ML lexical score {ml_risk_score:.2f} (reputation status: {reputation.status}). "
            "Experimental ML scores are advisory only and never produce confirmed phishing or safe verdicts."
        )
        if ml_explanation and ml_explanation.get("summary"):
            return f"{base} {ml_explanation['summary']}"
        return base
    if decision_source == "policy_fallback":
        return (
            f"Uncertain (policy escalation): ML lexical risk score was {ml_risk_score:.2f}, "
            f"but reputation is '{reputation.status}' and high-severity lexical indicators "
            "were detected."
        )

    prefix = f"Verdict '{verdict}' from ML lexical risk score {ml_risk_score:.2f}"
    if reputation.status == "clean":
        prefix += f" (with no match from {reputation.provider or 'reputation check'})"
    else:
        prefix += f" (reputation status: {reputation.status})"

    if ml_explanation and ml_explanation.get("summary"):
        return f"{prefix}. {ml_explanation['summary']}"
    if evidence:
        codes = ", ".join(item["code"] for item in evidence[:3])
        return f"{prefix}. Notable signals: {codes}."
    return f"{prefix}."


def evaluate_url(
    validated: ValidatedURL,
    *,
    db: DetectionDatabase,
    reputation_provider: ReputationProvider,
    model_state: ProductionModelState,
    settings: Settings,
    client_source: str = "api",
) -> dict[str, Any]:
    """Run the layered decision pipeline with caching, exact ML explanations, and history."""
    scan_id = str(uuid.uuid4())
    created_at = _utc_now_iso()
    thresholds = {
        "high_risk_threshold": settings.high_risk_threshold,
        "low_risk_threshold": settings.low_risk_threshold,
    }

    cache_key = build_scan_cache_key(
        validated.normalized_url,
        model_state,
        settings,
        reputation_provider,
    )
    if cache_key is not None and settings.cache_ttl_seconds > 0.0 and settings.cache_max_entries > 0:
        cache_hit = db.get_cached_verdict(cache_key)
        if cache_hit is not None:
            cached_payload, age_seconds = cache_hit
            response_payload = dict(cached_payload)
            response_payload["scan_id"] = scan_id
            response_payload["submitted_url"] = validated.submitted_url
            response_payload["created_at"] = created_at
            response_payload["cached"] = True
            response_payload["cache_age_seconds"] = round(age_seconds, 4)
            response_payload["cache_ttl_seconds"] = settings.cache_ttl_seconds
            db.record_scan(
                {
                    "scan_id": scan_id,
                    "submitted_url": validated.submitted_url,
                    "normalized_url": response_payload["normalized_url"],
                    "group_domain": response_payload["group_domain"],
                    "verdict": response_payload["verdict"],
                    "recommended_action": response_payload["recommended_action"],
                    "decision_source": response_payload["decision_source"],
                    "is_verified_threat_intel": response_payload["is_verified_threat_intel"],
                    "ml_risk_score": response_payload["ml_assessment"]["ml_risk_score"],
                    "model_id": response_payload["ml_assessment"]["model_id"],
                    "model_sha256": response_payload["ml_assessment"]["model_sha256"],
                    "reputation_status": response_payload["reputation"]["status"],
                    "reputation_provider": response_payload["reputation"]["provider"],
                    "client_source": client_source,
                    "thresholds": thresholds,
                    "evidence": response_payload["evidence"],
                    "explanation_summary": response_payload["explanation_summary"],
                    "ml_explanation": response_payload["ml_explanation"],
                    "cached": True,
                    "safety_disclaimer": response_payload["safety_disclaimer"],
                    "created_at": created_at,
                }
            )
            return response_payload

    features = extract_url_features(validated.normalized_url)
    evidence = _extract_lexical_evidence(features)

    if validated.is_non_public_ip:
        evidence.append(
            {
                "category": "lexical_feature",
                "code": "non_public_ip_host",
                "detail": "Hostname resolves syntactically to a private/loopback/reserved IP range.",
                "value": validated.hostname,
            }
        )

    # Layer 1 & 2 lookups: always evaluate threat intel alongside lists so a
    # confirmed malicious threat-intel hit can NEVER be suppressed by an allowlist.
    block_hit = db.find_matching_entry(
        "blocklist",
        validated.normalized_url,
        validated.group_domain,
        validated.hostname,
    )
    reputation: ReputationCheck = reputation_provider.check_url(
        validated.normalized_url, validated.group_domain
    )
    allow_hit = db.find_matching_entry(
        "allowlist",
        validated.normalized_url,
        validated.group_domain,
        validated.hostname,
    )

    if reputation.status == "malicious":
        evidence.append(
            {
                "category": "threat_intel",
                "code": "threat_intel_malicious",
                "detail": reputation.note or "Matched independent threat intelligence.",
                "value": reputation.threat_type or "MALICIOUS",
            }
        )
    elif reputation.status == "clean":
        evidence.append(
            {
                "category": "threat_intel",
                "code": "threat_intel_clean",
                "detail": reputation.note or "No threat-intelligence match.",
                "value": reputation.provider,
            }
        )
    else:
        evidence.append(
            {
                "category": "threat_intel",
                "code": f"reputation_{reputation.status}",
                "detail": reputation.note or f"Reputation check status: {reputation.status}.",
                "value": reputation.status,
            }
        )

    # Compute ML risk score & exact tree-path explanation when a verified
    # production model OR explicitly opt-in experimental model is loaded.
    ml_risk_score: float | None = None
    ml_explanation: dict[str, Any] | None = None
    ml_caveat: str | None = None
    is_experimental_ml = False
    invalid_probability = False
    probability_orientation: str | None = None
    if model_state.available and model_state.model is not None and model_state.metadata is not None:
        is_experimental_ml = bool(
            getattr(model_state, "is_experimental", False)
            or model_state.metadata.get("production_ready") is not True
        )
        # Apply the loaded model's explicit fragment policy solely to ML feature
        # extraction while keeping validated.normalized_url intact for browser
        # navigation, list matching, threat intel, and rule-based lexical evidence.
        model_contract = resolve_and_validate_preprocessing_contract(
            model_state.metadata, allow_legacy_missing=True
        )
        ml_url = apply_fragment_policy(
            validated.normalized_url, model_contract["fragment_policy"]
        )
        ml_features = (
            features
            if ml_url == validated.normalized_url
            else extract_url_features(ml_url)
        )
        try:
            ml_risk_score = score_url_features(
                ml_features, model_state.model, model_state.metadata
            )
            probability_orientation = "phishing_class_1"
        except ValueError as exc:
            invalid_probability = True
            ml_risk_score = None
            ml_caveat = (
                f"ML model returned an invalid probability ({exc}); "
                "verdict downgraded to UNVERIFIED rather than LOW RISK."
            )
            evidence.append(
                {
                    "category": "model_caveat",
                    "code": "invalid_ml_probability",
                    "detail": ml_caveat,
                    "value": None,
                }
            )
        if ml_risk_score is not None:
            model_features = model_state.metadata.get("feature_names") or list(FEATURE_NAMES)
            if hasattr(model_state.model, "estimators_"):
                ml_explanation = explain_random_forest_prediction(
                    ml_features, model_state.model, model_features
                )
        if is_experimental_ml:
            ml_caveat = (
                f"{EXPERIMENTAL_MODEL_WARNING} {ml_caveat}"
                if invalid_probability and ml_caveat
                else EXPERIMENTAL_MODEL_WARNING
            )
            evidence.append(
                {
                    "category": "model_caveat",
                    "code": "experimental_model_active",
                    "detail": EXPERIMENTAL_MODEL_WARNING,
                    "value": model_state.model_id or "experimental",
                }
            )
        elif not invalid_probability and model_state.metadata.get("warning"):
            ml_caveat = str(model_state.metadata["warning"])
    else:
        ml_caveat = (
            model_state.reason
            or "No approved production model is available; ML scoring skipped."
        )
        evidence.append(
            {
                "category": "model_caveat",
                "code": "model_unavailable",
                "detail": ml_caveat,
                "value": model_state.status,
            }
        )

    ml_verdict = classify_ml_probability(ml_risk_score)
    ml_prob_percent = (
        round(ml_risk_score * 100.0, 1) if ml_risk_score is not None else None
    )
    has_critical_rule = (
        _has_high_severity_lexical_signal(features) or validated.is_non_public_ip
    )

    is_verified_threat_intel = reputation.status == "malicious"

    # Precedence resolution:
    # 1. Confirmed malicious threat intel (never overridden by allowlist)
    # 2. Explicit blocklist override
    # 3. Explicit allowlist override (only when not malicious in threat intel)
    # 4. ML model + fail-safe reputation policy (or policy_fallback if model_unavailable)
    if is_verified_threat_intel:
        if allow_hit is not None:
            evidence.append(
                {
                    "category": "override",
                    "code": "allowlist_overridden_by_threat_intel",
                    "detail": (
                        f"Matching allowlist entry ({allow_hit['match_type']}="
                        f"{allow_hit['entry_value']}) was ignored because independent "
                        "threat intelligence confirmed the URL as malicious."
                    ),
                    "value": allow_hit["entry_value"],
                }
            )
        if block_hit is not None:
            evidence.append(
                {
                    "category": "override",
                    "code": "blocklist_match",
                    "detail": f"Also matched blocklist: {block_hit['reason']}",
                    "value": block_hit["entry_value"],
                }
            )
        verdict = "high_risk"
        recommended_action = "block"
        decision_source = "threat_intelligence"
        safety_disclaimer = VERIFIED_THREAT_DISCLAIMER

    elif block_hit is not None:
        evidence.append(
            {
                "category": "override",
                "code": "blocklist_match",
                "detail": (
                    f"Matched blocklist ({block_hit['match_type']}={block_hit['entry_value']}): "
                    f"{block_hit['reason']}"
                ),
                "value": block_hit["entry_value"],
            }
        )
        verdict = "high_risk"
        recommended_action = "block"
        decision_source = "blocklist_override"
        safety_disclaimer = BLOCKLIST_DISCLAIMER

    elif allow_hit is not None:
        evidence.append(
            {
                "category": "override",
                "code": "allowlist_match",
                "detail": (
                    f"Matched allowlist ({allow_hit['match_type']}={allow_hit['entry_value']}): "
                    f"{allow_hit['reason']}"
                ),
                "value": allow_hit["entry_value"],
            }
        )
        verdict = "low_risk"
        recommended_action = "allow"
        decision_source = "allowlist_override"
        safety_disclaimer = ALLOWLIST_DISCLAIMER

    elif ml_risk_score is None:
        verdict = "uncertain"
        recommended_action = "caution"
        decision_source = "policy_fallback"
        safety_disclaimer = UNCERTAIN_MODEL_UNAVAILABLE_DISCLAIMER

    elif is_experimental_ml:
        # Pure advisory policy (Phase 3 Option 1): preserve the original raw
        # ml_risk_score and reconciled explanation, but never let an unapproved
        # experimental model produce definitive allow or phishing/warn verdicts.
        if ml_risk_score >= settings.high_risk_threshold:
            advisory_band = "high_risk_band"
        elif ml_risk_score >= settings.low_risk_threshold:
            advisory_band = "uncertain_band"
        else:
            advisory_band = "low_risk_band"

        evidence.append(
            {
                "category": "model_caveat",
                "code": "experimental_ml_advisory_signal",
                "detail": (
                    f"Advisory experimental ML risk score is {ml_risk_score:.4f} "
                    f"({advisory_band}; reputation='{reputation.status}'). Due to "
                    "known bare-HTTPS-homepage shortcut bias (false positives on "
                    "path/query/HTTP URLs and missed bare-HTTPS phishing), this "
                    "score is advisory only and never produces definitive allow or "
                    "phishing verdicts."
                ),
                "value": ml_risk_score,
            }
        )
        verdict = "uncertain"
        recommended_action = "caution"
        decision_source = "policy_fallback"
        safety_disclaimer = (
            f"EXPERIMENTAL / NOT PRODUCTION-READY: {UNCERTAIN_DISCLAIMER} "
            f"Raw experimental ML score ({ml_risk_score:.2f}, {advisory_band}) is "
            "advisory only due to known bare-HTTPS-homepage shortcut bias "
            "(production_ready=false) and must not be treated as a confirmed "
            "phishing verdict or proof of safety."
        )

    elif ml_risk_score >= settings.high_risk_threshold:
        verdict = "high_risk"
        recommended_action = "warn"
        decision_source = (
            "ml_plus_reputation" if reputation.status == "clean" else "ml_model"
        )
        safety_disclaimer = HIGH_RISK_ML_DISCLAIMER

    elif ml_risk_score >= settings.low_risk_threshold:
        verdict = "uncertain"
        recommended_action = "caution"
        decision_source = (
            "ml_plus_reputation" if reputation.status == "clean" else "ml_model"
        )
        safety_disclaimer = UNCERTAIN_DISCLAIMER

    else:
        # ml_risk_score < low_risk_threshold: never treat low ML score as proof of safety.
        if reputation.status != "clean" and _has_high_severity_lexical_signal(features):
            evidence.append(
                {
                    "category": "model_caveat",
                    "code": "low_ml_escalated_unverified_reputation",
                    "detail": (
                        "Low ML score escalated to uncertain because high-severity "
                        "lexical indicators are present while threat intelligence is "
                        f"{reputation.status}."
                    ),
                    "value": ml_risk_score,
                }
            )
            verdict = "uncertain"
            recommended_action = "caution"
            decision_source = "policy_fallback"
            safety_disclaimer = UNCERTAIN_DISCLAIMER
        elif reputation.status == "clean":
            verdict = "low_risk"
            recommended_action = "allow"
            decision_source = "ml_plus_reputation"
            safety_disclaimer = LOW_RISK_ML_DISCLAIMER
        else:
            verdict = "low_risk"
            recommended_action = "allow"
            decision_source = "ml_model"
            safety_disclaimer = LOW_RISK_UNVERIFIED_REPUTATION_DISCLAIMER

    # Compute authoritative UI display verdict, source category, and override flag
    # using the backend's exact ML probability thresholds (0.10 / 0.90) while
    # preserving all security overrides and fail-closed UNVERIFIED semantics.
    override_applied = False
    if decision_source in {"threat_intelligence", "blocklist_override"}:
        display_verdict = "HIGH RISK"
        override_applied = True
        verdict_source_category = (
            "ml_and_rules" if ml_risk_score is not None else "security_rules"
        )
    elif decision_source == "allowlist_override":
        display_verdict = "LOW RISK"
        override_applied = True
        verdict_source_category = (
            "ml_and_rules" if ml_risk_score is not None else "security_rules"
        )
    elif ml_risk_score is None or ml_verdict == "UNVERIFIED":
        display_verdict = "UNVERIFIED"
        verdict_source_category = "security_rules" if has_critical_rule else "unavailable"
    elif ml_verdict == "LOW RISK" and has_critical_rule:
        # Critical lexical/security rule detection always overrides ML LOW RISK
        # (including experimental low-risk predictions).
        display_verdict = "MODERATE"
        override_applied = True
        verdict_source_category = "ml_and_rules"
        if not any(
            ev["code"] in {
                "low_ml_escalated_unverified_reputation",
                "critical_rule_override_on_low_ml",
            }
            for ev in evidence
        ):
            evidence.append(
                {
                    "category": "model_caveat",
                    "code": "critical_rule_override_on_low_ml",
                    "detail": (
                        "ML phishing probability was <= 10% (LOW RISK), but critical "
                        "rule-based security indicator(s) overrode it to MODERATE."
                    ),
                    "value": ml_risk_score,
                }
            )
    elif is_experimental_ml:
        # Experimental/non-production models never produce a verified final
        # security assessment on their own. Preserve the raw probability and
        # threshold-mapped ml_verdict separately, while keeping the overall
        # security assessment UNVERIFIED / CAUTION.
        display_verdict = "UNVERIFIED"
        verdict_source_category = "ml_and_rules" if has_critical_rule else "ml"
    else:
        display_verdict = ml_verdict
        verdict_source_category = (
            "ml_and_rules"
            if (reputation.status == "clean" or has_critical_rule)
            else "ml"
        )

    explanation_summary = _build_explanation_summary(
        verdict=verdict,
        decision_source=decision_source,
        reputation=reputation,
        ml_risk_score=ml_risk_score,
        ml_explanation=ml_explanation,
        allow_hit=allow_hit,
        block_hit=block_hit,
        evidence=evidence,
        is_experimental_ml=is_experimental_ml,
    )
    if (
        is_experimental_ml
        and decision_source in {"ml_model", "ml_plus_reputation", "policy_fallback"}
        and not safety_disclaimer.startswith("EXPERIMENTAL / NOT PRODUCTION-READY:")
    ):
        safety_disclaimer = (
            f"EXPERIMENTAL / NOT PRODUCTION-READY: {safety_disclaimer} "
            "This prediction came from a benchmark-only model with known "
            "bare-HTTPS-homepage shortcut bias (production_ready=false) and "
            "must not be treated as verified security protection."
        )
    if (
        is_experimental_ml
        and decision_source in {"ml_model", "ml_plus_reputation", "policy_fallback"}
        and not explanation_summary.startswith("[EXPERIMENTAL / NOT PRODUCTION-READY]")
    ):
        explanation_summary = f"[EXPERIMENTAL / NOT PRODUCTION-READY] {explanation_summary}"

    response_payload: dict[str, Any] = {
        "scan_id": scan_id,
        "submitted_url": validated.submitted_url,
        "normalized_url": validated.normalized_url,
        "group_domain": validated.group_domain,
        "verdict": verdict,
        "display_verdict": display_verdict,
        "recommended_action": recommended_action,
        "decision_source": decision_source,
        "verdict_source_category": verdict_source_category,
        "override_applied": override_applied,
        "is_verified_threat_intel": is_verified_threat_intel,
        "safety_disclaimer": safety_disclaimer,
        "explanation_summary": explanation_summary,
        "cached": False,
        "cache_age_seconds": None,
        "cache_ttl_seconds": (
            settings.cache_ttl_seconds
            if settings.cache_ttl_seconds > 0.0 and settings.cache_max_entries > 0
            else None
        ),
        "reputation": {
            "status": reputation.status,
            "provider": reputation.provider,
            "threat_type": reputation.threat_type,
            "checked_at": reputation.checked_at,
            "note": reputation.note,
        },
        "ml_assessment": {
            "available": model_state.available,
            "status": model_state.status,
            "model_id": model_state.model_id,
            "model_version": getattr(model_state, "active_version", None) or model_state.model_id,
            "model_sha256": model_state.model_sha256,
            "production_ready": (
                bool(model_state.metadata.get("production_ready"))
                if model_state.metadata
                else None
            ),
            "is_experimental": is_experimental_ml,
            "ml_risk_score": ml_risk_score,
            "phishing_probability": ml_risk_score,
            "phishing_probability_percent": ml_prob_percent,
            "ml_verdict": ml_verdict,
            "probability_orientation": probability_orientation,
            "invalid_probability": invalid_probability,
            "high_risk_threshold": settings.high_risk_threshold,
            "low_risk_threshold": settings.low_risk_threshold,
            "ml_high_risk_threshold": ML_HIGH_RISK_THRESHOLD,
            "ml_low_risk_threshold": ML_LOW_RISK_THRESHOLD,
            "caveat": ml_caveat,
        },
        "ml_explanation": ml_explanation,
        "evidence": evidence,
        "created_at": created_at,
    }

    # Never cache transient reputation failures (timeouts/unavailable errors).
    is_cacheable = (
        cache_key is not None
        and settings.cache_ttl_seconds > 0.0
        and settings.cache_max_entries > 0
        and reputation.status not in {"timeout", "unavailable"}
    )
    if is_cacheable:
        db.put_cached_verdict(
            cache_key,
            normalized_url=validated.normalized_url,
            hostname=validated.hostname,
            group_domain=validated.group_domain,
            payload=response_payload,
            ttl_seconds=settings.cache_ttl_seconds,
            max_entries=settings.cache_max_entries,
        )

    db.record_scan(
        {
            "scan_id": scan_id,
            "submitted_url": validated.submitted_url,
            "normalized_url": validated.normalized_url,
            "group_domain": validated.group_domain,
            "verdict": verdict,
            "recommended_action": recommended_action,
            "decision_source": decision_source,
            "is_verified_threat_intel": is_verified_threat_intel,
            "ml_risk_score": ml_risk_score,
            "model_id": model_state.model_id,
            "model_sha256": model_state.model_sha256,
            "reputation_status": reputation.status,
            "reputation_provider": reputation.provider,
            "client_source": client_source,
            "thresholds": thresholds,
            "evidence": evidence,
            "explanation_summary": explanation_summary,
            "ml_explanation": ml_explanation,
            "cached": False,
            "safety_disclaimer": safety_disclaimer,
            "created_at": created_at,
        }
    )

    return response_payload
