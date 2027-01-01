"""Mathematically exact per-prediction explanations for RandomForestClassifier.

Uses Saabas tree-path additive decomposition across every decision tree in a
fitted scikit-learn ``RandomForestClassifier``:

    baseline_probability + sum(contribution_f for f in feature_names)
        == model.predict_proba(x)[0, pos_class_index]

where:
- ``baseline_probability`` is the mean root-node positive-class probability
  across all trees in the ensemble (under the model's training weights, e.g.,
  ``class_weight="balanced"``).
- Each split ``v -> child`` on feature ``f`` contributes
  ``p(child) - p(v)`` to feature ``f`` in that tree, averaged over all trees.

Inputs are cast to ``float32`` before traversing ``estimator.tree_`` so branch
decisions match scikit-learn's internal Cython traversal identically.

Note on method limitations:
- Saabas tree-path contributions are exact additive decompositions for a given
  tree path, deterministic, and require zero extra dependencies. However,
  unlike interventional/marginal TreeSHAP, attribution among correlated features
  depends on split order inside each tree.
- Never conflate global ``feature_importances_`` with these per-URL local
  contributions.
"""

from __future__ import annotations

from typing import Any, Final

import numpy as np
import pandas as pd

EXPLANATION_METHOD: Final[str] = "saabas_tree_path_decomposition"
EXPLANATION_LIMITATION_NOTE: Final[str] = (
    "Local contributions use Saabas tree-path decomposition (exact additive "
    "reconciliation with predict_proba). Split order among correlated features "
    "(e.g., url_length and hostname_length) can affect attribution magnitudes."
)
_RECONCILIATION_TOLERANCE: Final[float] = 1e-6


def _describe_feature_contribution(
    feature: str,
    value: int | float,
    contribution: float,
) -> str:
    """Convert a single feature value and signed contribution into plain English."""
    if abs(contribution) < 1e-9:
        direction_phrase = "had essentially no effect on the model score"
    elif contribution > 0:
        direction_phrase = f"pushed the model toward higher phishing risk ({contribution:+.4f})"
    else:
        direction_phrase = f"pushed the model toward lower risk ({contribution:+.4f})"

    if feature == "has_https":
        subject = (
            "The URL uses HTTPS"
            if value == 1
            else "The URL uses HTTP rather than HTTPS"
        )
    elif feature == "has_ip_address":
        subject = (
            "The hostname is a literal or obfuscated IP address"
            if value == 1
            else "The hostname is a domain name rather than an IP address"
        )
    elif feature == "has_punycode":
        subject = (
            "The hostname contains a punycode (xn--) label"
            if value == 1
            else "The hostname has no punycode (xn--) label"
        )
    elif feature == "suspicious_tld":
        subject = (
            "The top-level domain is on the high-abuse TLD list"
            if value == 1
            else "The top-level domain is not on the high-abuse TLD list"
        )
    elif feature == "brand_impersonation_indicator":
        subject = (
            "The hostname or userinfo resembles a monitored brand outside its allowlisted domain"
            if value == 1
            else "No monitored-brand lookalike pattern was detected in the hostname/userinfo"
        )
    elif feature == "path_length":
        subject = (
            f"A root-only path (path_length={int(value)})"
            if value <= 1
            else f"A non-root path length of {int(value)} characters"
        )
    elif feature == "query_length":
        subject = (
            "Absence of a query string (query_length=0)"
            if value == 0
            else f"A query string length of {int(value)} characters"
        )
    elif feature == "query_parameter_count":
        subject = (
            "Having no query parameters"
            if value == 0
            else f"Having {int(value)} query parameter(s)"
        )
    elif feature == "url_length":
        subject = f"Total URL length of {int(value)} characters"
    elif feature == "hostname_length":
        subject = f"Hostname length of {int(value)} characters"
    elif feature == "dot_count":
        subject = f"Containing {int(value)} dot(s) in the URL"
    elif feature == "hyphen_count":
        subject = f"Containing {int(value)} hyphen(s) in the URL"
    elif feature == "at_symbol_count":
        subject = f"Containing {int(value)} '@' symbol(s) in the URL"
    elif feature == "digit_count":
        subject = f"Containing {int(value)} digit(s) in the URL"
    elif feature == "subdomain_count":
        subject = f"Having {int(value)} subdomain label(s)"
    elif feature == "suspicious_keyword_count":
        subject = f"Matching {int(value)} suspicious keyword(s)"
    elif feature == "url_entropy":
        subject = f"URL character entropy of {float(value):.2f} bits/char"
    elif feature == "special_character_count":
        subject = f"Containing {int(value)} special (non-alphanumeric) character(s)"
    else:
        subject = f"Feature '{feature}' with value {value}"

    return f"{subject} {direction_phrase}."


def explain_random_forest_prediction(
    features: dict[str, int | float],
    model: Any,
    feature_names: tuple[str, ...] | list[str],
    *,
    top_k: int = 5,
) -> dict[str, Any]:
    """Compute exact, deterministic local contributions for a RandomForestClassifier.

    Args:
        features: Mapping containing every feature listed in ``feature_names``.
        model: Fitted scikit-learn ``RandomForestClassifier`` (must expose
            ``estimators_``, ``classes_``, and ``predict_proba``).
        feature_names: Ordered feature names matching model training order.
        top_k: Maximum number of plain-English reasons to highlight.

    Raises:
        TypeError: If ``model`` is not a tree-ensemble exposing ``estimators_``.
        ValueError: If required features are missing or reconciliation exceeds tolerance.
    """
    names = list(feature_names)
    if not names:
        raise ValueError("feature_names must not be empty.")

    missing = [name for name in names if name not in features]
    if missing:
        raise ValueError(f"Missing required feature(s) for explanation: {missing}")

    if not hasattr(model, "estimators_") or not hasattr(model, "classes_"):
        raise TypeError(
            "Unsupported model type for tree-path explanation; expected an "
            "ensemble exposing 'estimators_' and 'classes_'."
        )

    classes_list = list(model.classes_)
    if 1 not in classes_list:
        raise ValueError(f"Model classes {classes_list} do not contain positive class 1.")
    pos_idx = classes_list.index(1)

    n_estimators = len(model.estimators_)
    if n_estimators == 0:
        raise ValueError("RandomForestClassifier contains zero estimators.")

    # Match scikit-learn's internal float32 node-threshold comparison precision.
    x_f32 = np.asarray([features[name] for name in names], dtype=np.float32)
    row_df = pd.DataFrame([[features[name] for name in names]], columns=names)
    predicted_prob = float(model.predict_proba(row_df)[0][pos_idx])

    n_features = len(names)
    total_bias = 0.0
    total_contribs = np.zeros(n_features, dtype=np.float64)

    for estimator in model.estimators_:
        tree = estimator.tree_
        children_left = tree.children_left
        children_right = tree.children_right
        split_features = tree.feature
        thresholds = tree.threshold
        values = tree.value

        def _node_prob(node_id: int) -> float:
            counts = values[node_id, 0]
            denom = float(np.sum(counts))
            return float(counts[pos_idx] / denom) if denom > 0.0 else 0.0

        node = 0
        parent_prob = _node_prob(node)
        total_bias += parent_prob

        while children_left[node] != -1:
            feat_idx = int(split_features[node])
            if x_f32[feat_idx] <= thresholds[node]:
                next_node = int(children_left[node])
            else:
                next_node = int(children_right[node])
            child_prob = _node_prob(next_node)
            total_contribs[feat_idx] += child_prob - parent_prob
            node = next_node
            parent_prob = child_prob

    baseline_prob = float(total_bias / n_estimators)
    avg_contribs = total_contribs / n_estimators
    reconciled_prob = baseline_prob + float(np.sum(avg_contribs))
    reconciliation_error = abs(reconciled_prob - predicted_prob)

    if reconciliation_error > _RECONCILIATION_TOLERANCE:
        raise ValueError(
            "Tree-path contribution reconciliation failed: "
            f"baseline({baseline_prob}) + sum(contribs)({float(np.sum(avg_contribs))}) "
            f"= {reconciled_prob} vs predict_proba={predicted_prob} "
            f"(error={reconciliation_error:.2e})."
        )

    items: list[dict[str, Any]] = []
    for idx, name in enumerate(names):
        value = features[name]
        contrib = float(avg_contribs[idx])
        if contrib > 1e-9:
            direction = "increases_risk"
        elif contrib < -1e-9:
            direction = "decreases_risk"
        else:
            direction = "neutral"
        items.append(
            {
                "feature": name,
                "value": value,
                "contribution": contrib,
                "direction": direction,
                "reason": _describe_feature_contribution(name, value, contrib),
            }
        )

    items.sort(key=lambda entry: abs(entry["contribution"]), reverse=True)
    top_risk = [item for item in items if item["contribution"] > 1e-9][:top_k]
    top_protective = [item for item in items if item["contribution"] < -1e-9][:top_k]

    summary_parts: list[str] = []
    if top_risk:
        top_names = ", ".join(f"{it['feature']} ({it['contribution']:+.3f})" for it in top_risk[:3])
        summary_parts.append(f"Top risk-increasing signals: {top_names}.")
    if top_protective:
        prot_names = ", ".join(
            f"{it['feature']} ({it['contribution']:+.3f})" for it in top_protective[:3]
        )
        summary_parts.append(f"Top risk-decreasing signals: {prot_names}.")
    if not summary_parts:
        summary_parts.append("No individual feature substantially moved the score from the baseline.")

    return {
        "method": EXPLANATION_METHOD,
        "baseline_probability": baseline_prob,
        "predicted_probability": predicted_prob,
        "reconciliation_error": reconciliation_error,
        "summary": " ".join(summary_parts),
        "limitation": EXPLANATION_LIMITATION_NOTE,
        "contributions": items,
        "top_risk_factors": [it["reason"] for it in top_risk],
        "top_protective_factors": [it["reason"] for it in top_protective],
    }
