"""Phase 3.5 regression tests for the versioned fragment preprocessing contract (F-02)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from backend.app.config import Settings
from backend.app.database import DetectionDatabase
from backend.app.decision import build_scan_cache_key, evaluate_url
from backend.app.features import (
    FEATURE_NAMES,
    FRAGMENT_POLICY_PRESERVE,
    FRAGMENT_POLICY_STRIP,
    LEGACY_PREPROCESSING_CONTRACT_VERSION,
    PREPROCESSING_CONTRACT_VERSION,
    apply_fragment_policy,
    build_preprocessing_contract,
    extract_url_features,
    resolve_and_validate_preprocessing_contract,
)
from backend.app.model import (
    METADATA_FILENAME,
    MODEL_FILENAME,
    ProductionModelState,
    load_model_artifacts,
    save_model_artifacts,
    train_and_evaluate,
    try_load_experimental_model,
    try_load_production_model,
)
from backend.app.model_lifecycle import evaluate_promotion_checks
from backend.app.reputation import NotConfiguredReputationProvider
from backend.app.security import URLValidationError, validate_and_normalize_url
from datasets.prepare_dataset import (
    RawRecord,
    SourceSpec,
    build_dataset_dataframe,
    normalize_url,
    prepare_dataset,
    split_by_domain_group,
)

REPO_ROOT = Path(__file__).resolve().parent.parent

TEST_FRAGMENT_URLS = [
    ("ordinary_fragment", "https://docs.example/guide#section-2"),
    ("suspicious_login_fragment", "https://docs.example/guide#login-verify-signin"),
    (
        "password_verification_fragment",
        "https://portal.example/help#password-verification-12345",
    ),
    ("empty_fragment", "https://example.com/page#"),
    ("encoded_fragment", "https://docs.example/page#%6c%6f%67%69%6e-verify%20otp"),
    ("no_fragment", "https://docs.example/guide?page=2&lang=en"),
]


class _CapturingModel:
    """Minimal sklearn-like stub recording the exact feature row scored."""

    classes_ = [0, 1]

    def __init__(self) -> None:
        self.last_row: dict[str, Any] | None = None

    def predict_proba(self, x_df: Any) -> list[list[float]]:
        self.last_row = x_df.iloc[0].to_dict()
        return [[0.6, 0.4]]


@pytest.mark.parametrize(("case_name", "raw_url"), TEST_FRAGMENT_URLS)
@pytest.mark.parametrize("policy", [FRAGMENT_POLICY_PRESERVE, FRAGMENT_POLICY_STRIP])
def test_all_18_features_match_between_training_and_inference(
    case_name: str,
    raw_url: str,
    policy: str,
) -> None:
    strip_flag = policy == FRAGMENT_POLICY_STRIP
    train_norm, train_err = normalize_url(raw_url, strip_fragment=strip_flag)
    assert train_err is None and train_norm is not None

    validated = validate_and_normalize_url(raw_url)
    infer_url_for_ml = apply_fragment_policy(validated.normalized_url, policy)

    assert infer_url_for_ml == train_norm, case_name
    train_feats = extract_url_features(train_norm)
    infer_feats = extract_url_features(infer_url_for_ml)
    assert tuple(train_feats.keys()) == FEATURE_NAMES
    assert tuple(infer_feats.keys()) == FEATURE_NAMES
    assert infer_feats == train_feats, f"{case_name} ({policy})"


def test_strip_policy_preserves_browser_url_and_security_validation(
    tmp_path: Path,
) -> None:
    raw_url = "https://docs.example/guide#login-verify-password-12345"
    validated = validate_and_normalize_url(raw_url)
    assert validated.normalized_url == raw_url

    # Security validation must remain unweakened (e.g., javascript: and long URLs rejected).
    with pytest.raises(URLValidationError):
        validate_and_normalize_url("javascript:alert(1)#frag")
    with pytest.raises(URLValidationError):
        validate_and_normalize_url("https://example.com/" + "a" * 9000 + "#frag")

    stub_model = _CapturingModel()
    strip_contract = build_preprocessing_contract(fragment_policy=FRAGMENT_POLICY_STRIP)
    model_state = ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=stub_model,  # type: ignore[arg-type]
        metadata={
            "feature_names": list(FEATURE_NAMES),
            "production_ready": True,
            "preprocessing_contract": strip_contract,
        },
        model_id="strip-test-model",
        model_sha256="abc123",
        active_version="strip-v1",
        is_experimental=False,
    )

    db = DetectionDatabase(tmp_path / "test.db")
    try:
        res = evaluate_url(
            validated,
            db=db,
            reputation_provider=NotConfiguredReputationProvider(),
            model_state=model_state,
            settings=Settings(database_path=tmp_path / "test.db"),
        )
    finally:
        db.close()

    # Original URL with fragment is preserved for browser navigation and history.
    assert res["submitted_url"] == raw_url
    assert res["normalized_url"] == raw_url
    # ML scoring MUST receive the fragment-stripped 18 features matching training.
    expected_stripped = extract_url_features("https://docs.example/guide")
    assert stub_model.last_row == expected_stripped
    assert stub_model.last_row["url_length"] == 26
    assert stub_model.last_row["suspicious_keyword_count"] == 0
    # Rule-based lexical evidence still inspects the un-stripped destination URL.
    assert any(ev["code"] == "suspicious_keywords" for ev in res["evidence"])


def test_legacy_exp_a_full_18_remains_compatible_and_unchanged() -> None:
    exp_meta_path = REPO_ROOT / "models" / "experiments" / "exp_a_full_18" / METADATA_FILENAME
    exp_meta = json.loads(exp_meta_path.read_text(encoding="utf-8"))
    assert "preprocessing_contract" not in exp_meta

    resolved = resolve_and_validate_preprocessing_contract(
        exp_meta, allow_legacy_missing=True
    )
    assert resolved == {
        "version": LEGACY_PREPROCESSING_CONTRACT_VERSION,
        "fragment_policy": FRAGMENT_POLICY_PRESERVE,
    }

    # Explicit strict check (used for new production promotion) rejects missing legacy key.
    with pytest.raises(ValueError, match="missing required explicit 'preprocessing_contract'"):
        resolve_and_validate_preprocessing_contract(exp_meta, allow_legacy_missing=False)

    # Existing exp_a_full_18 loader behavior remains intact (experimental, not production).
    exp_state = try_load_experimental_model(
        REPO_ROOT / "models" / "experiments", "exp_a_full_18"
    )
    assert exp_state.available is True
    assert exp_state.is_experimental is True
    assert exp_state.metadata is not None
    assert exp_state.metadata.get("production_ready") is False


@pytest.mark.parametrize(
    "bad_contract",
    [
        None,
        "strip",
        [],
        True,
        {},
        {"version": "2.0.0", "fragment_policy": "strip"},
        {"version": "", "fragment_policy": "preserve"},
        {"version": PREPROCESSING_CONTRACT_VERSION, "fragment_policy": "drop"},
        {"version": PREPROCESSING_CONTRACT_VERSION, "fragment_policy": True},
        {"version": PREPROCESSING_CONTRACT_VERSION},
    ],
)
def test_invalid_or_unsupported_preprocessing_contract_fails_closed(
    tmp_path: Path,
    bad_contract: Any,
) -> None:
    meta = {
        "is_synthetic": False,
        "feature_names": list(FEATURE_NAMES),
        "preprocessing_contract": bad_contract,
        "leakage_check": {"checked": True, "domain_overlap": 0},
        "metrics": {"f1": 0.95, "false_positive_rate": 0.01},
        "baseline_comparison": {
            "f1_gain_over_dummy": 0.4,
            "f1_gain_over_logistic_regression": 0.05,
        },
        "shortcut_bias_audit": {
            "status": "passed",
            "passed": True,
            "max_observed_flip_rate": 0.05,
        },
    }
    with pytest.raises(ValueError):
        resolve_and_validate_preprocessing_contract(meta, allow_legacy_missing=True)

    # Promotion gate MUST mark preprocessing_contract_valid as False.
    checks = evaluate_promotion_checks(meta)
    assert checks["checks"]["preprocessing_contract_valid"] is False
    assert checks["all_passed"] is False

    # Loader MUST fail closed BEFORE joblib.load() (even with fake non-pickle bytes!).
    model_dir = tmp_path / "bad_model"
    model_dir.mkdir()
    (model_dir / MODEL_FILENAME).write_bytes(b"not-a-valid-joblib")
    (model_dir / METADATA_FILENAME).write_text(json.dumps(meta), encoding="utf-8")
    with pytest.raises(ValueError, match="preprocessing_contract"):
        load_model_artifacts(model_dir, expected_features=FEATURE_NAMES)

    state = try_load_production_model(model_dir, require_production_ready=False)
    assert state.available is False
    assert state.status == "model_unavailable"


def test_dataset_to_model_contract_propagation_and_cache_isolation(
    tmp_path: Path,
) -> None:
    raw_csv = tmp_path / "urls.csv"
    rows = [
        (f"https://safe-{i}.example/guide#sec{i}", 0) for i in range(6)
    ] + [
        (f"http://phish-{i}.test/login#frag{i}", 1) for i in range(6)
    ]
    import pandas as pd

    pd.DataFrame(rows, columns=["url", "label"]).to_csv(raw_csv, index=False)

    strip_dir = tmp_path / "prep_strip"
    ds_meta_strip = prepare_dataset(
        sources=[SourceSpec(raw_csv, "src", "2027-01-01T00:00:00Z", input_format="labeled_csv", is_synthetic=True)],
        output_dir=strip_dir,
        allow_unbounded_domains=True,
        strip_fragments=True,
        test_size=0.33,
        random_state=42,
    )
    assert ds_meta_strip["preprocessing_contract"] == {
        "version": PREPROCESSING_CONTRACT_VERSION,
        "fragment_policy": FRAGMENT_POLICY_STRIP,
    }

    train_df = pd.read_csv(strip_dir / "train.csv")
    test_df = pd.read_csv(strip_dir / "test.csv")
    model, model_meta = train_and_evaluate(
        train_df,
        test_df,
        dataset_metadata=ds_meta_strip,
        n_estimators=10,
        random_state=42,
        is_synthetic=True,
    )
    assert model_meta["preprocessing_contract"] == ds_meta_strip["preprocessing_contract"]
    out_model = tmp_path / "model_strip"
    save_model_artifacts(model, model_meta, out_model)
    loaded, loaded_meta = load_model_artifacts(out_model)
    assert loaded is not None
    assert loaded_meta["preprocessing_contract"]["fragment_policy"] == FRAGMENT_POLICY_STRIP

    # Cache keys MUST differ when fragment_policy differs even if model_sha256 matches.
    settings = Settings(database_path=tmp_path / "cache.db")
    provider = NotConfiguredReputationProvider()
    s_preserve = ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=None,
        metadata={"preprocessing_contract": build_preprocessing_contract(fragment_policy="preserve")},
        model_id="m",
        model_sha256="same_sha",
    )
    s_strip = ProductionModelState(
        available=True,
        status="ready",
        reason=None,
        model=None,
        metadata={"preprocessing_contract": build_preprocessing_contract(fragment_policy="strip")},
        model_id="m",
        model_sha256="same_sha",
    )
    k1 = build_scan_cache_key("https://docs.example/a#sec", s_preserve, settings, provider)
    k2 = build_scan_cache_key("https://docs.example/a#sec", s_strip, settings, provider)
    assert k1 is not None and k2 is not None and k1 != k2


def test_training_refuses_silent_preserve_fallback_on_missing_metadata() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    records = [
        RawRecord(f"https://s-{i}.example/docs", 0, "src", ts, is_synthetic=True)
        for i in range(6)
    ] + [
        RawRecord(f"http://p-{i}.test/login", 1, "src", ts, is_synthetic=True)
        for i in range(6)
    ]
    df, _ = build_dataset_dataframe(records)
    train_df, test_df, _ = split_by_domain_group(df, test_size=0.33, random_state=42)

    # Missing dataset_metadata AND missing explicit preprocessing_contract MUST fail closed.
    with pytest.raises(ValueError, match="refusing to silently assume"):
        train_and_evaluate(train_df, test_df, n_estimators=5, is_synthetic=True)

    # Legacy dataset_metadata without preprocessing_contract MUST also fail closed.
    legacy_ds_meta = {
        "schema_version": "1.0.0",
        "normalization_notes": [
            "Path, query, and non-empty fragment case preserved; empty path -> '/'."
        ],
    }
    with pytest.raises(ValueError, match="refusing to silently assume"):
        train_and_evaluate(
            train_df,
            test_df,
            dataset_metadata=legacy_ds_meta,
            n_estimators=5,
            is_synthetic=True,
        )

    # Explicit 'preserve' matching legacy dataset notes succeeds.
    _, ok_meta = train_and_evaluate(
        train_df,
        test_df,
        dataset_metadata=legacy_ds_meta,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        n_estimators=5,
        is_synthetic=True,
    )
    assert ok_meta["preprocessing_contract"] == {
        "version": PREPROCESSING_CONTRACT_VERSION,
        "fragment_policy": FRAGMENT_POLICY_PRESERVE,
    }

    # Explicit 'strip' contradicting legacy 'preserve' notes MUST fail closed.
    with pytest.raises(ValueError, match="Contradictory preprocessing metadata"):
        train_and_evaluate(
            train_df,
            test_df,
            dataset_metadata=legacy_ds_meta,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="strip"),
            n_estimators=5,
            is_synthetic=True,
        )


def test_contradictory_or_ambiguous_preprocessing_metadata_fails_closed() -> None:
    # Contract says 'preserve' while notes claim 'fragments stripped'.
    with pytest.raises(ValueError, match="Contradictory preprocessing metadata"):
        resolve_and_validate_preprocessing_contract(
            {
                "preprocessing_contract": build_preprocessing_contract(
                    fragment_policy="preserve"
                ),
                "normalization_notes": [
                    "Path and query case preserved; fragments stripped prior to dedup."
                ],
            },
            allow_legacy_missing=True,
        )

    # Notes claim BOTH stripped and preserved.
    with pytest.raises(ValueError, match="Ambiguous normalization_notes"):
        resolve_and_validate_preprocessing_contract(
            {
                "normalization_notes": [
                    "Path and query case preserved; fragments stripped prior to dedup.",
                    "Path, query, and non-empty fragment case preserved.",
                ]
            },
            allow_legacy_missing=True,
        )

    # Legacy missing contract with 'fragments stripped' note MUST NOT fall back to preserve.
    with pytest.raises(ValueError, match="refusing to fall back to legacy 'preserve'"):
        resolve_and_validate_preprocessing_contract(
            {
                "normalization_notes": [
                    "Path and query case preserved; fragments stripped prior to dedup."
                ]
            },
            allow_legacy_missing=True,
        )
