"""Tests for dataset preparation, domain-grouped splitting, and RF training pipeline."""

from __future__ import annotations

import ast
import json
from pathlib import Path

import pandas as pd
import pytest

from backend.app.features import (
    FEATURE_NAMES,
    build_preprocessing_contract,
    extract_url_features,
)
from backend.app.model import (
    METADATA_FILENAME,
    MODEL_FILENAME,
    load_model_artifacts,
    save_model_artifacts,
    train_and_evaluate,
    train_from_files,
)
from datasets.prepare_dataset import (
    OUTPUT_COLUMNS,
    RawRecord,
    SourceSpec,
    build_dataset_dataframe,
    extract_group_domain,
    main as prepare_main,
    normalize_url,
    prepare_dataset,
    split_by_domain_group,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
SYNTHETIC_FIXTURE = REPO_ROOT / "datasets" / "fixtures" / "synthetic_smoke_test.csv"
FORBIDDEN_NETWORK_MODULES = {
    "requests",
    "httpx",
    "urllib.request",
    "urllib.urlopen",
    "socket",
    "http.client",
    "webbrowser",
    "aiohttp",
    "whois",
}


def _make_sample_records() -> list[RawRecord]:
    """Create tiny fictional labeled records spanning multiple domains per class."""
    ts = "2026-12-29T10:00:00+00:00"
    legit_urls = [
        "https://www.d1.example/home",
        "https://docs.d1.example/guide?page=1",
        "https://d2.example/about",
        "https://d3.example/blog/entry",
        "https://d4.example/products?id=10",
        "https://d5.example/news",
        "https://d6.example/research",
        "https://d7.example/contact",
        "https://d8.example/docs",
        "https://d9.example/faq",
    ]
    phish_urls = [
        "http://paypal.com.p1.test/login/verify?id=1",
        "http://secure.paypal.com.p1.test/update",
        "http://192.0.2.10/webscr/login",
        "http://198.51.100.20/account/confirm",
        "http://amazon-alert.p2.xyz/billing?ref=2",
        "http://google-verify.p3.tk/auth/otp",
        "http://microsoft-reset.p4.ml/password",
        "https://xn--80ak6aa92e.example/signin",
        "http://apple.com@p5.ga/login",
        "http://netflix-refund.p6.click/claim?s=9",
    ]
    records = [
        RawRecord(u, 0, "synthetic_legit", ts, is_synthetic=True) for u in legit_urls
    ]
    records.extend(
        RawRecord(u, 1, "synthetic_phish", ts, is_synthetic=True) for u in phish_urls
    )
    return records


def test_normalize_url_rules_and_rejections() -> None:
    assert normalize_url("HTTPS://Example.COM:443") == ("https://example.com/", None)
    assert normalize_url("http://example.com:80/Path?Key=Val#sec") == (
        "http://example.com/Path?Key=Val#sec",
        None,
    )
    assert normalize_url("https://example.com./#") == ("https://example.com/", None)
    assert normalize_url("https://[::1]:8443/a") == ("https://[::1]:8443/a", None)
    assert normalize_url("http://user:pass@Example.COM:80/x") == (
        "http://user:pass@example.com/x",
        None,
    )
    assert normalize_url("   ") == (None, "empty")
    assert normalize_url("http://exa mple.com/") == (None, "invalid")
    assert normalize_url("http://[invalid") == (None, "invalid")
    assert normalize_url("http://example.com:99999/") == (None, "invalid")
    assert normalize_url("javascript:alert(1)") == (None, "unsupported_scheme")
    assert normalize_url("example.com/no-scheme") == (None, "unsupported_scheme")


def test_deduplication_and_conflicting_label_removal() -> None:
    ts = "2026-12-29T00:00:00+00:00"
    records = [
        # Normalized duplicates with matching label=0 -> keep 1
        RawRecord("https://Example.COM:443", 0, "src_a", ts, is_synthetic=True),
        RawRecord("https://example.com/", 0, "src_b", ts, is_synthetic=True),
        # Conflicting labels on same normalized URL -> drop both
        RawRecord("http://conflict.test/login", 1, "src_p", ts, is_synthetic=True),
        RawRecord("http://CONFLICT.TEST:80/login", 0, "src_l", ts, is_synthetic=True),
        # Invalid & unsupported scheme -> dropped
        RawRecord("ftp://files.example/", 0, "src_a", ts, is_synthetic=True),
        RawRecord("http://[broken", 1, "src_p", ts, is_synthetic=True),
        # Distinct valid phishing URL -> keep 1
        RawRecord("http://only-phish.test/verify", 1, "src_p", ts, is_synthetic=True),
    ]

    df, stats = build_dataset_dataframe(records)
    assert list(df.columns) == list(OUTPUT_COLUMNS)
    assert sorted(df["url"].tolist()) == [
        "http://only-phish.test/verify",
        "https://example.com/",
    ]
    assert stats["dropped_duplicate"] == 1
    assert stats["dropped_conflicting_label"] == 2
    assert stats["dropped_unsupported_scheme"] == 1
    assert stats["dropped_invalid"] == 1


def test_feature_alignment_matches_extract_url_features() -> None:
    df, _ = build_dataset_dataframe(_make_sample_records())
    assert tuple(df.columns[-len(FEATURE_NAMES) :]) == FEATURE_NAMES

    for row in df.to_dict(orient="records"):
        expected = extract_url_features(row["url"])
        for feat in FEATURE_NAMES:
            assert row[feat] == expected[feat]


def test_extract_group_domain_and_leak_free_split() -> None:
    assert extract_group_domain("https://a.b.evil.example.co.uk/login") == "example.co.uk"
    assert extract_group_domain("http://192.0.2.15:8080/admin") == "ip:192.0.2.15"
    assert extract_group_domain("https://[2001:db8::1]/x") == "ip:2001:db8::1"
    assert extract_group_domain("http://localhost/test") == "localhost"

    df, _ = build_dataset_dataframe(_make_sample_records())
    train_a, test_a, _ = split_by_domain_group(df, test_size=0.2, random_state=42)
    train_b, test_b, _ = split_by_domain_group(df, test_size=0.2, random_state=42)

    assert train_a["url"].tolist() == train_b["url"].tolist()
    assert test_a["url"].tolist() == test_b["url"].tolist()

    # Zero registrable-domain overlap between train and test.
    assert set(train_a["group_domain"]).isdisjoint(set(test_a["group_domain"]))

    # Both subdomains of d1.example and both subdomains of p1.test stay together.
    for domain in ("d1.example", "p1.test"):
        in_train = domain in set(train_a["group_domain"])
        in_test = domain in set(test_a["group_domain"])
        assert in_train != in_test


def test_dataset_validation_rejects_bad_inputs(tmp_path: Path) -> None:
    # Single-class dataframe cannot be split.
    only_legit = [
        RawRecord(f"https://d{i}.example/", 0, "s", "2026-12-29T00:00:00+00:00", True)
        for i in range(4)
    ]
    df_single, _ = build_dataset_dataframe(only_legit)
    with pytest.raises(ValueError, match="both classes"):
        split_by_domain_group(df_single)

    # Missing URL column rejected.
    bad_csv = tmp_path / "missing_url.csv"
    bad_csv.write_text("site,label\nexample.com,0\n", encoding="utf-8")
    with pytest.raises(ValueError, match="URL column"):
        prepare_dataset(
            sources=[
                SourceSpec(
                    path=bad_csv,
                    source_name="bad",
                    collected_at="2026-12-29T00:00:00+00:00",
                    input_format="labeled_csv",
                )
            ],
            output_dir=tmp_path / "out",
            allow_unbounded_domains=True,
        )

    # Unrecognized label value rejected.
    bad_label_csv = tmp_path / "bad_label.csv"
    bad_label_csv.write_text("url,label\nhttps://a.example/,maybe\n", encoding="utf-8")
    with pytest.raises(ValueError, match="Unrecognized"):
        prepare_dataset(
            sources=[
                SourceSpec(
                    path=bad_label_csv,
                    source_name="bad_label",
                    collected_at="2026-12-29T00:00:00+00:00",
                    input_format="labeled_csv",
                )
            ],
            output_dir=tmp_path / "out2",
            allow_unbounded_domains=True,
        )


def test_prepare_dataset_supports_txt_tranco_and_inverted_csv(tmp_path: Path) -> None:
    phish_txt = tmp_path / "phish.txt"
    phish_txt.write_text(
        "# comment line\n"
        "http://paypal.com.evil-1.test/login\n"
        "http://amazon-login.evil-2.xyz/verify\n"
        "http://192.0.2.5/webscr\n"
        "http://microsoft-auth.evil-3.tk/update\n"
        "http://apple-verify.evil-4.ml/confirm\n",
        encoding="utf-8",
    )
    tranco_csv = tmp_path / "tranco.csv"
    tranco_csv.write_text(
        "1,safe-1.example\n"
        "2,safe-2.example\n"
        "3,safe-3.example\n"
        "4,safe-4.example\n"
        "5,safe-5.example\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "processed"
    meta = prepare_dataset(
        sources=[
            SourceSpec(
                path=phish_txt,
                source_name="test_phish_feed",
                collected_at="2026-12-29T11:00:00+00:00",
                label=1,
                input_format="txt",
                is_synthetic=True,
            ),
            SourceSpec(
                path=tranco_csv,
                source_name="test_tranco",
                collected_at="2026-12-29T11:05:00+00:00",
                label=0,
                input_format="domains",
                is_synthetic=True,
            ),
        ],
        output_dir=out_dir,
        allow_unbounded_domains=True,
        test_size=0.2,
        random_state=7,
    )

    assert meta["split"]["leakage_free_verified"] is True
    assert meta["scheme_synthesis_warning"] is not None
    assert meta["retained_rows_by_source"] == {
        "test_phish_feed": 5,
        "test_tranco": 5,
    }
    assert meta["collection_timestamps"] == [
        "2026-12-29T11:00:00+00:00",
        "2026-12-29T11:05:00+00:00",
    ]
    assert (out_dir / "urls_dataset.csv").is_file()
    assert (out_dir / "train.csv").is_file()
    assert (out_dir / "test.csv").is_file()
    assert (out_dir / "dataset_metadata.json").is_file()

    # Inverted labeled CSV (PhiUSIIL-style: 1=legitimate, 0=phishing).
    inverted = tmp_path / "phiusiil_like.csv"
    inverted.write_text(
        "url,label\n"
        "https://legit-1.example/,1\n"
        "https://legit-2.example/,1\n"
        "https://legit-3.example/,1\n"
        "http://phish-1.test/login,0\n"
        "http://phish-2.xyz/verify,0\n"
        "http://phish-3.tk/account,0\n",
        encoding="utf-8",
    )
    inv_meta = prepare_dataset(
        sources=[
            SourceSpec(
                path=inverted,
                source_name="phiusiil_style",
                collected_at="2026-12-29T12:00:00+00:00",
                input_format="labeled_csv",
                invert_labels=True,
                is_synthetic=True,
            )
        ],
        output_dir=tmp_path / "inv_out",
        allow_unbounded_domains=True,
        test_size=0.33,
        random_state=1,
    )
    inv_df = pd.read_csv(tmp_path / "inv_out" / "urls_dataset.csv")
    labels_by_url = dict(zip(inv_df["url"], inv_df["label"]))
    assert labels_by_url["https://legit-1.example/"] == 0
    assert labels_by_url["http://phish-1.test/login"] == 1
    assert inv_meta["split"]["leakage_free_verified"] is True


def test_training_evaluation_artifact_roundtrip_and_feature_guard(
    tmp_path: Path,
) -> None:
    prep_dir = tmp_path / "processed"
    model_dir = tmp_path / "models_out"

    prepare_dataset(
        sources=[
            SourceSpec(
                path=SYNTHETIC_FIXTURE,
                source_name="synthetic_smoke_test",
                collected_at="2026-12-29T00:00:00+00:00",
                input_format="labeled_csv",
                is_synthetic=True,
            )
        ],
        output_dir=prep_dir,
        allow_unbounded_domains=True,
        test_size=0.2,
        random_state=42,
    )

    model_path, metadata_path, metadata = train_from_files(
        train_csv=prep_dir / "train.csv",
        test_csv=prep_dir / "test.csv",
        dataset_metadata_path=prep_dir / "dataset_metadata.json",
        output_dir=model_dir,
        random_state=42,
        n_estimators=50,
    )

    assert model_path == model_dir / MODEL_FILENAME
    assert metadata_path == model_dir / METADATA_FILENAME
    assert model_path.is_file() and metadata_path.is_file()

    assert metadata["is_synthetic"] is True
    assert metadata["production_ready"] is False
    assert metadata["target_evaluation"]["meets_target_f1"] is None
    assert metadata["target_evaluation"]["status"] == "not_evaluated_synthetic_fixture"
    assert metadata["feature_names"] == list(FEATURE_NAMES)
    assert metadata["leakage_check"]["leakage_free_verified"] is True

    for key in ("precision", "recall", "f1", "accuracy", "macro_f1"):
        assert 0.0 <= metadata["metrics"][key] <= 1.0
    assert len(metadata["metrics"]["confusion_matrix"]["matrix"]) == 2
    assert "classification_report_text" in metadata["metrics"]
    assert "dummy_most_frequent" in metadata["baselines"]
    assert "logistic_regression" in metadata["baselines"]
    assert "explanation" in metadata["class_imbalance"]
    assert len(metadata["feature_importances"]) == len(FEATURE_NAMES)

    # Round-trip load & deterministic predictions.
    loaded_model, loaded_meta = load_model_artifacts(model_dir)
    test_df = pd.read_csv(prep_dir / "test.csv")
    preds = loaded_model.predict(test_df.loc[:, list(FEATURE_NAMES)])
    assert len(preds) == len(test_df)
    assert loaded_meta["feature_names"] == list(FEATURE_NAMES)

    # Mutating saved feature_names must fail loudly on load.
    bad_meta = dict(loaded_meta)
    bad_meta["feature_names"] = list(reversed(FEATURE_NAMES))
    metadata_path.write_text(json.dumps(bad_meta), encoding="utf-8")
    with pytest.raises(ValueError, match="feature_names"):
        load_model_artifacts(model_dir)


def test_training_blocks_synthetic_overwrite_of_root_models_dir() -> None:
    df, _ = build_dataset_dataframe(_make_sample_records())
    train_df, test_df, _ = split_by_domain_group(df, test_size=0.2, random_state=42)
    model, metadata = train_and_evaluate(
        train_df,
        test_df,
        random_state=42,
        n_estimators=20,
        is_synthetic=True,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )
    with pytest.raises(ValueError, match="Refusing to write a synthetic"):
        save_model_artifacts(model, metadata, REPO_ROOT / "models")


def test_training_rejects_domain_leakage_and_missing_features() -> None:
    df, _ = build_dataset_dataframe(_make_sample_records())
    train_df, test_df, _ = split_by_domain_group(df, test_size=0.2, random_state=42)

    # Inject leakage row sharing a train group_domain.
    leaked_test = pd.concat([test_df, train_df.iloc[[0]]], ignore_index=True)
    with pytest.raises(ValueError, match="Domain leakage detected"):
        train_and_evaluate(
            train_df,
            leaked_test,
            random_state=42,
            n_estimators=10,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )

    # Drop a required feature column.
    missing_col_train = train_df.drop(columns=[FEATURE_NAMES[0]])
    with pytest.raises(ValueError, match="missing required feature columns"):
        train_and_evaluate(
            missing_col_train,
            test_df,
            random_state=42,
            n_estimators=10,
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )


def test_drop_features_ablation_and_fpr_metadata(tmp_path: Path) -> None:
    df, _ = build_dataset_dataframe(_make_sample_records())
    train_df, test_df, _ = split_by_domain_group(df, test_size=0.2, random_state=42)

    dropped = ("has_https", "path_length", "query_length")
    expected_features = [f for f in FEATURE_NAMES if f not in dropped]
    model, metadata = train_and_evaluate(
        train_df,
        test_df,
        random_state=42,
        n_estimators=20,
        drop_features=dropped,
        experiment_name="ablation_test",
        is_synthetic=True,
        preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
    )

    assert metadata["experiment_name"] == "ablation_test"
    assert set(metadata["dropped_features"]) == set(dropped)
    assert metadata["feature_names"] == expected_features
    assert metadata["feature_count"] == 15
    assert metadata["production_ready"] is False
    assert len(metadata["feature_importances"]) == 15

    cm = metadata["metrics"]["confusion_matrix"]
    expected_fpr = cm["fp"] / (cm["fp"] + cm["tn"]) if (cm["fp"] + cm["tn"]) else 0.0
    assert metadata["metrics"]["false_positive_rate"] == pytest.approx(expected_fpr)

    out_dir = tmp_path / "exp_out"
    save_model_artifacts(model, metadata, out_dir)
    # Default loader enforces all 18 canonical features.
    with pytest.raises(ValueError, match="feature_names"):
        load_model_artifacts(out_dir)
    # Explicit expected_features loads ablation artifact cleanly.
    loaded, loaded_meta = load_model_artifacts(out_dir, expected_features=expected_features)
    assert loaded_meta["feature_count"] == 15
    preds = loaded.predict(test_df.loc[:, expected_features])
    assert len(preds) == len(test_df)

    # Unknown feature name fails fast.
    with pytest.raises(ValueError, match="Unknown feature"):
        train_and_evaluate(
            train_df,
            test_df,
            random_state=42,
            n_estimators=10,
            drop_features=("nonexistent_feature",),
            preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve"),
        )


def test_phiusiil_schema_label_inversion_feature_exclusivity_and_leakage(
    tmp_path: Path,
) -> None:
    """Verify PhiUSIIL-style wide CSV handling:
    - Reads uppercase ``URL`` and ``label`` columns while ignoring precomputed features.
    - Inverts original 1=legitimate, 0=phishing -> project 0=legitimate, 1=phishing.
    - Marks records real (is_synthetic=False) and preserves source/collected_at.
    - Deduplicates normalized URLs, drops conflicting labels & missing/malformed URLs.
    - Keeps all subdomains of each registrable domain together across train/test.
    """
    phiusiil_csv = tmp_path / "PhiUSIIL_sample.csv"
    phiusiil_csv.write_text(
        "FILENAME,URL,URLLength,Domain,LineOfCode,HasTitle,NoOfImage,label\n"
        # Legitimate (original 1 -> inverted 0), including subdomain pair on d1.example
        "1.txt,https://www.d1.example/home,99999,d1.example,500,1,20,1\n"
        "2.txt,https://docs.d1.example/guide,99999,d1.example,400,1,10,1\n"
        "3.txt,https://d2.example/about,99999,d2.example,300,1,5,1\n"
        "4.txt,https://d3.example/,99999,d3.example,250,1,4,1\n"
        "5.txt,https://d4.example/news,99999,d4.example,220,1,3,1\n"
        "6.txt,https://d5.example/docs,99999,d5.example,210,1,2,1\n"
        # Normalized duplicate of d5.example/docs (same label=1 -> drop 1 duplicate)
        "6b.txt,HTTPS://D5.EXAMPLE:443/docs,99999,d5.example,210,1,2,1\n"
        # Phishing (original 0 -> inverted 1), including subdomain pair on p1.test
        "7.txt,http://paypal.com.p1.test/login,99999,p1.test,50,0,0,0\n"
        "8.txt,http://verify.paypal.com.p1.test/update,99999,p1.test,40,0,0,0\n"
        "9.txt,http://192.0.2.50/webscr/login,99999,192.0.2.50,30,0,0,0\n"
        "10.txt,http://amazon-alert.p2.xyz/confirm,99999,p2.xyz,20,0,0,0\n"
        "11.txt,http://microsoft-auth.p3.tk/otp,99999,p3.tk,15,0,0,0\n"
        "12.txt,http://apple-verify.p4.ml/signin,99999,p4.ml,10,0,0,0\n"
        # Missing & malformed URLs -> dropped cleanly
        "13.txt,,99999,,0,0,0,1\n"
        "14.txt,http://[broken-ipv6/login,99999,,0,0,0,0\n"
        # Conflicting-label duplicate URL -> both dropped
        "15a.txt,http://conflict.p5.top/path,99999,p5.top,10,0,0,0\n"
        "15b.txt,https://conflict.p5.top/path,99999,p5.top,10,0,0,1\n"
        "16a.txt,http://same-conflict.p6.top/path,99999,p6.top,10,0,0,0\n"
        "16b.txt,http://SAME-CONFLICT.P6.TOP:80/path,99999,p6.top,10,0,0,1\n",
        encoding="utf-8",
    )

    out_dir = tmp_path / "processed_phiusiil"
    exit_code = prepare_main(
        [
            "--labeled-csv",
            f"{phiusiil_csv}::uci_phiusiil::2026-12-29T23:00:00+00:00",
            "--invert-labeled-csv",
            "--url-column",
            "URL",
            "--label-column",
            "label",
            "--output-dir",
            str(out_dir),
            "--allow-unbounded-domains",
            "--test-size",
            "0.2",
            "--seed",
            "42",
        ]
    )
    assert exit_code == 0

    full_df = pd.read_csv(out_dir / "urls_dataset.csv")
    train_df = pd.read_csv(out_dir / "train.csv")
    test_df = pd.read_csv(out_dir / "test.csv")
    metadata = json.loads((out_dir / "dataset_metadata.json").read_text(encoding="utf-8"))

    # Only the 6 metadata columns + 18 extracted URL features are kept (never 54 precomputed cols).
    for frame in (full_df, train_df, test_df):
        assert list(frame.columns) == list(OUTPUT_COLUMNS)
        for precomputed in ("FILENAME", "URLLength", "Domain", "LineOfCode", "HasTitle", "NoOfImage"):
            assert precomputed not in frame.columns

    # Marked real (not synthetic) with source & timestamp preserved.
    assert metadata["is_synthetic"] is False
    assert metadata["synthetic_warning"] is None
    assert metadata["label_convention"] == {"0": "legitimate", "1": "phishing"}
    assert metadata["sources"][0]["invert_labels"] is True
    assert metadata["retained_rows_by_source"] == {"uci_phiusiil": 14}
    assert not bool(full_df["is_synthetic"].astype(bool).any())
    assert set(full_df["source"]) == {"uci_phiusiil"}
    assert set(full_df["collected_at"]) == {"2026-12-29T23:00:00+00:00"}

    # Deduplication, missing/malformed, and conflict removal counts.
    prep = metadata["preparation_stats"]
    assert prep["dropped_empty"] == 1
    assert prep["dropped_invalid"] == 1
    assert prep["dropped_duplicate"] == 1
    assert prep["dropped_conflicting_label"] == 2

    # Labels inverted accurately: original 1 -> 0, original 0 -> 1.
    labels_by_url = dict(zip(full_df["url"], full_df["label"]))
    assert labels_by_url["https://www.d1.example/home"] == 0
    assert labels_by_url["http://paypal.com.p1.test/login"] == 1
    assert labels_by_url["http://192.0.2.50/webscr/login"] == 1

    # Features match extract_url_features() exactly (not bogus URLLength=99999).
    for row in full_df.to_dict(orient="records"):
        expected = extract_url_features(row["url"])
        for feat in FEATURE_NAMES:
            assert row[feat] == expected[feat]
        assert row["url_length"] == len(row["url"])

    # Domain-grouped split has zero overlap and keeps subdomain pairs together.
    assert metadata["split"]["train_test_domain_overlap"] == 0
    assert metadata["split"]["leakage_free_verified"] is True
    train_domains = set(train_df["group_domain"])
    test_domains = set(test_df["group_domain"])
    assert train_domains.isdisjoint(test_domains)
    for grouped_domain in ("d1.example", "p1.test"):
        assert (grouped_domain in train_domains) != (grouped_domain in test_domains)


@pytest.mark.parametrize(
    "relative_path",
    [
        Path("backend/app/features.py"),
        Path("datasets/prepare_dataset.py"),
        Path("backend/app/model.py"),
    ],
)
def test_pipeline_modules_do_not_import_network_clients(relative_path: Path) -> None:
    source = (REPO_ROOT / relative_path).read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    for forbidden in FORBIDDEN_NETWORK_MODULES:
        assert forbidden not in imported, f"{relative_path} imports {forbidden}"
