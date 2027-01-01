"""Automated tests for Phase 3 dataset provenance, capping, conflict, audit, and temporal-split upgrades."""

from __future__ import annotations

import json
from pathlib import Path

import pandas as pd
import pytest

from datasets.prepare_dataset import (
    OUTPUT_COLUMNS,
    PROVENANCE_COLUMNS,
    RawRecord,
    SourceSpec,
    apply_domain_caps,
    apply_domain_exclusions,
    build_dataset_with_provenance,
    compute_dataset_structure_audit,
    extract_effective_domain,
    extract_registered_domain,
    file_sha256,
    load_excluded_domains_file,
    load_source_manifest,
    main as prepare_main,
    normalize_url,
    prepare_dataset,
    split_by_domain_group,
    split_temporal_and_domain_isolated,
)


def test_corroborating_provenance_preserved_and_earliest_timestamp_wins(
    tmp_path: Path,
) -> None:
    # Deliberately name the earlier-sighted source 'z_feed' (> 'a_feed') to prove
    # primary selection uses earliest valid observation_time rather than alpha order.
    records = [
        RawRecord(
            raw_url="https://phish-alpha.test/login?id=7",
            label=1,
            source="a_feed",
            collected_at="2027-01-05T12:00:00+00:00",
            observation_time="2027-01-05T10:00:00+00:00",
            is_synthetic=True,
            source_url="https://example.invalid/a_feed",
            license="academic_only",
            attribution="Source A",
            redistribution="prohibited",
        ),
        RawRecord(
            raw_url="HTTPS://PHISH-ALPHA.TEST:443/login?id=7",
            label=1,
            source="z_feed",
            collected_at="2027-01-05T13:00:00+00:00",
            observation_time="2027-01-04T08:30:00+00:00",
            is_synthetic=True,
            source_url="https://example.invalid/z_feed",
            license="proprietary_local_research",
            attribution="Source Z",
            redistribution="prohibited",
        ),
        # Duplicate occurrence from a_feed should increment occurrences, not add noise.
        RawRecord(
            raw_url="https://phish-alpha.test/login?id=7",
            label=1,
            source="a_feed",
            collected_at="2027-01-05T12:00:00+00:00",
            observation_time="2027-01-05T10:00:00+00:00",
            is_synthetic=True,
            source_url="https://example.invalid/a_feed",
            license="academic_only",
            attribution="Source A",
            redistribution="prohibited",
        ),
    ]

    result = build_dataset_with_provenance(records)
    assert list(result.dataframe.columns) == list(OUTPUT_COLUMNS)
    assert list(result.provenance_df.columns) == list(PROVENANCE_COLUMNS)
    assert len(result.dataframe) == 1
    assert result.dataframe.loc[0, "source"] == "z_feed"
    assert result.stats["dropped_duplicate"] == 2
    assert result.stats["multi_source_urls"] == 1
    assert result.stats["corroborating_provenance_rows"] == 1

    prov = result.provenance_df.set_index("source")
    assert len(prov) == 2
    assert bool(prov.loc["z_feed", "is_primary"]) is True
    assert prov.loc["z_feed", "status"] == "retained"
    assert prov.loc["z_feed", "observation_time"] == "2027-01-04T08:30:00+00:00"
    assert prov.loc["z_feed", "source_url"] == "https://example.invalid/z_feed"
    assert prov.loc["z_feed", "redistribution"] == "prohibited"
    assert int(prov.loc["z_feed", "occurrences"]) == 1

    assert bool(prov.loc["a_feed", "is_primary"]) is False
    assert prov.loc["a_feed", "status"] == "corroborating"
    assert prov.loc["a_feed", "attribution"] == "Source A"
    assert int(prov.loc["a_feed", "occurrences"]) == 2


def test_source_manifest_mixes_inverted_and_standard_sources(tmp_path: Path) -> None:
    phi_csv = tmp_path / "phi_like.csv"
    phi_csv.write_text(
        "URL,label\n"
        "https://docs-1.example/guide,1\n"
        "https://docs-2.example/ref,1\n"
        "https://docs-3.example/api,1\n"
        "https://docs-4.example/faq,1\n"
        "https://docs-5.example/about,1\n"
        "http://phi-phish-1.test/login,0\n"
        "http://phi-phish-2.test/verify,0\n",
        encoding="utf-8",
    )
    pt_csv = tmp_path / "pt_like.csv"
    pt_csv.write_text(
        "phish_link,submission_time\n"
        "https://pt-1.test/auth,2027-01-01T01:00:00Z\n"
        "https://pt-2.test/signin,2027-01-01T02:00:00Z\n"
        "https://pt-3.test/confirm,2027-01-01T03:00:00Z\n",
        encoding="utf-8",
    )

    manifest_path = tmp_path / "manifest.json"
    manifest_path.write_text(
        json.dumps(
            {
                "sources": [
                    {
                        "path": "phi_like.csv",
                        "source_name": "phiusiil_sample",
                        "source_url": "https://example.invalid/uci-phiusiil",
                        "collected_at": "2027-01-01T00:00:00+00:00",
                        "input_format": "labeled_csv",
                        "url_column": "URL",
                        "label_column": "label",
                        "invert_labels": True,
                        "is_synthetic": True,
                        "license": "CC BY 4.0",
                        "attribution": "UCI PhiUSIIL",
                        "redistribution": "permitted_with_attribution",
                        "academic_only": False,
                    },
                    {
                        "path": "pt_like.csv",
                        "source_name": "phishtank_sample",
                        "source_url": "https://example.invalid/phishtank",
                        "collected_at": "2027-01-01T06:00:00+00:00",
                        "label": 1,
                        "input_format": "csv",
                        "url_column": "phish_link",
                        "timestamp_column": "submission_time",
                        "is_synthetic": True,
                        "license": "proprietary_tou",
                        "attribution": "PhishTank",
                        "redistribution": "prohibited",
                        "academic_only": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )

    specs = load_source_manifest(manifest_path)
    assert len(specs) == 2
    assert specs[0].invert_labels is True
    assert specs[1].invert_labels is False

    out_dir = tmp_path / "out"
    rc = prepare_main(
        [
            "--manifest",
            str(manifest_path),
            "--allow-unbounded-domains",
            "--output-dir",
            str(out_dir),
        ]
    )
    assert rc == 0

    meta = json.loads((out_dir / "dataset_metadata.json").read_text(encoding="utf-8"))
    assert meta["schema_version"] == "1.1.0"
    assert meta["is_synthetic"] is True
    assert meta["sources"][0]["license"] == "CC BY 4.0"
    assert meta["sources"][1]["redistribution"] == "prohibited"
    assert meta["sources"][1]["academic_only"] is True
    assert meta["sources"][1]["sha256"]

    full_df = pd.read_csv(out_dir / "urls_dataset.csv")
    labels = dict(zip(full_df["url"], full_df["label"]))
    assert labels["https://docs-1.example/guide"] == 0
    assert labels["http://phi-phish-1.test/login"] == 1
    assert labels["https://pt-1.test/auth"] == 1

    # Original submission_time must stay in observation_time while collected_at stays snapshot time.
    prov_df = pd.read_csv(out_dir / "url_provenance.csv")
    pt_row = prov_df.loc[prov_df["url"] == "https://pt-1.test/auth"].iloc[0]
    assert pt_row["collected_at"] == "2027-01-01T06:00:00+00:00"
    assert pt_row["observation_time"] == "2027-01-01T01:00:00Z"

    # Bad manifest missing required fields fails explicitly.
    bad_manifest = tmp_path / "bad_manifest.json"
    bad_manifest.write_text(json.dumps([{"path": "x.csv"}]), encoding="utf-8")
    with pytest.raises(ValueError, match="missing required string key"):
        load_source_manifest(bad_manifest)


def test_private_suffix_handling_and_domain_capping(tmp_path: Path) -> None:
    assert extract_registered_domain("https://sub.t1.web.app/login") == "web.app"
    assert extract_effective_domain("https://sub.t1.web.app/login") == "t1.web.app"
    assert extract_registered_domain("https://a.firebaseapp.com/x") == "firebaseapp.com"
    assert extract_effective_domain("https://a.firebaseapp.com/x") == "a.firebaseapp.com"
    assert extract_effective_domain("https://user.github.io/docs") == "user.github.io"
    assert extract_effective_domain("https://foo.repl.co/p") == "foo.repl.co"

    ts = "2027-01-01T00:00:00+00:00"
    records: list[RawRecord] = []
    # 5 URLs on tenant1.web.app (incl. sub-subdomain) + 5 URLs on tenant2.web.app
    for i in range(5):
        prefix = "sub." if i % 2 == 0 else ""
        records.append(
            RawRecord(f"https://{prefix}tenant1.web.app/p{i}", 1, "ph", ts, True)
        )
        records.append(RawRecord(f"https://tenant2.web.app/q{i}", 1, "ph", ts, True))
    # Additional distinct registered phishing domains so default registered-scope splitting has >= 2 groups.
    records.append(RawRecord("https://other-phish.test/login", 1, "ph", ts, True))
    records.append(RawRecord("https://third-phish.xyz/verify", 1, "ph", ts, True))
    # Legitimate URLs on distinct domains
    for i in range(6):
        records.append(RawRecord(f"https://legit-{i}.example/docs/{i}", 0, "lg", ts, True))

    built = build_dataset_with_provenance(records)

    # Effective scope caps each tenant independently at 2 -> 4 web.app URLs remain.
    eff_df_a, eff_drop_a, eff_rep = apply_domain_caps(
        built.dataframe, max_per_domain=2, cap_scope="effective", random_state=42
    )
    eff_df_b, _, _ = apply_domain_caps(
        built.dataframe, max_per_domain=2, cap_scope="effective", random_state=42
    )
    assert eff_df_a["url"].tolist() == eff_df_b["url"].tolist()
    assert int((eff_df_a["group_domain"] == "web.app").sum()) == 4
    assert len(eff_drop_a) == 6
    assert eff_rep["enabled"] is True
    assert (
        eff_rep["after_concentration"]["phishing_1"]["effective"]["max_domain_count"]
        == 2
    )
    assert (
        eff_rep["before_concentration"]["phishing_1"]["effective"]["max_domain_count"]
        == 5
    )

    # Registered scope caps all *.web.app combined at 2.
    reg_df, reg_drop, reg_rep = apply_domain_caps(
        built.dataframe, max_per_domain=2, cap_scope="registered", random_state=42
    )
    assert int((reg_df["group_domain"] == "web.app").sum()) == 2
    assert len(reg_drop) == 8
    assert (
        reg_rep["after_concentration"]["phishing_1"]["registered"]["max_domain_share"]
        < reg_rep["before_concentration"]["phishing_1"]["registered"]["max_domain_share"]
        or reg_rep["after_concentration"]["phishing_1"]["registered"]["max_domain_count"]
        == 2
    )

    # Combined effective tenant cap (2) + platform cap (3) -> 3 total web.app URLs.
    combo_df, _, combo_rep = apply_domain_caps(
        built.dataframe,
        max_per_domain=2,
        cap_scope="effective",
        max_per_platform_domain=3,
        random_state=42,
    )
    assert int((combo_df["group_domain"] == "web.app").sum()) == 3
    assert combo_rep["dropped_by_primary_cap"] == 6
    assert combo_rep["dropped_by_platform_cap"] == 1

    # End-to-end prepare_dataset marks capped URLs in url_provenance.csv.
    raw_csv = tmp_path / "cap_input.csv"
    pd.DataFrame(
        {
            "url": [r.raw_url for r in records],
            "label": [r.label for r in records],
        }
    ).to_csv(raw_csv, index=False)
    out_dir = tmp_path / "cap_out"
    meta = prepare_dataset(
        sources=[SourceSpec(raw_csv, "cap_src", ts, input_format="labeled_csv", is_synthetic=True)],
        output_dir=out_dir,
        max_per_domain=2,
        domain_cap_scope="effective",
        max_per_platform_domain=3,
        test_size=0.33,
        random_state=42,
    )
    assert meta["preparation_stats"]["dropped_domain_cap"] == 7
    prov_df = pd.read_csv(out_dir / "url_provenance.csv")
    assert int((prov_df["status"] == "dropped_domain_cap").sum()) == 7

    # Effective-scope split separates tenants on web.app cleanly when requested.
    ph_only_eff = eff_df_a.copy()
    train_eff, test_eff, strat = split_by_domain_group(
        ph_only_eff, test_size=0.33, random_state=42, group_scope="effective"
    )
    assert "group_scope=effective" in strat
    train_tenants = {extract_effective_domain(u) for u in train_eff["url"]}
    test_tenants = {extract_effective_domain(u) for u in test_eff["url"]}
    assert train_tenants.isdisjoint(test_tenants)


def test_label_conflicts_report_url_and_domain_conflicts() -> None:
    ts = "2027-01-01T00:00:00+00:00"
    records = [
        # Cross-source conflicting URL (a_legit vs z_phish -> BOTH dropped!)
        RawRecord("https://conflict.example/shared", 0, "a_legit", ts, True),
        RawRecord("https://CONFLICT.EXAMPLE:443/shared", 1, "z_phish", ts, True),
        # Within-source conflicting URL
        RawRecord("http://intra.test/page", 0, "same_src", ts, True),
        RawRecord("http://intra.test/page", 1, "same_src", ts, True),
        # Shared private-suffix platform domain (different tenants, different labels -> NOT URL conflict!)
        RawRecord("https://good-project.github.io/docs", 0, "legit_src", ts, True),
        RawRecord("https://bad-kit.github.io/login", 1, "phish_src", ts, True),
        # Same effective domain hosting both classes
        RawRecord("https://compromised.example/about", 0, "legit_src", ts, True),
        RawRecord("https://compromised.example/wp-admin/login", 1, "phish_src", ts, True),
    ]

    result = build_dataset_with_provenance(records)
    retained_urls = set(result.dataframe["url"].tolist())
    assert "https://conflict.example/shared" not in retained_urls
    assert "http://intra.test/page" not in retained_urls
    assert len(retained_urls) == 4

    url_conf = result.conflicts_report["url_level_conflicts"]
    assert url_conf["unique_urls_dropped"] == 2
    assert url_conf["total_rows_dropped"] == 4
    assert url_conf["cross_source_conflicts"] == 1
    assert url_conf["within_source_conflicts"] == 1
    assert "never_resolved_by_source_order" in url_conf["resolution_policy"]

    reg_conf = result.conflicts_report["domain_level_conflicts"]["registered_domain"]
    reg_map = {item["domain"]: item for item in reg_conf["domains"]}
    assert set(reg_map.keys()) == {"github.io", "compromised.example"}
    assert reg_map["github.io"]["is_private_suffix_platform"] is True
    assert reg_map["github.io"]["distinct_private_suffix_tenants"] == 2
    assert reg_map["compromised.example"]["is_private_suffix_platform"] is False

    eff_conf = result.conflicts_report["domain_level_conflicts"]["effective_domain"]
    eff_names = {item["domain"] for item in eff_conf["domains"]}
    assert eff_names == {"compromised.example"}

    prov_dropped = result.provenance_df.loc[
        result.provenance_df["status"] == "dropped_conflicting_label"
    ]
    assert len(prov_dropped) == 4


def test_structure_audit_detects_shortcuts_and_fragment_stripping() -> None:
    assert normalize_url("https://doc.example/a#sec1", strip_fragment=False)[0] != (
        normalize_url("https://doc.example/a#sec2", strip_fragment=False)[0]
    )
    assert normalize_url("https://doc.example/a#sec1", strip_fragment=True)[0] == (
        "https://doc.example/a"
    )

    ts = "2027-01-01T00:00:00+00:00"
    records = [
        RawRecord(f"https://legit-{i}.example/", 0, "src_legit", ts, True, scheme_synthesized=True)
        for i in range(10)
    ] + [
        RawRecord(f"http://phish-{i}.app/v2/2026/login?id={i}", 1, "src_phish", ts, True)
        for i in range(10)
    ]
    built = build_dataset_with_provenance(records)
    audit = compute_dataset_structure_audit(
        built.dataframe,
        scheme_synthesized_rows=built.stats["scheme_synthesized_rows"],
    )

    assert audit["source_distribution"]["cramers_v_source_label"] == pytest.approx(1.0)
    assert audit["by_class"]["legitimate_0"]["schemes"]["https_pct"] == 100.0
    assert audit["by_class"]["legitimate_0"]["structure"]["root_only_pct"] == 100.0
    assert audit["by_class"]["legitimate_0"]["structure"]["url_len_minus_host_len_eq_9"] == 10
    assert audit["by_class"]["phishing_1"]["structure"]["has_query_pct"] == 100.0
    assert audit["by_class"]["phishing_1"]["structure"]["numeric_path_segment"] == 10
    assert audit["by_class"]["phishing_1"]["tlds"]["modern_target_tlds"]["app"]["count"] == 10

    codes = {w["code"] for w in audit["shortcut_warnings"]}
    assert {
        "scheme_shortcut_risk",
        "root_only_structural_bias",
        "query_parameter_shortcut_risk",
        "source_label_correlation_high",
        "domain_concentration_high",
        "scheme_synthesized_rows_present",
    }.issubset(codes)


def test_temporal_holdout_isolation_and_domain_exclusion(tmp_path: Path) -> None:
    src_csv = tmp_path / "temporal.csv"
    src_csv.write_text(
        "url,label,observation_time,collected_at\n"
        # T1 training rows (< 2027-01-10)
        "https://train-l1.example/docs,0,2027-01-01T00:00:00Z,2027-01-02T00:00:00Z\n"
        "https://train-l2.example/blog,0,2027-01-03T00:00:00Z,2027-01-04T00:00:00Z\n"
        "http://train-p1.test/login,1,2027-01-02T00:00:00Z,2027-01-02T00:00:00Z\n"
        "http://train-p2.test/verify,1,2027-01-05T00:00:00Z,2027-01-05T00:00:00Z\n"
        # observation_time < cutoff even though collected_at >= cutoff -> MUST land in train!
        "https://early-obs.example/page,0,2027-01-08T00:00:00Z,2027-01-15T00:00:00Z\n"
        # T2 future rows (>= 2027-01-10)
        "https://future-l1.example/guide,0,2027-01-12T00:00:00Z,2027-01-12T00:00:00Z\n"
        "http://future-p1.test/auth,1,2027-01-14T00:00:00Z,2027-01-14T00:00:00Z\n"
        # T2 row overlapping a T1 training domain -> MUST be dropped from test, NOT moved to train!
        "https://train-l1.example/new-path,0,2027-01-16T00:00:00Z,2027-01-16T00:00:00Z\n"
        # Domain listed in excluded domains file -> dropped before splitting
        "https://excluded-hist.example/home,0,2027-01-13T00:00:00Z,2027-01-13T00:00:00Z\n",
        encoding="utf-8",
    )
    excl_file = tmp_path / "exclude.txt"
    excl_file.write_text("# historical PhiUSIIL domains\nexcluded-hist.example\n", encoding="utf-8")

    out_dir = tmp_path / "temporal_out"
    meta = prepare_dataset(
        sources=[
            SourceSpec(
                path=src_csv,
                source_name="temp_src",
                collected_at="2027-01-20T00:00:00+00:00",
                input_format="labeled_csv",
                timestamp_column="observation_time",
                is_synthetic=True,
            )
        ],
        output_dir=out_dir,
        allow_unbounded_domains=True,
        temporal_cutoff="2027-01-10T00:00:00Z",
        exclude_domains_file=excl_file,
    )

    assert meta["evaluation_isolation"]["mode"] == "temporal_and_unseen_domain"
    assert meta["evaluation_isolation"]["excluded_domains"]["dropped_rows"] == 1
    assert meta["split"]["leakage_free_verified"] is True
    assert meta["split"]["train_test_domain_overlap"] == 0

    t_rep = meta["evaluation_isolation"]["temporal_split"]
    assert t_rep["strict_temporal_order_verified"] is True
    assert t_rep["dropped_test_overlapping_domain_rows"] == 1
    assert t_rep["dropped_test_overlapping_domains"] == 1
    assert t_rep["used_observation_time_rows"] == 8
    assert t_rep["used_collected_at_fallback_rows"] == 0

    train_df = pd.read_csv(out_dir / "train.csv")
    test_df = pd.read_csv(out_dir / "test.csv")
    assert "https://early-obs.example/page" in set(train_df["url"])
    assert "https://train-l1.example/new-path" not in set(train_df["url"])
    assert "https://train-l1.example/new-path" not in set(test_df["url"])
    assert "https://excluded-hist.example/home" not in set(train_df["url"])
    assert "https://excluded-hist.example/home" not in set(test_df["url"])
    assert set(test_df["url"]) == {
        "https://future-l1.example/guide",
        "http://future-p1.test/auth",
    }

    prov_df = pd.read_csv(out_dir / "url_provenance.csv")
    excl_prov = prov_df.loc[prov_df["url"] == "https://excluded-hist.example/home"].iloc[0]
    assert excl_prov["status"] == "dropped_excluded_domain"

    # Invalid cutoff or single-class temporal partition must fail loudly.
    full_df = pd.read_csv(out_dir / "urls_dataset.csv")
    with pytest.raises(ValueError, match="Invalid ISO-8601"):
        split_temporal_and_domain_isolated(full_df, prov_df, "not-a-date")
    with pytest.raises(ValueError, match="empty partition"):
        split_temporal_and_domain_isolated(full_df, prov_df, "2030-01-01T00:00:00Z")


def test_single_tenant_exclusion_has_no_platform_collateral_damage(
    tmp_path: Path,
) -> None:
    ex_file = tmp_path / "exclude.txt"
    ex_file.write_text("evil.web.app\ngithub.io\n", encoding="utf-8")
    excluded = load_excluded_domains_file(ex_file)
    assert excluded.tenant_domains == frozenset({"evil.web.app"})
    assert excluded.platform_domains == frozenset({"github.io"})

    ts = "2027-01-01T00:00:00+00:00"
    built = build_dataset_with_provenance(
        [
            RawRecord("https://evil.web.app/phish", 1, "s", ts, True),
            RawRecord("https://sub.evil.web.app/phish2", 1, "s", ts, True),
            RawRecord("https://innocent.web.app/docs", 0, "s", ts, True),
            RawRecord("https://good.github.io/site", 0, "s", ts, True),
            RawRecord("https://bad.github.io/kit", 1, "s", ts, True),
        ]
    )
    filtered, dropped, rep = apply_domain_exclusions(built.dataframe, excluded)
    assert filtered["url"].tolist() == ["https://innocent.web.app/docs"]
    assert len(dropped) == 4
    assert rep["excluded_tenant_entries"] == 1
    assert rep["excluded_platform_entries"] == 1

    # Plain set[str] backward compatibility must also avoid platform collateral damage.
    filtered_set, _, _ = apply_domain_exclusions(built.dataframe, {"evil.web.app"})
    assert "https://innocent.web.app/docs" in set(filtered_set["url"])
    assert "https://evil.web.app/phish" not in set(filtered_set["url"])


def test_metadata_provenance_summary_and_checksums_stay_consistent(
    tmp_path: Path,
) -> None:
    csv_path = tmp_path / "mixed.csv"
    pd.DataFrame(
        [
            ("https://dup.example/p", 1, "src_a", "2027-01-01T00:00:00Z"),
            ("https://dup.example/p", 1, "src_b", "2027-01-02T00:00:00Z"),
            ("https://ph1.test/a", 1, "src_a", "2027-01-01T00:00:00Z"),
            ("https://ph2.test/a", 1, "src_a", "2027-01-01T00:00:00Z"),
            ("https://ph3.test/a", 1, "src_a", "2027-01-01T00:00:00Z"),
            ("https://lg1.example/a", 0, "src_l", "2027-01-01T00:00:00Z"),
            ("https://lg2.example/a", 0, "src_l", "2027-01-01T00:00:00Z"),
            ("https://lg3.example/a", 0, "src_l", "2027-01-01T00:00:00Z"),
        ],
        columns=["url", "label", "source", "collected_at"],
    ).to_csv(csv_path, index=False)

    ex_file = tmp_path / "ex.txt"
    ex_file.write_text("dup.example\n", encoding="utf-8")
    out_dir = tmp_path / "out"
    meta = prepare_dataset(
        sources=[
            SourceSpec(
                csv_path,
                "src_a",
                "2027-01-01T00:00:00Z",
                input_format="labeled_csv",
                is_synthetic=True,
            )
        ],
        output_dir=out_dir,
        allow_unbounded_domains=True,
        exclude_domains_file=ex_file,
        test_size=0.33,
        random_state=42,
    )

    prov_df = pd.read_csv(out_dir / "url_provenance.csv")
    assert meta["provenance_summary"]["pre_filter_multi_source_urls"] == 1
    assert meta["provenance_summary"]["pre_filter_corroborating_provenance_rows"] == 1
    assert meta["provenance_summary"]["multi_source_urls"] == 0
    assert meta["provenance_summary"]["corroborating_provenance_rows"] == 0
    assert meta["preparation_stats"]["multi_source_urls"] == 0
    assert meta["preparation_stats"]["corroborating_provenance_rows"] == 0
    assert int((prov_df["status"] == "corroborating").sum()) == 0
    assert meta["provenance_summary"]["total_provenance_rows"] == len(prov_df)

    # Verify every artifact SHA-256 checksum matches disk contents.
    for entry in meta["artifacts"].values():
        assert file_sha256(Path(entry["path"])) == entry["sha256"]


def test_temporal_split_refuses_silent_collected_at_fallback_and_checks_semantics(
    tmp_path: Path,
) -> None:
    ts = "2027-01-20T00:00:00+00:00"
    records = [
        # Legitimate rows with NO observation_time (only local import collected_at!)
        RawRecord("https://old-legit-1.example/a", 0, "phiusiil", ts, True, observation_time=None, timestamp_kind="import_timestamp"),
        RawRecord("https://old-legit-2.example/a", 0, "phiusiil", ts, True, observation_time=None, timestamp_kind="import_timestamp"),
        # Phishing rows with real submission_time
        RawRecord("http://p1.test/login", 1, "pt", ts, True, observation_time="2027-01-01T00:00:00Z", timestamp_kind="phishing_submission"),
        RawRecord("http://p2.test/verify", 1, "pt", ts, True, observation_time="2027-01-15T00:00:00Z", timestamp_kind="phishing_submission"),
        RawRecord("http://p3.test/auth", 1, "pt", ts, True, observation_time="2027-01-02T00:00:00Z", timestamp_kind="phishing_submission"),
    ]
    built = build_dataset_with_provenance(records)

    # Default MUST refuse silent collected_at fallback instead of putting old legit rows in future test.
    with pytest.raises(ValueError, match="allow_collected_at_fallback"):
        split_temporal_and_domain_isolated(
            built.dataframe,
            built.provenance_df,
            "2027-01-10T00:00:00Z",
        )

    # Mixed explicit semantics (benign_crawl vs phishing_submission) emit comparability warning.
    mixed_records = [
        RawRecord("https://c1.example/docs", 0, "cc", ts, True, observation_time="2027-01-01T00:00:00Z", timestamp_kind="benign_crawl"),
        RawRecord("https://c2.example/guide", 0, "cc", ts, True, observation_time="2027-01-12T00:00:00Z", timestamp_kind="benign_crawl"),
        RawRecord("http://p1.test/login", 1, "pt", ts, True, observation_time="2027-01-02T00:00:00Z", timestamp_kind="phishing_submission"),
        RawRecord("http://p2.test/auth", 1, "pt", ts, True, observation_time="2027-01-14T00:00:00Z", timestamp_kind="phishing_submission"),
    ]
    built_mixed = build_dataset_with_provenance(mixed_records)
    _, _, rep = split_temporal_and_domain_isolated(
        built_mixed.dataframe,
        built_mixed.provenance_df,
        "2027-01-10T00:00:00Z",
    )
    assert rep["timestamp_kinds_by_class"] == {
        "legitimate_0": ["benign_crawl"],
        "phishing_1": ["phishing_submission"],
    }
    assert any("differ across classes" in w for w in rep["timestamp_comparability_warnings"])

    # Invalid explicit timestamp_kind in manifest fails fast.
    bad_manifest = tmp_path / "bad_kind.json"
    bad_manifest.write_text(
        json.dumps(
            [
                {
                    "path": "x.csv",
                    "source_name": "s",
                    "collected_at": ts,
                    "timestamp_kind": "made_up_kind",
                }
            ]
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid timestamp_kind"):
        load_source_manifest(bad_manifest)


def test_temporal_split_metadata_provenance_and_cli_flags_end_to_end(
    tmp_path: Path,
) -> None:
    src_csv = tmp_path / "cli_temporal.csv"
    src_csv.write_text(
        "url,label,submission_time\n"
        "https://l1.example/a#s1,0,2027-01-01T00:00:00Z\n"
        "https://l1.example/a#s2,0,2027-01-01T00:00:00Z\n"
        "https://l2.example/a,0,2027-01-02T00:00:00Z\n"
        "http://p1.test/a,1,2027-01-01T00:00:00Z\n"
        "http://p2.test/a,1,2027-01-02T00:00:00Z\n"
        "https://t1.web.app/1,1,2027-01-01T00:00:00Z\n"
        "https://t1.web.app/2,1,2027-01-01T00:00:00Z\n"
        "https://t1.web.app/3,1,2027-01-01T00:00:00Z\n"
        "https://l3.example/future,0,2027-01-12T00:00:00Z\n"
        "http://p3.test/future,1,2027-01-13T00:00:00Z\n"
        "https://l1.example/overlap-future,0,2027-01-14T00:00:00Z\n"
        "https://undated.example/x,0,not-a-timestamp\n"
        "https://excl.example/y,0,2027-01-12T00:00:00Z\n",
        encoding="utf-8",
    )
    excl_file = tmp_path / "excl.txt"
    excl_file.write_text("excl.example\n", encoding="utf-8")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "sources": [
                    {
                        "path": "cli_temporal.csv",
                        "source_name": "cli_src",
                        "collected_at": "2027-01-20T00:00:00Z",
                        "input_format": "labeled_csv",
                        "timestamp_column": "submission_time",
                        "timestamp_kind": "synthetic_test",
                        "is_synthetic": True,
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    out_dir = tmp_path / "cli_out"
    rc = prepare_main(
        [
            "--manifest",
            str(manifest),
            "--max-per-domain",
            "2",
            "--domain-cap-scope",
            "effective",
            "--max-per-platform-domain",
            "2",
            "--strip-fragments",
            "--temporal-cutoff",
            "2027-01-10T00:00:00Z",
            "--exclude-domains-file",
            str(excl_file),
            "--output-dir",
            str(out_dir),
        ]
    )
    assert rc == 0

    meta = json.loads((out_dir / "dataset_metadata.json").read_text(encoding="utf-8"))
    full_df = pd.read_csv(out_dir / "urls_dataset.csv")
    train_df = pd.read_csv(out_dir / "train.csv")
    test_df = pd.read_csv(out_dir / "test.csv")
    prov_df = pd.read_csv(out_dir / "url_provenance.csv")

    assert meta["split"]["full_dataset_rows"] == len(full_df)
    assert meta["split"]["split_total_rows"] == len(train_df) + len(test_df)
    assert meta["split"]["excluded_from_split_rows"] == len(full_df) - (
        len(train_df) + len(test_df)
    )
    assert meta["split"]["actual_test_fraction"] == round(
        len(test_df) / (len(train_df) + len(test_df)), 4
    )
    assert (
        int((prov_df["status"] == "dropped_temporal_undated").sum()) == 1
    )
    assert (
        int((prov_df["status"] == "dropped_temporal_domain_overlap").sum()) == 1
    )
    assert int((prov_df["status"] == "dropped_excluded_domain").sum()) == 1
    assert int((prov_df["status"] == "dropped_domain_cap").sum()) == 1
    for entry in meta["artifacts"].values():
        assert file_sha256(Path(entry["path"])) == entry["sha256"]


def test_effective_split_reports_registered_domain_overlap_honestly(
    tmp_path: Path,
) -> None:
    src = tmp_path / "eff.csv"
    rows = [
        (f"https://t{i}.web.app/p", 1) for i in range(6)
    ] + [
        (f"https://l{i}.example/p", 0) for i in range(6)
    ]
    pd.DataFrame(rows, columns=["url", "label"]).to_csv(src, index=False)
    out_dir = tmp_path / "eff_out"
    rc = prepare_main(
        [
            "--labeled-csv",
            f"{src}::eff_src::2027-01-01T00:00:00Z",
            "--synthetic",
            "--split-group-scope",
            "effective",
            "--allow-unbounded-domains",
            "--output-dir",
            str(out_dir),
            "--test-size",
            "0.33",
            "--seed",
            "42",
        ]
    )
    assert rc == 0
    meta = json.loads((out_dir / "dataset_metadata.json").read_text(encoding="utf-8"))
    assert meta["split"]["train_test_domain_overlap"] == 0
    assert meta["split"]["train_test_registered_domain_overlap"] == 1


def test_cli_collected_at_temporal_fallback_opt_in_and_default_refusal(
    tmp_path: Path,
) -> None:
    legit_csv = tmp_path / "legit_no_obs.csv"
    legit_csv.write_text(
        "url,label\n"
        "https://legit-early.example/docs,0\n"
        "https://legit-late.example/guide,0\n",
        encoding="utf-8",
    )
    phish_csv = tmp_path / "phish_with_obs.csv"
    phish_csv.write_text(
        "url,label,submission_time\n"
        "http://phish-early.test/login,1,2027-01-02T00:00:00Z\n"
        "http://phish-late.test/verify,1,2027-01-14T00:00:00Z\n",
        encoding="utf-8",
    )
    manifest = tmp_path / "fallback_manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "sources": [
                    {
                        "path": "legit_no_obs.csv",
                        "source_name": "legit_snapshot",
                        "collected_at": "2027-01-05T00:00:00Z",
                        "input_format": "labeled_csv",
                        "timestamp_kind": "import_timestamp",
                        "is_synthetic": True,
                    },
                    {
                        "path": "phish_with_obs.csv",
                        "source_name": "phish_feed",
                        "collected_at": "2027-01-20T00:00:00Z",
                        "input_format": "labeled_csv",
                        "timestamp_column": "submission_time",
                        "timestamp_kind": "phishing_submission",
                        "is_synthetic": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    # Default CLI without opt-in flag MUST fail loudly instead of silently using collected_at.
    with pytest.raises(ValueError, match="allow_collected_at_fallback"):
        prepare_main(
            [
                "--manifest",
                str(manifest),
                "--temporal-cutoff",
                "2027-01-10T00:00:00Z",
                "--allow-unbounded-domains",
                "--output-dir",
                str(tmp_path / "refused_out"),
            ]
        )

    # With both legit snapshots spanning cutoff and explicit opt-in flag, CLI succeeds with warnings.
    legit_late_csv = tmp_path / "legit_late_no_obs.csv"
    legit_late_csv.write_text(
        "url,label\nhttps://legit-future.example/about,0\n",
        encoding="utf-8",
    )
    manifest_opt = tmp_path / "fallback_opt_manifest.json"
    manifest_opt.write_text(
        json.dumps(
            {
                "sources": [
                    {
                        "path": "legit_no_obs.csv",
                        "source_name": "legit_t1",
                        "collected_at": "2027-01-05T00:00:00Z",
                        "input_format": "labeled_csv",
                        "timestamp_kind": "import_timestamp",
                        "is_synthetic": True,
                    },
                    {
                        "path": "legit_late_no_obs.csv",
                        "source_name": "legit_t2",
                        "collected_at": "2027-01-15T00:00:00Z",
                        "input_format": "labeled_csv",
                        "timestamp_kind": "import_timestamp",
                        "is_synthetic": True,
                    },
                    {
                        "path": "phish_with_obs.csv",
                        "source_name": "phish_feed",
                        "collected_at": "2027-01-20T00:00:00Z",
                        "input_format": "labeled_csv",
                        "timestamp_column": "submission_time",
                        "timestamp_kind": "phishing_submission",
                        "is_synthetic": True,
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    opt_out = tmp_path / "opt_in_out"
    rc = prepare_main(
        [
            "--manifest",
            str(manifest_opt),
            "--temporal-cutoff",
            "2027-01-10T00:00:00Z",
            "--allow-collected-at-temporal-fallback",
            "--allow-unbounded-domains",
            "--output-dir",
            str(opt_out),
        ]
    )
    assert rc == 0

    meta = json.loads((opt_out / "dataset_metadata.json").read_text(encoding="utf-8"))
    t_rep = meta["evaluation_isolation"]["temporal_split"]
    assert t_rep["allow_collected_at_fallback"] is True
    assert t_rep["used_collected_at_fallback_rows"] == 3
    assert t_rep["used_observation_time_rows"] == 2
    assert any("collected_at" in w for w in t_rep["timestamp_comparability_warnings"])
    assert any(
        "differ across classes" in w for w in t_rep["timestamp_comparability_warnings"]
    )
    prov_df = pd.read_csv(opt_out / "url_provenance.csv")
    assert list(prov_df.columns) == list(PROVENANCE_COLUMNS)
    assert len(PROVENANCE_COLUMNS) == 15
    for entry in meta["artifacts"].values():
        assert file_sha256(Path(entry["path"])) == entry["sha256"]


@pytest.mark.parametrize("col_name", ["group_domain", "domain", "url"])
def test_csv_domain_exclusion_loader_and_cli(tmp_path: Path, col_name: str) -> None:
    excl_csv = tmp_path / f"exclude_{col_name}.csv"
    if col_name == "url":
        rows = [
            "https://evil.web.app/phish/login",
            "https://bad.github.io/kit",
            "",
        ]
    else:
        rows = ["evil.web.app", "github.io", ""]
    excl_csv.write_text(
        f"# header comment\n{col_name}\n" + "\n".join(rows) + "\n",
        encoding="utf-8",
    )

    excluded = load_excluded_domains_file(excl_csv)
    if col_name == "url":
        assert excluded.tenant_domains == frozenset({"evil.web.app", "bad.github.io"})
        assert excluded.platform_domains == frozenset()
    else:
        assert excluded.tenant_domains == frozenset({"evil.web.app"})
        assert excluded.platform_domains == frozenset({"github.io"})

    if col_name == "domain":
        data_csv = tmp_path / "data.csv"
        pd.DataFrame(
            [
                ("https://evil.web.app/login", 1),
                ("https://sub.evil.web.app/x", 1),
                ("https://innocent.web.app/docs", 0),
                ("https://good.github.io/site", 0),
                ("https://bad.github.io/kit", 1),
                ("https://safe-1.example/a", 0),
                ("https://safe-2.example/b", 0),
                ("http://phish-1.test/c", 1),
                ("http://phish-2.xyz/d", 1),
            ],
            columns=["url", "label"],
        ).to_csv(data_csv, index=False)

        out_dir = tmp_path / "csv_excl_out"
        rc = prepare_main(
            [
                "--labeled-csv",
                f"{data_csv}::csv_excl_src::2027-01-01T00:00:00Z",
                "--synthetic",
                "--exclude-domains-file",
                str(excl_csv),
                "--allow-unbounded-domains",
                "--output-dir",
                str(out_dir),
                "--test-size",
                "0.33",
                "--seed",
                "42",
            ]
        )
        assert rc == 0

        full_df = pd.read_csv(out_dir / "urls_dataset.csv")
        retained = set(full_df["url"])
        assert "https://innocent.web.app/docs" in retained
        assert "https://evil.web.app/login" not in retained
        assert "https://sub.evil.web.app/x" not in retained
        assert "https://good.github.io/site" not in retained
        assert "https://bad.github.io/kit" not in retained

        meta = json.loads((out_dir / "dataset_metadata.json").read_text(encoding="utf-8"))
        excl_meta = meta["evaluation_isolation"]["excluded_domains"]
        assert excl_meta["enabled"] is True
        assert excl_meta["excluded_tenant_entries"] == 1
        assert excl_meta["excluded_platform_entries"] == 1
        assert excl_meta["dropped_rows"] == 4

        prov_df = pd.read_csv(out_dir / "url_provenance.csv")
        assert int((prov_df["status"] == "dropped_excluded_domain").sum()) == 4


def test_effective_domain_lru_cache_hits() -> None:
    extract_effective_domain.cache_clear()
    u1 = "https://sub.tenant1.web.app/login"
    u2 = "https://docs.python.org/3/library/urllib.parse.html"
    assert extract_effective_domain(u1) == "tenant1.web.app"
    assert extract_effective_domain(u2) == "python.org"
    assert extract_effective_domain(u1) == "tenant1.web.app"
    assert extract_effective_domain(u2) == "python.org"
    info = extract_effective_domain.cache_info()
    assert info.misses == 2
    assert info.hits == 2
    assert info.maxsize == 262_144
