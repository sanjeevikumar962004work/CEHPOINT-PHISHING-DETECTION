# Dataset Preparation and Training Workflow

External network access is **never** used inside
[prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py)
or [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py).
Both operate **strictly offline** on local CSV/text files and never visit, fetch,
resolve, or open submitted URLs.

> **Current Licensing Scope:** **Academic / internship evaluation only** (selected
> in ML Improvement Phase 3). Do **not** redistribute non-redistributable feeds
> (e.g., PhishTank, OpenPhish Community) or treat academic-only sources as cleared
> for commercial deployment.

> **Important:** `datasets/fixtures/synthetic_smoke_test.csv` contains 40 fictional
> RFC-2606/RFC-5737 URLs solely to verify pipeline code. Never use synthetic
> smoke-test outputs to claim real-world model performance or the 0.92 F1 target.

## 1. Audited Public Sources (See Phase 2 Research Report)

For full licensing evidence, rejected sources, and caveats, see
[ml_improvement_phase2_source_research.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/ml_improvement_phase2_source_research.md).

### Phishing URLs (`label = 1`) — Academic / Local Evaluation
- **PhishTank** (`https://data.phishtank.com/data/online-valid.csv`) — verified active phishing CSV with `submission_time`, `verification_time`, and `target`. New user registrations are closed (~since 2020), unauthenticated downloads are strictly rate-limited, and Terms of Use restrict redistribution/derivative works. **Do NOT redistribute.**
- **OpenPhish Community Feed** (`https://openphish.com/feed.txt`) — plain text, 1 URL/line, updated every 12 hours, no per-URL timestamps. Strictly **non-commercial / personal / academic research only**; cite `www.openphish.com` + date accessed. **Do NOT redistribute or use commercially.**
- **Retained PhiUSIIL phishing rows** (capped per domain) — historical anchor only while fresh timestamped snapshots accrue.

*Previously cited sources **not** recommended:*
- **PhishStats `phish_score.csv`** is **deprecated**; REST API ToS prohibits raw redistribution and relies on ML-generated scores.
- **Phishing.Database** carries an MIT repo license that does **not** override restrictive upstream feeds (e.g., OpenPhish/PhishTank), lacks per-URL sighting dates, and validates liveness rather than phishing semantics.
- **URLhaus** tracks malware payload delivery, not phishing-only URLs.

### Legitimate URLs (`label = 0`) — Full-URL Sources Only
- **Common Crawl URL Index (`cc-index` Parquet on S3)** intersected with permissive domain allow-filters (**Majestic Million — CC BY 3.0** and **Chrome UX Report / CrUX — CC BY 4.0**), filtered offline to `fetch_status = 200`, `text/html`, recent crawl windows, and scrubbed against all phishing/malware lists.
- **Wikimedia `externallinks` monthly dumps (`CC BY-SA 4.0`)** — human-curated citations reconstructed offline from MediaWiki ≥ 1.40 `el_to_domain_index` + `el_to_path` and scrubbed against blocklists/active domains.
- **Optional:** **Curlie (`CC BY 3.0`)** after active-domain filtering.
- **Do NOT convert domain-only lists** (Tranco, Majestic, CrUX, Cloudflare Radar) directly into `https://<domain>/` training rows — doing so recreates PhiUSIIL's bare-HTTPS shortcut bias. Note also that default Tranco includes Cloudflare Radar (**CC BY-NC 4.0**).

### Combined Historical Dataset (Already On Disk)
- **UCI PhiUSIIL Phishing URL Dataset** (DOI `10.24432/C5B02K`) — **`1 = legitimate` and `0 = phishing`** (pass `invert_labels: true` or `--invert-labeled-csv`). Note severe legitimate-class bare-HTTPS structural collapse (`100%` root-only HTTPS).

## 2. Manifest-Driven Pipeline (Recommended, v1.1.0)

Use `--manifest <path.json>` to mix sources with distinct schemas, label inversions,
per-row timestamp columns, and complete licensing provenance:

```json
{
  "sources": [
    {
      "path": "raw/phishtank/online-valid.csv",
      "source_name": "phishtank",
      "source_url": "https://data.phishtank.com/data/online-valid.csv",
      "collected_at": "2027-01-10T00:00:00+00:00",
      "label": 1,
      "input_format": "csv",
      "url_column": "url",
      "timestamp_column": "submission_time",
      "timestamp_kind": "phishing_submission",
      "license": "PhishTank Terms of Use",
      "attribution": "PhishTank (Cisco Talos)",
      "redistribution": "prohibited",
      "academic_only": true
    }
  ]
}
```

### Supported `timestamp_kind` Values

Explicitly declare `timestamp_kind` in every manifest source entry so temporal
evaluations never mix incompatible timestamps silently:

| `timestamp_kind` | Meaning | Category |
| --- | --- | --- |
| `phishing_submission` | When a phishing report was submitted (e.g., PhishTank `submission_time`) | Event timestamp |
| `phishing_verification` | When a phishing report was verified (e.g., PhishTank `verification_time`) | Event timestamp |
| `phishing_first_seen` | When a phishing URL was first observed (e.g., `dateadded` / `date_added`) | Event timestamp |
| `benign_crawl` | When a benign URL was crawled (e.g., Common Crawl `fetch_time`) | Event timestamp |
| `feed_snapshot` | Periodic snapshot timestamp of a live feed without per-URL timestamps | Non-event (warns) |
| `import_timestamp` | Local download/import date (e.g., PhiUSIIL local import timestamp) | Non-event (warns) |
| `synthetic_test` | Fictional fixture timestamp for automated pipeline tests only | Test-only |
| `unknown` | Timestamp column semantics not declared or unrecognized | Non-event (warns) |

When `timestamp_kind` is omitted in a manifest or CSV import, `prepare_dataset.py`
infers conservatively: `submission_time` → `phishing_submission`,
`verification_time` → `phishing_verification`, `dateadded`/`date_added` →
`phishing_first_seen`, missing sighting column or `collected_at` column →
`import_timestamp`, and any other column name → `unknown`. Invalid explicit
`timestamp_kind` values in a manifest fail fast with `ValueError`.

> **Provenance caveat for pre-merged CSVs:** If a CSV supplies a `source_column`
> that overrides `source_name` per row, `RawRecord` still inherits the parent
> manifest entry's `source_url`, `license`, `attribution`, and `redistribution`.
> Split multi-license datasets into separate manifest entries rather than relying
> on `source_column`.

Example command (do not run without actually downloading and verifying raw files):

```powershell
.\venv\Scripts\python.exe datasets/prepare_dataset.py `
  --manifest datasets/raw/pilot_manifest.json `
  --max-per-domain 5 `
  --domain-cap-scope effective `
  --max-per-platform-domain 200 `
  --split-group-scope registered `
  --strip-fragments `
  --output-dir datasets/processed/v2_pilot `
  --test-size 0.2 `
  --seed 42
```

For a **strict temporal + unseen-domain holdout**, add:

```powershell
  --temporal-cutoff 2027-01-15T00:00:00Z `
  --exclude-domains-file datasets/raw/phiusiil_domains.txt
```

### Temporal Timestamp Fallback & Domain Exclusion Rules

- **No silent `collected_at` fallback (default):** When `--temporal-cutoff` is
  enabled, `split_temporal_and_domain_isolated()` uses `observation_time` from
  primary provenance rows only. Rows lacking a valid ISO-8601 `observation_time`
  are **not** filled from local download/import `collected_at`; they are dropped
  from the split and marked `dropped_temporal_undated` in `url_provenance.csv`.
  If that leaves an empty or single-class partition, splitting raises `ValueError`
  with the count of rows missing `observation_time`.
- **Explicit fallback opt-in:** Pass `--allow-collected-at-temporal-fallback`
  (`allow_collected_at_fallback=True` in Python) **only** when snapshot/import
  timestamps are genuinely comparable. Fallback usage is counted in
  `used_collected_at_fallback_rows`, labeled `import_timestamp`, and triggers an
  explicit entry in `timestamp_comparability_warnings`.
- **Heterogeneous semantics warnings:** Whenever non-event kinds
  (`feed_snapshot`, `import_timestamp`, `unknown`) are used, or when
  `legitimate_0` and `phishing_1` carry different `timestamp_kind` sets (e.g.,
  `benign_crawl` vs `phishing_submission`), `temporal_split.timestamp_comparability_warnings`
  records the mismatch explicitly.
- **Temporal partition isolation:** Future test rows sharing a domain with
  `train` are **dropped from `test`** (never moved backwards into `train`) and
  marked `dropped_temporal_domain_overlap` in `url_provenance.csv`.
  `urls_dataset.csv` retains the curated pre-temporal-split corpus; read
  `split.full_dataset_rows`, `split.split_total_rows`,
  `split.excluded_from_split_rows`, and `split.actual_test_fraction`
  (`len(test) / (len(train) + len(test))`), and check
  `dataset_structure_audit.json["scope"]` (`curated_pre_temporal_split_dataset`
  vs `final_full_dataset`).
- **Tenant-safe domain exclusions (`--exclude-domains-file`):** Accepts
  plain-text (1 domain/URL per line, `#` comments allowed) or `.csv` files with
  a `group_domain`, `domain`, `hostname`, or `url` column. Entries specifying a
  PSL private-suffix tenant (e.g., `evil.web.app`) are placed in
  `tenant_domains` and exclude **only** that tenant (never sibling tenants like
  `innocent.web.app`). Bare/ICANN domains (e.g., `web.app`, `github.io`,
  `example.com`) are placed in `platform_domains` and exclude the whole domain.

Backward-compatible single-flag imports (`--phishing-source`,
`--legitimate-source`, `--labeled-csv`) remain supported.

## 3. Outputs Written by `prepare_dataset.py`

1. `urls_dataset.csv` — canonical 24 columns (`6` metadata + `18` `FEATURE_NAMES`), 100% backward compatible.
2. `train.csv` / `test.csv` — leak-free domain-grouped (or temporal + unseen-domain) splits.
3. **`url_provenance.csv` (15 columns)** — exact schema:
   `url,label,source,source_url,collected_at,observation_time,timestamp_kind,license,attribution,redistribution,is_synthetic,scheme_synthesized,occurrences,is_primary,status`.
   Every distinct corroborating source record is preserved (never silently discarded),
   with `status` in: `retained`, `corroborating`, `dropped_conflicting_label`,
   `dropped_domain_cap`, `dropped_excluded_domain`, `dropped_temporal_undated`,
   or `dropped_temporal_domain_overlap`.
4. **`domain_conflicts_report.json`** — URL-level conflicts dropped completely (never resolved by alphabetical source order) plus cross-label domains reported at both ICANN `registered_domain` and PSL-private-suffix `effective_domain` levels.
5. **`dataset_structure_audit.json`** — `scope`, class/source distributions, Cramér's V source-label correlation, HTTP/HTTPS, root/non-root/query, purely numeric path segments (`/\d+(?:/|$)` — does not count alphanumeric segments like `/v2/`), URL length stats/buckets, top TLDs + `.app`/`.dev`/`.io`/`.co`, domain concentration **before and after capping**, and automated shortcut warnings.
6. `dataset_metadata.json` (`schema_version: "1.1.0"`) — SHA-256 checksums for all 6 artifacts, source manifest + license + `timestamp_kind` fields, recomputed post-filter `provenance_summary` (alongside `pre_filter_*` counts), capping report, conflict counts, audit summary, evaluation isolation report, and split verification.

### Private-Suffix Note (`tldextract` Offline PSL Snapshot)

`prepare_dataset.py` uses two offline `tldextract` extractors (zero network access):
- `registered` (`include_psl_private_domains=False`): conservative platform grouping (`a.web.app` and `b.web.app` -> `web.app`).
- `effective` (`include_psl_private_domains=True`, bounded LRU cache `maxsize=262_144`): tenant-level separation for suffixes in Mozilla's bundled PSL private section (e.g., `web.app`, `firebaseapp.com`, `github.io`, `gitlab.io`, `repl.co`, `replit.app`, `cloudfront.net`, `s3.amazonaws.com`, `azurewebsites.net`, `blob.core.windows.net`, `herokuapp.com`, `vercel.app`, `netlify.app`, `pages.dev`, `workers.dev`, `appspot.com`, `blogspot.com`, `notion.site`, `webflow.io`, `glitch.me`, `duckdns.org`, `ngrok.io`, `ngrok-free.app`, `trycloudflare.com`, `myshopify.com`, `wixsite.com`).
  - **Verified bundled-snapshot gaps (collapse to registered domain):** `weeblysite.com`, `ipfs.io`, `wordpress.com`, `sites.google.com`, `docs.google.com`, `surge.sh`, and `forms.gle`.
  - **Training compatibility warning:** Keep `--split-group-scope registered` when feeding splits into `backend/app/model.py` or `backend/app/model_lifecycle.py`. Using `--split-group-scope effective` leaves `group_domain` overlap on shared platforms (e.g., `web.app`), which `model.py::_verify_no_domain_leakage()` rejects.

## 4. Train and Evaluate the Random Forest Model

Use the versioned lifecycle CLI (stages as `experimental`, never auto-activates):

```powershell
.\venv\Scripts\python.exe -m backend.app.model_lifecycle retrain `
  --train-csv datasets/processed/v2_pilot/train.csv `
  --test-csv datasets/processed/v2_pilot/test.csv `
  --dataset-metadata datasets/processed/v2_pilot/dataset_metadata.json `
  --model-dir models `
  --n-estimators 300 `
  --seed 42
```

## 5. Synthetic Smoke-Test Command (Pipeline Verification Only)

```powershell
.\venv\Scripts\python.exe datasets/prepare_dataset.py `
  --labeled-csv datasets/fixtures/synthetic_smoke_test.csv `
  --synthetic `
  --output-dir datasets/processed/synthetic_smoke_test `
  --test-size 0.2 `
  --seed 42
```

`model.py` refuses to write synthetic smoke-test artifacts directly into the root
`models/` directory unless `--allow-synthetic-in-root` is explicitly passed.
