# CEHPOINT — Fast-Track Prompt 1 Report: F-02 Fallback Audit & F-03 IPv4 Canonicalization

**Date:** 2027-01-01  
**Project Root:** `C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION`  
**Scope:** Part A (F-02 metadata fallback audit and fix) + Part B (F-03 obfuscated IPv4 canonicalization)  
**Git Status:** Workspace is not a Git repository; no commits created.

---

## 1. Executive Summary

- **Part A (F-02 Metadata Fallback): Fixed.** Auditing Phase 3.5 confirmed that `backend/app/model.py::train_and_evaluate()` silently resolved missing `dataset_metadata` / missing `preprocessing_contract` to an explicit `{"version": "1.0.0", "fragment_policy": "preserve"}` contract. Training now fails closed unless an explicit `preprocessing_contract` (or CLI `--fragment-policy`) is provided or `dataset_metadata.preprocessing_contract` is present and valid. Contradictory or ambiguous `normalization_notes` are rejected across both validation and training while preserving legacy runtime compatibility for existing models such as `exp_a_full_18`.
- **Part B (F-03 Obfuscated IPv4 Canonicalization): Fixed.** Added a single shared helper `backend/app/features.py::parse_canonical_ip()` and routed `backend/app/security.py` and `datasets/prepare_dataset.py` through it. Equivalent loopback, private, unspecified, and public IPv4 representations (`127.0.0.1`, `127.1`, `127.0.1`, `2130706433`, `0x7f000001`, `0x7f.0.0.1`, `0177.0.0.1`, `0177.0000.0000.0001`, etc.) now canonicalize identically across `has_ip_address`, `is_non_public_ip_hostname`, `extract_registrable_domain`, `normalize_list_entry(..., "domain")`, `extract_group_domain`, `extract_registered_domain`, `extract_effective_domain`, `apply_domain_exclusions`, `load_excluded_domains_file`, and `extract_url_tld`. Malformed numeric hosts (`999.999.999.999`, `08.0.0.1`, `12345`, `0x100000000`, `1.2.3.4.5`) are neither treated as valid IPs nor collapsed onto trailing numeric labels.
- **No datasets modified, no models trained, no model artifacts replaced, and no existing tests weakened or removed.**

---

## 2. Part A — F-02 Metadata Fallback Audit & Fix

### Confirmed Defect
In Phase 3.5, `train_and_evaluate()` fell back to `fragment_policy="preserve"` when `dataset_metadata` was `None` or lacked a `preprocessing_contract` key, stamping `{"version": "1.0.0", "fragment_policy": "preserve"}` onto newly trained models even when the dataset's actual preprocessing was unknown. In addition, `resolve_and_validate_preprocessing_contract()` did not check `normalization_notes` for contradictory or ambiguous fragment-handling claims.

### Implemented Changes
1. **`backend/app/features.py`**
   - Added `_infer_note_fragment_policy(metadata)` (lines 90–116) scanning `normalization_notes` for `"fragments stripped"` vs `"fragment case preserved"`; raises `ValueError("Ambiguous normalization_notes: ...")` if both claims appear.
   - Updated `resolve_and_validate_preprocessing_contract()` (lines 119–175):
     - If `preprocessing_contract` is absent and `allow_legacy_missing=True`, rejects metadata whose `normalization_notes` claim `"fragments stripped"` (`ValueError`), refusing to fall back to legacy `"preserve"`.
     - If `preprocessing_contract` is present, validates version/policy and rejects contradictions against `normalization_notes` (`ValueError`).
     - Preserves legacy compatibility (`{"version": "0.0.0-legacy", "fragment_policy": "preserve"}`) for existing artifacts such as `models/experiments/exp_a_full_18` when `preprocessing_contract` is absent and no contradictory notes exist.
2. **`backend/app/model.py`**
   - Updated `train_and_evaluate()` (lines 285–345):
     - When `preprocessing_contract is None` and (`dataset_metadata is None` or `"preprocessing_contract" not in dataset_metadata`), raises `ValueError`: *"Training requires an explicit preprocessing_contract or dataset_metadata.preprocessing_contract; refusing to silently assume fragment_policy='preserve'."*
     - When `preprocessing_contract` is explicitly supplied alongside `dataset_metadata`, rejects contradictions against `dataset_metadata["preprocessing_contract"]` OR `dataset_metadata["normalization_notes"]`.
   - Exposed `preprocessing_contract` kwarg on `train_from_files()` and `--fragment-policy {preserve,strip}` on the `model.py` CLI (lines 1108–1116, 1141–1158).
3. **`backend/app/model_lifecycle.py`**
   - Exposed `preprocessing_contract` kwarg on `retrain_versioned_release()` (lines 433–453) and `--fragment-policy {preserve,strip}` on the `retrain` CLI subcommand (lines 822–830, 875–898).
   - Fixed a parameter typo (`min_flip_rate` → `max_flip_rate`) introduced during editing before running tests.
4. **Legacy Dataset Metadata Compatibility Check**
   - Read-only check of `datasets/processed/dataset_metadata.json` confirmed `schema_version: "1.0.0"`, no `preprocessing_contract` key, and `normalization_notes` containing `"Path, query, and non-empty fragment case preserved; empty path -> '/'."`. Training against this legacy CSV requires passing `--fragment-policy preserve` explicitly; omitting it or passing `--fragment-policy strip` fails closed.
5. **Existing Test Caller Updates**
   - Updated training calls in `tests/test_decision_architecture.py`, `tests/test_model_lifecycle.py`, and `tests/test_training_pipeline.py` to pass explicit `preprocessing_contract=build_preprocessing_contract(fragment_policy="preserve")` (or `--fragment-policy preserve`).

### Part A Regression Tests Added (`tests/test_preprocessing_contract.py`)
- `test_training_refuses_silent_preserve_fallback_on_missing_metadata` — verifies missing metadata fails closed, explicit `preserve` works on legacy metadata, and explicit `strip` contradicting legacy `preserve` notes fails closed.
- `test_contradictory_or_ambiguous_preprocessing_metadata_fails_closed` — verifies contract-vs-note contradiction, ambiguous dual-claim notes, and legacy missing contract with `"fragments stripped"` note all raise `ValueError`.

---

## 3. Part B — F-03 Obfuscated IPv4 Canonicalization

### Confirmed Defect
Alternate `inet_aton`-style IPv4 representations (`127.1`, `2130706433`, `0x7f000001`, `0177.0.0.1`) were previously detected by `features.py` heuristics (`has_ip_address == 1`), but `security.py` and `datasets/prepare_dataset.py` relied on strict `ipaddress.ip_address()` parsing. As a result, equivalent loopback hosts split across multiple `group_domain` keys and bypassed `is_non_public_ip_hostname()`. Additionally, malformed all-numeric dotted strings such as `999.999.999.999` could collapse onto their trailing numeric label via `tldextract`.

### Implemented Changes
1. **`backend/app/features.py`**
   - Refactored IP parsing into `_parse_obfuscated_ipv4(hostname)` (accepting `_IPV4_PART_RE` decimal/hex/octal/shortened 1–4 part forms) and exported **`parse_canonical_ip(hostname) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None`** (lines 525–550). Handles brackets (`[...]`), trailing dots, IPv6 zone IDs (`%...`), standard IPv4/IPv6, and obfuscated IPv4 while returning `None` for domains and invalid/malformed numeric strings.
   - `_is_obfuscated_ipv4()` and `_is_ip_address()` now delegate to these helpers (lines 553–560).
2. **`backend/app/security.py`**
   - Imported `parse_canonical_ip` from `.features`.
   - Updated `is_non_public_ip_hostname()` (lines 50–67), `extract_registrable_domain()` (lines 70–95), and `normalize_list_entry(..., "domain")` (lines 212–215) to use `parse_canonical_ip()`.
   - Added guard in `extract_registrable_domain()` so malformed all-numeric dotted strings (`999.999.999.999`, `888.888.999.999`, `08.0.0.1`) return `clean_host` rather than collapsing onto their last label.
   - Kept `validate_and_normalize_url()` returning the original host string in `normalized_url` so obfuscation features remain visible to `extract_url_features()`, while `validated.group_domain` and `validated.is_non_public_ip` use canonical IP parsing.
   - Intentionally kept `resolve_client_ip()` strict on `ipaddress.ip_address()` so `X-Forwarded-For` / trusted-proxy checks never accept obfuscated hex/octal IP syntax.
3. **`datasets/prepare_dataset.py`**
   - Imported `parse_canonical_ip` from `backend.app.features`.
   - Updated `_extract_domain_with_extractor()` (lines 364–404, backing `extract_group_domain`, `extract_registered_domain`, `extract_effective_domain`, `load_excluded_domains_file`, and `apply_domain_exclusions`) and `extract_url_tld()` (lines 453–470, returning `"ip"` for obfuscated IPv4) to use `parse_canonical_ip()`.
   - Added the matching guard returning `hostname` for malformed all-numeric dotted hostnames without a public suffix.

### Part B Regression Tests Added (`tests/test_ipv4_canonicalization.py` — 36 test cases)
- `test_loopback_ipv4_equivalents_canonicalize_consistently` (8 parametrized forms: `127.0.0.1`, `127.1`, `127.0.1`, `2130706433`, `0x7f000001`, `0x7f.0.0.1`, `0177.0.0.1`, `0177.0000.0000.0001`) verifying `parse_canonical_ip`, `has_ip_address`, `is_non_public_ip_hostname`, `extract_registrable_domain`, `normalize_list_entry`, `extract_group_domain`, `extract_registered_domain`, `extract_effective_domain`, `extract_url_tld`, and `validate_and_normalize_url(..., allow_private_ip_urls=False)`.
- `test_private_unspecified_and_public_ipv4_equivalents` (13 parametrized forms spanning `10.1`, `0xc0a80101`, `192.168.1`, `172.16.1`, `169.254.1`, `0`, `0.0`, `0x0`, and `8.8.8.8` equivalents).
- `test_malformed_and_ambiguous_numeric_hosts_not_treated_as_valid_domains_or_ips` (7 parametrized forms: `999.999.999.999`, `888.888.999.999`, `08.0.0.1`, `0178.0.0.1`, `12345`, `0x100000000`, `1.2.3.4.5`).
- `test_invalid_dotted_numeric_hosts_do_not_collide_on_last_octet` (`999.999.999.999` vs `888.888.999.999`).
- `test_equivalent_ips_stay_in_same_split_and_exclude_together` (domain-grouped split keeps all 8 loopback forms together and `apply_domain_exclusions(..., {"127.0.0.1"})` drops all 8).
- `test_legitimate_public_domains_unaffected` (6 parametrized domains including `docs.python.org`, `example.co.uk`, `github.com`, `127.example.com`, `0x1.example.com`, `sub.tenant.web.app`).

---

## 4. Files Modified & Created

### Modified
- `backend/app/features.py`
- `backend/app/security.py`
- `datasets/prepare_dataset.py`
- `backend/app/model.py`
- `backend/app/model_lifecycle.py`
- `tests/test_decision_architecture.py`
- `tests/test_model_lifecycle.py`
- `tests/test_training_pipeline.py`
- `tests/test_preprocessing_contract.py`

### Created
- `tests/test_ipv4_canonicalization.py`
- `docs/ml_improvement_fasttrack_prompt1_report.md`

### Unchanged (Verified)
- `datasets/raw/` and `datasets/processed/` (read-only check only; `dataset_metadata.json` inspected without modification)
- `models/` (no models trained, replaced, or promoted; no approved production model exists)

---

## 5. Verification Results (Verbatim)

### Baseline (`.\venv\Scripts\python.exe -m pytest -q`)
```text
159 passed, 1 warning in 31.18s
```

### Targeted Suite (`.\venv\Scripts\python.exe -m pytest tests\test_preprocessing_contract.py tests\test_ipv4_canonicalization.py -v`)
```text
============================= 63 passed in 7.45s ==============================
```

### Full Backend Suite (`.\venv\Scripts\python.exe -m pytest -q`)
```text
........................................................................ [ 36%]
........................................................................ [ 73%]
.....................................................                    [100%]
============================== warnings summary ===============================
venv\Lib\site-packages\fastapi\testclient.py:1
  C:\Users\Ebinazer R\Pictures\CEHPOINT-PHISHING-DETECTION\venv\Lib\site-packages\fastapi\testclient.py:1: StarletteDeprecationWarning: Using `httpx` with `starlette.testclient` is deprecated; install `httpx2` instead.
    from starlette.testclient import TestClient as TestClient  # noqa

-- Docs: https://docs.pytest.org/en/stable/how-to/capture-warnings.html
197 passed, 1 warning in 31.26s
```

Test delta: `159` baseline + `2` new Part A regression tests + `36` new Part B regression tests = **`197` passed, `0` failed, `0` skipped**.

---

## 6. Known Limitations & Remaining Open Issues

1. **URL-scoped list entries preserve raw obfuscated host strings:** Domain-scoped allowlist/blocklist matching uses canonical `ip:127.0.0.1` via `group_domain` and `normalize_list_entry(..., "domain")`, so all equivalent IPv4 encodings match consistently. However, exact *URL*-scoped list entries compare `normalized_url` verbatim, so `http://127.1/a` does not match a URL-scoped entry for `http://127.0.0.1/a`. This is intentional because rewriting the host in `normalized_url` would destroy obfuscation signals used by ML feature extraction.
2. **Proxy header parsing remains strict:** `security.py::resolve_client_ip()` intentionally uses `ipaddress.ip_address()` only and rejects obfuscated hex/octal IP syntax in `X-Forwarded-For` / `direct_host`.
3. **No Git repository:** The workspace lacks `.git`, so verification relied on targeted reads, test execution, and explicit file tracking rather than `git diff`.
4. **Remaining Phase 3.3 audit findings (out of scope for Fast-Track Prompt 1):** **F-04** through **F-13** remain open (`docs/ml_improvement_phase3_3_audit.md`).
5. **No approved production model:** Existing models remain experimental (`production_ready: false`); no model training or promotion was performed.
