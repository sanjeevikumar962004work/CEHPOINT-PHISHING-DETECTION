# CEHPOINT — ML Improvement Phase 2: Public Dataset Source Research, Licensing Audit & Acquisition Plan

**Report Date:** 2027-01-01  
**Mode:** **Research & Planning Only** — zero datasets downloaded, zero existing files/datasets/models modified, zero models trained, zero phishing URLs visited/resolved/fetched, zero invented licensing terms or unverified volume statistics.  
**Only file created:** `reports/ml_improvement_phase2_source_research.md`

> [!IMPORTANT]
> Public availability does **not** imply permission to redistribute, bundle, or use data commercially. Several widely cited phishing feeds (OpenPhish Community, PhishTank, PhishStats) explicitly restrict redistribution or commercial use. This report documents official terms as researched from public source documentation; for any commercial product release or public dataset redistribution, a human/legal reviewer should re-verify the live Terms of Use at acquisition time.

---

## 1. Source Comparison Table

### A. Phishing & Malicious URL Sources

| Source | Official Documentation | Format | Granularity | Freshness / Cadence | Original Timestamps | License / Redistribution | Access / Limits | Label Verification | Suitability |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **PhishTank** (Cisco Talos) | [phishtank.net](https://phishtank.net/) / dev info (`data.phishtank.com/data/online-valid.csv`) | CSV (`.csv`, `.gz`, `.bz2`), JSON, XML, serialized PHP | **Full URLs** | Hourly bulk snapshots | Yes: `submission_time`, `verification_time` (ISO-8601) | Proprietary ToU; free for lookup/integration, **restricts selling/licensing/distributing/derivative works** except as expressly authorized | **New user registrations closed** (since ~2020); unauthenticated bulk fetches strictly rate-limited; descriptive `User-Agent` required | Community/system verification (`verified=yes`, `online=yes`) + `target` brand | **Conditional / Caution** (local non-redistributed research only; respect rate limits; verify ToU before commercial use) |
| **OpenPhish (Community Feed)** | [openphish.com](https://openphish.com/) / [Terms](https://openphish.com/terms.html) / [Academic](https://openphish.com/academic.html) | Plain text (`feed.txt`), 1 URL/line | **Full URLs** | Every **12 hours** (Commercial: 5 min, CSV/JSON) | **No** per-URL timestamp in `feed.txt` (snapshot date only) | **Non-commercial / personal / academic only.** Prohibits business/corporate/product use and **no redistribution / derivative works** without written permission | Public `feed.txt` (small active snapshot); Academic Use Program requires accredited institutional email + citation (`www.openphish.com` + date accessed) | Automated threat-intelligence detection engine (proprietary) | **Academic Research Only** *(NOT suitable for commercial product training or dataset redistribution)* |
| **PhishStats** | [phishstats.info](https://phishstats.info/) | **JSON REST API** (`https://api.phishstats.info/api/phishing`); legacy `phish_score.csv` **deprecated** | **Full URLs** (+ score, IP, domain metadata) | Every **90 minutes** | Yes (API record timestamps; score field) | Proprietary ToU (Section 5); **prohibits sharing, reselling, or redistributing raw feeds** without written permission & scraping beyond quotas | Anonymous: **50 req/day per IP** (`_size` max 100/page); free registered/paid tiers higher; Enterprise yearly CSV/SQL dump (\$99/yr) for internal use | Hybrid ML + rule engine (`score` over ~22 features — **risk of circular bias!**) | **Secondary / Reject for Primary Training** (deprecated CSV, restrictive ToU, circular ML-assigned labels) |
| **Phishing.Database** | [github.com/Phishing-Database/Phishing.Database](https://github.com/Phishing-Database/Phishing.Database) | Plain text (`.txt`/`.lst`), e.g. `phishing-links-ACTIVE.txt`; MD5/SHA-256 checksums | **Full URLs**, domains, IPs (separate lists) | Hourly / continuous cycles (mirror `phish.co.za`; git history may reset) | **No** per-URL original sighting timestamp in `.txt` feed | Repo states **MIT License**, **BUT aggregates upstream feeds including OpenPhish & PhishTank** whose upstream licenses are non-MIT/restrictive | Rate-limited download mirrors; maintainers advise fetching individual lists/archives rather than `git pull` | **PyFunceble** checks **liveness/availability**, *not* independent phishing semantics; community PR review | **Caution — Reject for Clean Redistribution** (upstream license taint + no per-URL timestamps + liveness ≠ phishing verification) |
| **URLhaus** (abuse.ch) | [urlhaus.abuse.ch](https://urlhaus.abuse.ch/) | CSV / JSON API dumps (`recent.csv`, active, full) | **Full URLs** | Every **5 minutes** | Yes (submission/added timestamps) | Community API free under **fair use** (research/non-profit/individual); **commercial use requires enhanced Spamhaus/abuse.ch API** | Free Auth-Key required via abuse.ch Authentication Portal | **Malware distribution** verification (payloads/executables/scripts), **not phishing-only** | **Reject for Phishing-Only Training** (task/label mismatch; would turn model into malware+phish detector) |
| **ISCX-URL2016** (UNB CIC) | [unb.ca/cic/datasets/url-2016.html](https://www.unb.ca/cic/datasets/url-2016.html) | CSV (URL lists across 5 classes) | **Full URLs** | Static (**2016**) | Static historical snapshot (~2016) | Free for **academic research, non-commercial testing, educational use**; citation required | Direct download via UNB CIC portal | Multi-class: benign (~35.3k Alexa+Heritrix+VT), phishing (~10k OpenPhish), defacement, malware, spam | **Reject for Modern Training** (10-year-old URL/HTTP era bias; small phishing count; non-commercial) |
| **Mendeley Malicious & Benign Webpages** *(already audited)* | [data.mendeley.com/datasets/gdx3pkwp47/2](https://data.mendeley.com/datasets/gdx3pkwp47/2) | Compressed CSV ZIPs (`1.56M` rows) | **Full URLs** | Static (**2020**) | No per-URL crawl date | **CC BY 4.0** (verified via Mendeley API) | Already on disk; `~987 MB` zipped | Google Safe Browsing API (`bad` = malware + phishing + spam) | **Unsuitable for Training** (`99.93%` HTTP, malware mix, internal leakage; tiny `good` HTTPS slice usable only as diagnostic stress test) |
| **GramBeddings** *(already audited)* | [web.cs.hacettepe.edu.tr/~selman/grambeddings-dataset/](https://web.cs.hacettepe.edu.tr/~selman/grambeddings-dataset/) | Gated `.zip`/`.rar` (`800k` published) | **Full URLs** | Static (2019–2021) | Published window only | **No formal open license**; Google Form states "free for academic purposes"; GitHub MIT covers code only | Blocked behind Google Form + label/format inconsistencies | Published crawler + phishing feeds | **Blocked / Unsuitable** (gated access, unclear dataset license) |

### B. Legitimate / Benign URL Sources

| Source | Official Documentation | Format | Granularity | Freshness / Cadence | Original Timestamps | License / Redistribution | Access / Limits | Provenance / Quality Notes | Suitability |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| **Common Crawl URL Index (`cc-index`)** | [commoncrawl.org](https://commoncrawl.org/) / [Terms of Use](https://commoncrawl.org/terms-of-use) | **Apache Parquet** on S3 (`s3://commoncrawl/cc-index/table/cc-main/warc/`) + public CDX API | **Full URLs** (+ HTTP status, MIME type, language, host, TLD, crawl time) | **Monthly** (`CC-MAIN-*` crawls) | Yes: exact `fetch_time` per URL capture | Free open access under **CC Terms of Use**; CC does **not** own underlying third-party web content (user must respect copyright/privacy/law) | No account required for S3 Open Data Parquet; **public CDX API is strictly rate-limited** (prefer reading Parquet partitions via DuckDB/Athena/Spark) | Raw web crawl — **NOT guaranteed benign!** Contains spam, parked, hacked, and phishing sites if unfiltered | **Primary Recommended Benign Candidate — Only With Rigorous Filtering** (filter `status=200`, `mime=text/html`, cross-join reputable domains + exclude threat lists) |
| **Wikimedia `externallinks` Dumps** | [meta.wikimedia.org](https://meta.wikimedia.org/wiki/Data_dumps) / [Schema](https://www.mediawiki.org/wiki/Manual:Externallinks_table) | Compressed SQL (`<wiki>-YYYYMMDD-externallinks.sql.gz`) | **Full URLs** (split as `el_to_domain_index` reversed host + `el_to_path` path/query/fragment in MW ≥ 1.40) | **Monthly** snapshots | Dump date (`YYYYMMDD`); no per-link addition date | **CC BY-SA 4.0** (ShareAlike + attribution; check legacy GFDL notes) | Free bulk download; very large for `enwiki`, needs streaming SQL parsing & URL reconstruction | Editor-curated Wikipedia citations — strong structural diversity (docs, PDFs, query strings, `.gov`, `.edu`, `.org`, HTTP & HTTPS), **still contains link rot, dead/hijacked domains, occasional spam** | **Strong Recommended Benign Source** (with status/domain hygiene & ShareAlike license awareness) |
| **Curlie (formerly DMOZ)** | [curlie.org](https://curlie.org/) | Compressed `.tar.gz` containing UTF-8 TSV (`*-c.tsv` entries, `*-s.tsv` categories) | **Full URLs** (site links + subpages, titles, categories) | **Monthly** (aimed) | Dump `<LastModified>` metadata | **CC BY 3.0 Unported** (attribution link/text to `Curlie.org` required) | Hosted via partners (LRZ / OpenWebSearch.eu); bulk archive | Human-edited directory — high quality historically, **but carries legacy HTTP skew and abandoned/expired domains** from DMOZ heritage | **Supplementary Benign Candidate** (modern HTTPS/domain freshness audit required before trusting) |
| **HTTP Archive (BigQuery)** | [httparchive.org](https://httparchive.org/) | Google BigQuery (`pages` & `requests` tables) | `pages`: mostly **origin/root URLs** (+ redirects); `requests`: **full subresource URLs** (JS/CSS/img/fonts) | **Monthly** (mid-month after CrUX) | Monthly dataset date (`YYYY-MM-01`) | Open-source ecosystem (Apache 2.0 on project/pipelines; verify current dataset terms before redistribution) | Free BigQuery sandbox up to **1 TB/month** query processing; GCP account required | `pages` largely reproduces root-origin bias; `requests` introduces **asset/CDN URL bias** (`.js`, `.css`, `.png`) dissimilar to user-clicked links | **Unsuitable as Primary Benign** (structural mismatch: origins in `pages`, static assets in `requests`; useful only for metadata/checks) |
| **Tranco** | [tranco-list.eu](https://tranco-list.eu/) / [Methodology](https://tranco-list.eu/methodology) | Headerless CSV (`rank,domain`) or list w/ subdomains | **Domains only** (no paths/queries/schemes) | **Daily** (30-day rolling Dowdall average) | Exact list ID & `Last-Modified` date | Research utility; **inherits sub-provider license terms** (incl. **Cloudflare Radar CC BY-NC 4.0**!) | Direct static download + `tranco` PyPI client | Aggregates CrUX, Umbrella, Majestic, Cloudflare Radar, Farsight; hardened against manipulation | **NOT for Direct URL Labeling!** Use strictly as a **reputable-domain allow-filter** when sampling full URLs from Common Crawl / Wikimedia |
| **Majestic Million** | [majestic.com/reports/majestic-million](https://majestic.com/reports/majestic-million) | CSV (`GlobalRank`, `TldRank`, `Domain`, `TLD`, `RefSubNets`, `RefIPs`, `IDN_Domain`) | **Domains only** | Daily | File timestamp | **CC BY 3.0 Unported** | Free direct CSV download | Link-graph popularity (`RefSubNets`); explicitly includes ASCII/punycode `IDN_Domain` | **Domain Allow-Filter Only** (never synthesize `https://<domain>/` for training; great for permissive CC BY domain filtering!) |
| **Chrome UX Report (CrUX)** | [developer.chrome.com/docs/crux](https://developer.chrome.com/docs/crux/) | Google BigQuery (`chrome-ux-report`) | **Origin-level only** in BigQuery (API is single-URL lookup) | Monthly | Monthly table date | **CC BY 4.0** (attribution to Google) | GCP BigQuery (1 TB/mo free tier); CrUX API requires key & traffic threshold | Real Chrome user traffic origins | **Domain/Origin Filter Only** (lacks full paths/queries in bulk export) |
| **Cloudflare Radar Top 1M** | [developers.cloudflare.com/radar](https://developers.cloudflare.com/radar/investigate/domain-ranking-datasets/) | CSV / API (`RANKING_BUCKET`, unordered beyond top 100) | **Domains only** | Weekly (top 100 daily) | Dataset window metadata | **CC BY-NC 4.0** (**Non-Commercial!**) | Free Cloudflare account + `Radar Read` API token | DNS resolver (`1.1.1.1`) popularity | **Reject for Commercial / Direct URL Use** (domains-only + Non-Commercial license) |

---

## 2. Official Licensing Evidence & Key Compliance Findings

1. **Public ≠ Redistributable:**
   - **OpenPhish Community ([openphish.com/terms.html](https://openphish.com/terms.html)):** Strictly non-commercial/personal/academic research. Explicitly bars business/enterprise operations, security-product development, automation, customer protection, and unauthorized redistribution or derivative works. Academic Use Program ([openphish.com/academic.html](https://openphish.com/academic.html)) requires an accredited academic email and citation with access date.
   - **PhishTank ([phishtank.net](https://phishtank.net/)):** Free integration/database download for anti-phishing use, yet ToU restricts selling, licensing, renting, modifying, distributing, reproducing, or creating derivative works outside expressly authorized usage. Furthermore, **new user registrations remain closed**, blocking new API key creation.
   - **PhishStats ([phishstats.info](https://phishstats.info/)):** Section 5 (*Acceptable Use*) prohibits sharing, reselling, or redistributing raw feeds without prior written permission, and prohibits scraping/bulk downloading beyond tier quotas (even on paid plans; Enterprise \$99/yr is for internal organizational use).
   - **Phishing.Database ([GitHub](https://github.com/Phishing-Database/Phishing.Database)):** Publishes an **MIT License** on its repository, **yet aggregates upstream feeds (explicitly including OpenPhish and PhishTank)**. Under standard copyright/contract principles, an aggregator applying MIT to its repo **does not automatically re-license or cleanse upstream non-commercial/non-redistribution terms** from sources like OpenPhish. **Do NOT assume `Phishing.Database` is legally clean for commercial redistribution.**
   - **Tranco ([tranco-list.eu](https://tranco-list.eu/)):** Since August 2023, the default list blends 5 providers including **Cloudflare Radar (CC BY-NC 4.0)** alongside CrUX (**CC BY 4.0**), Majestic (**CC BY 3.0**), Cisco Umbrella, and Farsight. For strictly commercial or permissive licensing, prefer building a custom domain allow-filter using **CC BY 4.0 / CC BY 3.0** components (**CrUX + Majestic**) rather than defaulting blindly to Tranco with Cloudflare Radar included!
   - **URLhaus ([urlhaus.abuse.ch](https://urlhaus.abuse.ch/)):** Community API is free under fair use for research/non-profits/individuals; commercial/for-profit usage at scale directs users to the Spamhaus/abuse.ch commercial API. *(Also excluded regardless because it tracks malware distribution, not phishing.)*
2. **Permissive Open-License Anchors Identified:**
   - **Majestic Million:** **CC BY 3.0 Unported** (requires attribution).
   - **CrUX BigQuery:** **CC BY 4.0** (requires attribution to Google).
   - **Wikimedia `externallinks`:** **CC BY-SA 4.0** (requires attribution + ShareAlike on adapted database content — verify whether distributing a *trained model* vs. *raw URL CSV* triggers ShareAlike obligations before commercial publishing).
   - **Curlie:** **CC BY 3.0 Unported** (requires attribution to `Curlie.org`).
   - **Common Crawl URL Index:** Open access under **Common Crawl Terms of Use**; does not grant ownership rights over third-party web content, so store only extracted URL strings/features/metadata (not full copyrighted page HTML), and exclude prohibited/private content.
   - **Existing PhiUSIIL:** Check UCI licence terms recorded in `docs/model_card.md` before republishing derived artifacts alongside new feeds.
3. **Stale documentation note (not edited in Phase 2):**
   - `docs/dataset_workflow.md` currently lists `https://phishstats.info/phish_score.csv` (now **deprecated** by PhishStats) and cites OpenPhish `feed.txt`, PhishTank `online-valid.csv`, and Phishing.Database without documenting their redistribution/non-commercial restrictions or PhishTank's closed registrations. Update `docs/dataset_workflow.md` during Phase 3.

---

## 3. Recommended Sources

### Phishing Sources (`label = 1`)
- **Primary (Academic / Non-Redistributed Prototype Evaluation):**
  1. **PhishTank (`online-valid.csv`)** — *Best structural & provenance quality* among free phishing feeds because it supplies verified active phishing URLs, `submission_time`, `verification_time`, and `target` brand. Respect unauthenticated download limits with a descriptive `User-Agent`, archive locally inside a gitignored `datasets/raw/` folder, and **do not redistribute**.
  2. **OpenPhish (`feed.txt`)** — *Only if strictly academic/non-commercial* (e.g., internship/university assessment) and properly attributed (`www.openphish.com` + access date); otherwise **exclude** if CEHPOINT intends commercial deployment. Accumulate daily snapshots over time (each 12-hr snapshot is small) and stamp each snapshot with its UTC fetch time.
- **Note on Phishing Volume & Commercial Path:** For a *commercial* production product, none of the freely redistributable open feeds cleanly provides large-scale, timestamped, commercially licensed, pure-phishing URLs. Commercial deployment requires either (a) a commercial phishing feed license (e.g., OpenPhish Commercial / PhishStats Enterprise written redistribution grant), or (b) internal telemetry/confirmed threat-intel submissions collected with consent. Keep **existing PhiUSIIL phishing rows** (`100,045` URLs, *with multi-tenant capping!*) as a historical anchor until sufficient verified fresh snapshots accrue.

### Benign / Legitimate Sources (`label = 0`)
1. **Common Crawl URL Index (`s3://commoncrawl/cc-index/table/cc-main/warc/` Parquet)** — **Best primary modern full-URL benign source**, *strictly when intersected with a permissive domain allow-filter* (**Majestic Million CC BY 3.0** and/or **CrUX CC BY 4.0**), filtered to `fetch_status = 200`, HTML MIME types (`text/html`), recent `CC-MAIN-*` crawl dates (matching phishing collection era!), and scrubbed against **all** known phishing/malware blocklists! Supplies rich modern HTTPS non-root paths, query strings, numeric segments, subdomains, long URLs, `.app`/`.dev`/`.io`/`.co` domains, and genuine modern HTTP URLs without fabricating a single path.
2. **Wikimedia `externallinks` monthly dumps (`enwiki` + selected non-English wikis)** — **Best secondary curated full-URL benign source** (CC BY-SA 4.0). Provides editor-vetted citations spanning docs, news, gov, edu, research, query strings, and numeric IDs across both HTTP and HTTPS. Must reconstruct full URLs from `el_to_domain_index` + `el_to_path` (MW ≥ 1.40 schema), filter against known phishing lists + spam TLDs/shorteners, and cross-check domain freshness against CrUX/Majestic (so dead/expired/hijacked wiki links do not become false benign labels!).
3. **Curlie (`*-c.tsv`)** — **Optional tertiary supplement** (CC BY 3.0) strictly for extra topic/TLD diversity after intersecting with active reputable domains (CrUX/Majestic) to eliminate dead/expired DMOZ-era domains.

---

## 4. Sources Rejected and Exact Reasons

| Source | Decision | Reason |
| --- | --- | --- |
| **Tranco / Majestic / CrUX / Cloudflare Radar *as direct URL rows*** | **REJECT as `label=0` rows** | Domain/origin-only lists converted to `https://<domain>/` **recreate the exact bare-HTTPS shortcut bias** discovered in PhiUSIIL (`url_length - hostname_length == 9`). Use Majestic/CrUX strictly as *domain allow-filters* on real crawled full URLs. |
| **Cloudflare Radar (and default Tranco containing it)** | **REJECT for commercial redistribution** | Cloudflare Radar is **CC BY-NC 4.0** (Non-Commercial). |
| **Phishing.Database** | **REJECT for primary training / redistribution** | MIT repo license does **not** clear upstream OpenPhish/PhishTank restrictions; no per-URL sighting timestamps; PyFunceble tests liveness, not phishing semantics. |
| **PhishStats (free API / deprecated CSV)** | **REJECT for primary training** | `phish_score.csv` deprecated; ToS prohibits raw redistribution; 50 req/day anonymous cap; **ML-generated `score` risks distilling another model's heuristic bias** rather than human/verified ground truth. |
| **URLhaus (abuse.ch)** | **REJECT for phishing-only task** | Tracks **malware payload distribution**, not phishing (mixing labels corrupts task definition); commercial API restrictions apply. |
| **HTTP Archive (`pages` / `requests`)** | **REJECT as primary benign** | `pages` largely duplicates origin/root URLs; `requests` is dominated by static subresource URLs (JS/CSS/images/CDN), mismatched to user-navigated links. |
| **ISCX-URL2016** | **REJECT for modern training** | 2016-era snapshot with severe HTTP skew and mixed malware/spam/defacement categories. |
| **Mendeley Webpages (on disk)** | **REJECT for training / primary eval** | `99.93%` legacy HTTP, malware+phishing mix, internal train/test leakage, `87/91` conflicts with PhiUSIIL. *(Keep tiny disjoint `good` HTTPS non-root/query slice strictly as a diagnostic stress test.)* |
| **GramBeddings** | **REJECT / BLOCKED** | Gated behind Google Form; no formal open license or redistribution grant; label/archive discrepancies. |

---

## 5. Coverage Matrix Against CEHPOINT Diversity Requirements

*(Legend: **Strong** = naturally abundant; **Partial** = present but must be explicitly sampled/verified; **Gap** = rare, requires targeted stratified sampling — **never fabricate paths**.)*

| Required URL Structure / Slice | PhishTank + Fresh Phish | PhiUSIIL (Phish, Capped) | Common Crawl (Filtered) | Wikimedia `externallinks` | Notes / Guardrails |
| --- | --- | --- | --- | --- | --- |
| HTTPS root URLs (`/`) | Strong | Strong (`28%`) | Strong | Partial | **Cap/match root vs non-root share across classes!** |
| HTTPS non-root paths | Strong | Strong (`27%`) | Strong | Strong | Primary fix for PhiUSIIL's `0%` legit path collapse |
| Query parameters (`?...=...`) | Strong | Partial (`6%`) | Strong | Strong | Filter out tracking-only boilerplate noise where extreme |
| Numeric path segments | Strong | Partial | Strong | Strong | e.g., `/v2/`, `/2026/`, article/doc IDs |
| Long URLs (`60–250+` chars) | Strong | Strong | Strong | Strong | Cap outlier extremes (`>500` chars) so length doesn't overfit |
| Multiple subdomains (`>=3`) | Strong | Partial (`4.9%`) | Strong | Partial | Require `docs.`, `api.`, `en.`, `support.` in benign |
| Legitimate `http://` URLs | N/A | N/A (`51.5%` phish) | **Strong** *(real HTTP still exists!)* | **Strong** | Crucial to eliminate `has_https=0` instant-phish shortcut (`+0.654` jump in `exp_a`) |
| `login`/`account`/`verify` keywords | Strong | Partial (`5.6%`) | **Partial** *(must oversample benign hard negatives!)* | Partial | Explicitly stratify benign docs/help/SSO pages containing auth keywords |
| Modern `.app`, `.dev`, `.io`, `.co` | Strong | Strong *(skewed by 5 hosts)* | **Strong** *(via CC+CrUX/Majestic)* | Partial | Fixes false positives on legitimate developer/SaaS domains |
| Punycode / IDN (`xn--`) | Gap (rare) | Gap (`0.15%`) | Partial *(filter Majestic `IDN_Domain`!)* | Gap | Only include **verified** benign/phishing IDN entries; never assume IDN = phishing |
| IP-host URLs | Gap (rare) | Gap (`0.60%`) | Gap *(rare on top sites)* | Gap | Document honestly as sparse slice; do **not** invent benign IP URLs |
| Multi-tenant hosting (`web.app`, `github.io`, `firebaseapp.com`, etc.) | Strong | Extreme (`19.5%` in 5 hosts!) | **Partial** *(sample benign `*.github.io`, `*.web.app`, `*.netlify.app`, `*.pages.dev`)* | Partial | **Cap rows per `group_domain`!** Otherwise 5 hosts dominate training |

---

## 6. Technical Investigation of Existing Dataset & Training Pipeline

*(Code-level inspection only — zero files modified.)*

Inspected: `datasets/prepare_dataset.py`, `backend/app/model.py`, `backend/app/model_lifecycle.py`.

| Capability | Current Status | Code Evidence & Exact Gaps |
| --- | --- | --- |
| **Multiple phishing & benign sources** | **YES (partial CLI limitation)** | `--phishing-source`, `--legitimate-source`, and `--labeled-csv` all use `action="append"` (`prepare_dataset.py:959-988`). **Gap:** `--url-column`, `--label-column`, `--legitimate-format`, `--invert-labeled-csv`, and `--synthetic` are **global** flags, not per-source (`prepare_dataset.py:972-1007`). Mixing two labeled CSVs with opposite label orientations (e.g., inverted PhiUSIIL + standard CSV) in one run is unsupported. |
| **Source provenance & original timestamps** | **PARTIAL** | `SourceSpec` captures `source_name`, `collected_at`, `sha256`; `_load_csv_source()` auto-detects `submission_time`, `verification_time`, `dateadded`, `timestamp`, `date` (`prepare_dataset.py:70-78`). **Gaps:** (1) No CLI flags expose `timestamp_column`/`source_column`/`synthetic_column`; (2) `build_dataset_dataframe()` sorts by `(norm_url, source, collected_at, label)` and keeps **only the first record** (`prepare_dataset.py:645-660`), losing multi-source corroboration & `verification_time`; (3) `scheme_synthesized` is NOT written per row in CSV; (4) No `license` / `terms_url` / `attribution` metadata in `dataset_metadata.json`; (5) `.txt` feeds have no per-URL timestamps; (6) Loads all `RawRecord`s into RAM (no streaming pre-filter for multi-GB Common Crawl / Wikimedia dumps); (7) No Parquet/JSON/gzip/SQL-dump reader. |
| **Safe conflicting-label removal** | **YES** | `build_dataset_dataframe()` tracks `labels_by_url[norm_url] = set[int]` across **all** combined sources and drops **every** occurrence when `len(label_set) > 1` (`prepare_dataset.py:664-667`). **Edge cases:** URLs differing only in `#fragment` remain separate rows; **119+ cross-label `group_domain` values** (same registrable domain appearing in both classes) are grouped together in one split but **not** reported in metadata. |
| **Cross-source deduplication** | **YES** | Deduplicates normalized URLs deterministically across merged `all_records`. **Gap:** Tie-breaking keeps alphabetically earliest `source` rather than highest-trust or earliest original timestamp. |
| **Multi-tenant domain capping / weighting** | **NO** | Neither `prepare_dataset.py`, `model.py::train_and_evaluate()`, nor `model_lifecycle.py::retrain_versioned_release()` supports per-domain row caps, downsampling, or `sample_weight` (only global `class_weight="balanced"`). Also, `tldextract` runs with default `include_psl_private_domains=False`, collapsing all `*.web.app`, `*.firebaseapp.com`, etc. into single `group_domain` buckets (good for leakage prevention, makes capping essential!). |
| **Reproducible temporal & unseen-domain holdouts** | **Unseen-domain: YES / Temporal: NO** | `split_by_domain_group()` uses `StratifiedGroupKFold(n_splits=5, fold=0)` or `GroupShuffleSplit` (`prepare_dataset.py:732-753`). **Gaps:** (1) No temporal cutoff splitter (`t_test > t_train`); (2) Single fold `0` only — no 5-fold mean ± std CV reporting; (3) No automatic domain-exclusion list (e.g., excluding PhiUSIIL's `175,508` domains when building an external holdout); (4) `run_shortcut_bias_audit()` (`model_lifecycle.py:182-295`) only tests bare-HTTPS flips and does not report per-slice FPR/recall (HTTPS path/query, benign HTTP, phishing HTTPS root-only). |

---

## 7. Data Collection Architecture

```text
  [Raw External Feeds — Offline String Processing Only, Zero URL Fetching]
  ┌─────────────────────────┐     ┌──────────────────────────────┐
  │ Phishing (label=1)      │     │ Benign Candidates (label=0)  │
  │ • PhishTank CSV (local) │     │ • Common Crawl Parquet (S3)  │
  │ • OpenPhish* (acad only)│     │ • Wikimedia externallinks    │
  │ • PhiUSIIL phish (hist.)│     │ • Majestic + CrUX allowlist  │
  └───────────┬─────────────┘     └──────────────┬───────────────┘
              │ (SHA-256, license manifest,      │ (DuckDB / streaming SQL filter:
              │  UTC snapshot timestamp)         │  status=200, MIME=html,
              ▼                                  │  reputable domain match,
  datasets/raw/<source>/   ◄── gitignored!       │  scrub vs ALL phish/malware lists)
              │                                  ▼
              └──────────► Pre-Filter / Manifest Normalizer (Phase 3 script)
                            • Standard CSV: url,label,source,collected_at,
                              observation_time,license_id,is_synthetic
                            • Per-domain cap (e.g. max 5–20 URLs / group_domain)
                            • Exact structure audit (HTTP/HTTPS, root/path/query,
                              .app/.dev/.io/.co, multi-tenant share)
                            • Strip URL fragments before dedup? (review explicitly)
                                         │
                                         ▼
                        datasets/prepare_dataset.py (offline, extended in Phase 3)
                            • Global normalize_url() + dedup + drop conflicts
                            • Extract canonical 18 FEATURE_NAMES
                            • Group by group_domain (0 overlap verified)
                                         │
                  ┌──────────────────────┴───────────────────────┐
                  ▼                                              ▼
      Axis 1: Train + 5-Fold SGKF                   Axis 2: Sealed Holdouts
      (same-era balanced v2 data)                   • Temporal test (t_test > t_train)
                                                    • Disjoint OOD benign stress set
                                                      (incl. Mendeley good-HTTPS slice,
                                                       docs/query/HTTP/multi-tenant)
                                         │
                                         ▼
                       backend.app.model_lifecycle retrain
                         • Staged as experimental (never auto-activated)
                         • All 7 gates + per-slice FPR/recall + calibration
```

*Strict safety rule:* Every stage handles URLs exclusively as text strings. **Zero HTTP requests, DNS lookups, or browser loads** against any candidate URL.

---

## 8. Recommended Acquisition Volumes & Class Balance *(TARGETS — NOT Verified Availability)*

> [!NOTE]
> All numbers below are **engineering planning targets** for Phase 3 sampling — **not** verified feed counts available at download time. Adjust based on actual archived snapshot yields without fabricating or oversampling test rows.

| Dataset Partition | Target Total | Target Legitimate (`0`) | Target Phishing (`1`) | Balance Ratio | Rationale |
| --- | ---: | ---: | ---: | --- | --- |
| **Core v2 Train + CV Pool** | `160,000 – 200,000` | `80,000 – 100,000` (`~50%`) | `80,000 – 100,000` (`~50%`) | `~1:1` | Balanced structural capacity; avoids class-prior collapse while staying tractable in RAM and `<50 MB` pruned RF size |
| **Within-Class Target Sub-Quotas (per class, *target ranges*):** | | | | | |
| — HTTPS root-only (`/`) | — | `20% – 30%` | `20% – 30%` | Matched | Breaks PhiUSIIL's `100%` legit vs `28%` phish root-only artifact |
| — HTTPS non-root path (no query) | — | `35% – 45%` | `35% – 45%` | Matched | Eliminates `path_length > 1` instant-phish shortcut |
| — Query-parameter URLs (`query_length > 0`) | — | `10% – 20%` | `10% – 20%` | Matched | Forces RF to rely on lexical/brand/structure combos, not presence of `?` |
| — `http://` URLs | — | `10% – 20%` | `20% – 40%` | Narrowed | Reduces `has_https=0` dominance (still reflective of real phishing HTTP share) |
| — Multi-tenant domain cap | — | `≤ 20` URLs/`group_domain` | `≤ 20` URLs/`group_domain` | Hard cap | Cuts PhiUSIIL's `19.5%` 5-host dominance dramatically |
| **Sealed Temporal Holdout** (`t_test > t_train`) | `20,000 – 40,000` | `10,000 – 20,000` | `10,000 – 20,000` | `~1:1` | Newer PhishTank/OpenPhish snapshots + newer `CC-MAIN-*` crawl month, **zero** `group_domain` overlap |
| **Sealed Benign Path/Query/HTTP OOD Stress Test** | `5,000 – 10,000` | `100%` benign | `0%` | FPR-only | Dedicated false-positive gate (docs, wikis, auth-keyword help pages, `.app/.dev/.io/.co`, disjoint Mendeley `good`-HTTPS slice) |

*(Note on realism: real-world browsing has far lower phishing prevalence than 50/50. Report **PR-AUC, FPR, and expected precision at realistic base rates** — e.g. 0.1%–1% phishing — in addition to balanced F1!)*

---

## 9. Data Validation & Deduplication Strategy

1. **Raw Quarantine & Manifest (`datasets/raw/SOURCE_MANIFEST.json`):** Record exact source URL, download UTC timestamp, SHA-256 checksum, license ID, redistribution flag (`allow_redistribute: false` for PhishTank/OpenPhish), and attribution string for every acquired file. Keep `datasets/raw/` out of git and Docker images.
2. **Offline Normalization & Conflict Scrubbing:**
   - Apply `prepare_dataset.py::normalize_url()` identically across all sources. Evaluate fragment stripping (`#...`) explicitly — phishing rarely depends on server-side fragments, whereas Wikimedia `externallinks` often includes `#section` anchors (strip fragments for benign/phish URL parity so fragment presence isn't a shortcut!).
   - Drop **all** URLs appearing with conflicting labels across any combination of sources (record exact count + sample).
   - **Cross-source domain hygiene:** Flag any `group_domain` present in both classes (e.g., `github.io`, `web.app`, compromised corporate sites). Report count in metadata; do not mix same domain across train and test.
3. **Mandatory Anti-Shortcut Pre-Training Gate:** Before running `model_lifecycle retrain`, assert and save structural balance diagnostics per class in `dataset_metadata.json`:
   - `has_https` share (`legit` vs `phish`)
   - `url_length - hostname_length == 9` share
   - Non-root path share (`path_length > 1`)
   - Query string share (`query_length > 0`)
   - Top-10 `group_domain` share (must not exceed e.g. `5%` of either class!)
   - `.app` / `.dev` / `.io` / `.co` share per class
   - Source-confounding check (verify no single source accounts for 100% of a structural feature!).
4. **Cross-Dataset Leakage Audit:** Compute `group_domain` overlap against PhiUSIIL's `175,508` domains, Mendeley's diagnostic slice, and internal train/test splits; enforce `0` domain overlap across train vs. every holdout!

---

## 10. Proposed Temporal & Unseen-Domain Evaluation Design

Run **three independent evaluation axes** on every candidate release (never collapse into one headline F1):

1. **Axis 1 — 5-Fold Unseen-Domain CV (`StratifiedGroupKFold(n_splits=5)` grouped by `group_domain`):**
   - Report mean ± std for F1, Precision, Recall, FPR, ROC-AUC, PR-AUC, and Brier score (calibration).
   - Prevents single-fold luck from multi-tenant domains landing in train vs. test.
2. **Axis 2 — Temporal Holdout (`t_test > t_train`, disjoint `group_domain`):**
   - Train strictly on window `T1` (e.g., PhiUSIIL + earlier PhishTank snapshots + earlier `CC-MAIN` crawl / Wikimedia dump).
   - Evaluate strictly on **newer** window `T2` (later PhishTank snapshots collected weeks after `T1` + later `CC-MAIN` month) excluding all `T1` domains!
   - Measures real generalization to new phishing campaigns rather than same-day artifacts.
3. **Axis 3 — Diagnostic Slice & Counterfactual Stress Audit:**
   - Extend `run_shortcut_bias_audit()` to report **pass/fail slices**:
     - Counterfactual flip rate on bare HTTPS legit URLs (`<= 0.20` gate, existing)
     - FPR on benign **HTTPS non-root paths** (`target <= 0.02–0.05`)
     - FPR on benign **query-parameter URLs** (`target <= 0.02–0.05`)
     - FPR on benign **HTTP URLs**
     - FPR on benign **auth-keyword URLs** (`login`, `account`, `verify`, `docs`)
     - FPR on benign **`.app` / `.dev` / `.io` / `.co` URLs**
     - FPR on disjoint **Mendeley `good` HTTPS non-root/query slice** (diagnostic only!)
     - Recall on **phishing HTTPS root-only URLs** (`exp_a` missed `33.91%` below `0.35`!)
     - Recall on **non-top-5-host phishing** (excluding `web.app`, `firebaseapp.com`, `repl.co`, `weeblysite.com`, `ipfs.io`).

---

## 11. Exact Next Steps for Phase 3 Data Acquisition

*(Do NOT execute in Phase 2 — awaiting user approval & licensing confirmation.)*

1. **Decide deployment licensing scope first:**
   - *Academic / non-commercial internship demo* → PhishTank + OpenPhish (with attribution & academic email if applying for archive) + Common Crawl (filtered w/ Majestic + CrUX) + Wikimedia `externallinks`.
   - *Commercial / redistributable product* → **Exclude OpenPhish Community & Phishing.Database & Cloudflare Radar / default Tranco**; use Common Crawl (filtered w/ Majestic CC BY 3.0 + CrUX CC BY 4.0) + Wikimedia (legal check on CC BY-SA 4.0 ShareAlike) + paid/licensed phishing feed (or written PhishTank/PhishStats permission).
2. **Extend `datasets/prepare_dataset.py` (minimal targeted Phase 3 changes) before importing v2 data:**
   - Add per-source manifest JSON input (`--manifest`) recording `license_id`, `allow_redistribute`, `observation_time`, `url_column`, `label_column`, `invert_labels`, `strip_fragments`.
   - Add deterministic per-`group_domain` capping (`--max-per-domain`).
   - Add cross-label `group_domain` reporting and anti-shortcut structural summary JSON.
   - Add optional `--temporal-cutoff` split mode alongside `StratifiedGroupKFold`.
   - Retain all corroborating sources/timestamps (or tie-break by earliest verified observation time).
   - Add `tests/` for manifest ingestion, domain capping, fragment stripping, and temporal splitting.
3. **Update stale `docs/dataset_workflow.md`:** Replace deprecated `phish_score.csv`, document PhishTank closed registrations & ToU, OpenPhish non-commercial clause, Phishing.Database upstream license taint, and Tranco/Cloudflare Radar NC caveat.
4. **Acquire raw snapshots offline into separate `datasets/raw/<source>/` folders:**
   - Never overwrite `PhiUSIIL_Phishing_URL_Dataset.csv` or `mendeley_webpages/`.
   - Start recurring local daily/12-hr snapshots of PhishTank CSV (respecting rate limits with proper `User-Agent`) to accumulate timestamped `T1` (train) and `T2` (temporal test) windows.
   - Extract filtered benign URLs from one recent Common Crawl `cc-index` Parquet partition (via DuckDB/Athena — **do not** hammer the rate-limited CDX API!) intersected with Majestic Million (CC BY 3.0) / CrUX (CC BY 4.0), plus one monthly Wikimedia `externallinks` dump.
5. **Run read-only v2 pre-training audit** (checking class parity, root/path/query/HTTP shares, domain concentration, and zero overlap with PhiUSIIL/holdouts) **before** any `model_lifecycle retrain` run.

---

## 12. Clear Final Recommendation

**Safe and practical sources to acquire in Phase 3:**

- **Legitimate (`label = 0`) — Recommended Pair:**
  1. **Common Crawl URL Index (`cc-index` Parquet)** intersected with **Majestic Million (CC BY 3.0)** and/or **CrUX (CC BY 4.0)** *(permissive domain filters, full modern HTTPS/HTTP paths & queries, zero synthesized paths, strict status/MIME/blocklist filtering)*.
  2. **Wikimedia `externallinks` monthly dump (CC BY-SA 4.0)** *(human-curated full-URL diversity, reconstructed offline from MW ≥ 1.40 `el_to_domain_index` + `el_to_path`, scrubbed against blocklists + active domain lists)*.
  - *Optionally add Curlie (`CC BY 3.0`)* after active-domain filtering if extra topic diversity is needed.
- **Phishing (`label = 1`) — Practical Choice With Explicit License Caveat:**
  1. **PhishTank `online-valid.csv`** — best free, timestamped, brand-tagged, community-verified phishing feed for **local research/evaluation (do NOT redistribute)**.
  2. **OpenPhish `feed.txt`** — **only** for strictly **non-commercial academic** use (with attribution); accumulate timestamped snapshots over days/weeks.
  3. **Retain existing PhiUSIIL phishing rows** (capped per `group_domain`) as a volume anchor while fresh timestamped feeds accrue.
- **Do NOT acquire / do NOT merge:** Phishing.Database (upstream license taint + no sighting timestamps + liveness-only verification), PhishStats free API / deprecated CSV (ToU + circular ML score), URLhaus (malware, not phishing), default Tranco / Cloudflare Radar (CC BY-NC 4.0 for commercial use; never use domain-only lists as `label=0` rows), HTTP Archive (wrong granularity), ISCX-URL2016 (stale 2016 era), Mendeley (HTTP/malware/leakage; diagnostic slice only), and GramBeddings (gated/unlicensed).

---

## References & Inspected Project Files

**Project files inspected (read-only):**
- [prepare_dataset.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/datasets/prepare_dataset.py)
- [model.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model.py)
- [model_lifecycle.py](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/backend/app/model_lifecycle.py)
- [dataset_workflow.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/docs/dataset_workflow.md)
- [grambeddings_dataset_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/grambeddings_dataset_audit.md)
- [mendeley_dataset_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/mendeley_dataset_audit.md)
- [ml_improvement_phase1_dataset_audit.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/ml_improvement_phase1_dataset_audit.md)

**External official documentation referenced:**
- PhishTank: <https://phishtank.net/> (Developer Info / Bulk Data / Terms of Use)
- OpenPhish: <https://openphish.com/>, <https://openphish.com/terms.html>, <https://openphish.com/academic.html>
- PhishStats: <https://phishstats.info/> (API Docs, Pricing, Terms of Service)
- Phishing.Database: <https://github.com/Phishing-Database/Phishing.Database>
- URLhaus (abuse.ch): <https://urlhaus.abuse.ch/>
- UNB CIC ISCX-URL2016: <https://www.unb.ca/cic/datasets/url-2016.html>
- Tranco: <https://tranco-list.eu/>, <https://tranco-list.eu/methodology>
- Common Crawl: <https://commoncrawl.org/>, <https://commoncrawl.org/terms-of-use>
- HTTP Archive: <https://httparchive.org/>
- Chrome UX Report (CrUX): <https://developer.chrome.com/docs/crux/>
- Cloudflare Radar Domain Rankings: <https://developers.cloudflare.com/radar/investigate/domain-ranking-datasets/>
- Majestic Million: <https://majestic.com/reports/majestic-million>
- Wikimedia Database Dumps & MediaWiki `externallinks` schema: <https://meta.wikimedia.org/wiki/Data_dumps>, <https://www.mediawiki.org/wiki/Manual:Externallinks_table>
- Curlie (DMOZ successor): <https://curlie.org/>
