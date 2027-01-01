# Day 3 — Recent Scan Activity & History URL Display Fix Report

## 1. Root Cause

Inspected all frontend JSX and formatting helpers for `group_domain`, `normalized_url`, `submitted_url`, `hostname`, and `<a>`/`href` usage:

- **API payload trace:** `GET /api/v1/stats` (`recent_activity[]`) and `GET /api/v1/history` (`items[]`) return distinct, non-duplicated fields:
  - `normalized_url`: `"https://example.org/login/verify-account"`, `group_domain`: `"example.org"`
  - `normalized_url`: `"https://example.com/"`, `group_domain`: `"example.com"`
- **Exact JSX cause:** In both [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx) (**Recent Scan Activity**) and [HistoryPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/HistoryPage.jsx) (**Scan History**), `row.normalized_url` and `row.group_domain` were placed inside the **same** `<td>` cell (`Normalized URL` / `URL / Domain`). Originally rendered as adjacent `<span>` tags (`<span>{normalized_url}</span><span>{group_domain}</span>`), DOM text extraction / copy-paste concatenated them directly into `https://example.org/login/verify-accountexample.org` and `https://example.com/example.com`. Even with a `Domain:` wrapper inside the same `<td>`, the Normalized URL cell itself still contained domain text rather than strictly `normalized_url`.
- **Anchor / `href` check:** Searched all `frontend/src/` files (`<a `, `href=`) — **0** `<a href>` tags exist for scanned URLs. Untrusted/potentially phishing URLs are intentionally rendered as non-navigable text inside clickable inspection rows rather than live `<a href>` links.
- **Scan Detail Drawer & other pages checked:**
  - [ScanDrawer.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/components/ScanDrawer.jsx): Renders `record.normalized_url` alone in its `<p>` block, `Submitted:` only when `submitted_url !== normalized_url`, and `record.group_domain` separately in its own metadata `<span>`. No duplication.
  - [FeedbackPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/FeedbackPage.jsx) & [ScannerPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ScannerPage.jsx): Render `normalized_url` alone without `group_domain` concatenation.

---

## 2. Fix Applied & Changed Files

Separated `Normalized URL` and `Domain` into distinct table columns so the **Normalized URL** `<td>` renders **only** `row.normalized_url` (and `title={row.normalized_url}`), while `row.group_domain` is shown cleanly in its own dedicated **Domain** `<td>` column. Zero backend files, database records, URL normalization, scanning logic, or model behavior were modified.

- Modified [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx) — Extracted `RecentActivityTable`, made **Normalized URL** column render only `row.normalized_url`, added dedicated **Domain** column (`row.group_domain`).
- Modified [HistoryPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/HistoryPage.jsx) — Extracted `HistoryTable`, made **Normalized URL** column render only `row.normalized_url`, added dedicated **Domain** column (`row.group_domain`).
- Modified [package.json](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/package.json) — Added `"test": "node --test tests/*.test.mjs"` (using existing Vite + `react-dom/server`, zero new dependencies).
- Created [urlDisplay.test.mjs](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/tests/urlDisplay.test.mjs) — Renders the actual `RecentActivityTable` and `HistoryTable` components via Vite SSR + `renderToStaticMarkup` for both `https://example.org/login/verify-account` and `https://example.com/`, verifying exact `<td>` cell text, separate `Domain` column, zero `example.orgexample.org` / `example.com/example.com` concatenation, and zero `<a href>` tags on scanned URLs.

---

## 3. Verification Evidence

### Frontend Regression Test (`Push-Location frontend; npm test; Pop-Location`)
```text
> cehpoint-admin-dashboard@1.0.0 test
> node --test tests/*.test.mjs

TAP version 13
# Subtest: RecentActivityTable and HistoryTable render only normalized_url in Normalized URL column
ok 1 - RecentActivityTable and HistoryTable render only normalized_url in Normalized URL column
1..1
# tests 1
# pass 1
# fail 0
```

### Frontend Production Build (`Push-Location frontend; npm run build; Pop-Location`)
```text
vite v6.4.6 building for production...
✓ 2023 modules transformed.
dist/index.html                   1.02 kB │ gzip:   0.55 kB
dist/assets/index-DNDXn--y.css   52.75 kB │ gzip:   9.22 kB
dist/assets/icons-Cm-KcJfD.js    23.32 kB │ gzip:   6.27 kB
dist/assets/index-C684Uj-O.js   120.50 kB │ gzip:  28.56 kB
dist/assets/charts-YAxM751V.js  571.73 kB │ gzip: 160.72 kB
✓ built in 3.92s
```

### Backend API Regression Tests (`.\venv\Scripts\python.exe -m pytest tests/test_api_extensions.py -v`)
- **6 passed, 1 warning in 2.94s** (confirming `GET /api/v1/history` returns clean `normalized_url` and `group_domain` fields for both example URLs).
