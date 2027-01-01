# Day 3 — Dashboard Interactive Charts & Analytics Completion Report

## 1. Root Cause Found During Inspection

Inspecting [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx) and [ModelPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ModelPage.jsx) identified why expected graph-based analytics were missing or could collapse:

1. **Missing charts on Overview:**
   - **Scan Activity Line Chart** was not yet implemented.
   - **Client Source Distribution** was plain CSS progress bars instead of a Recharts chart.
   - **Feedback Status Breakdown** was plain status pills instead of a Recharts chart.
2. **Recharts responsive sizing inside CSS Grid:**
   - Chart cards lacked `min-w-0` and `<ResponsiveContainer>` used `height="100%"` rather than explicit numeric pixel heights (`height={220}`–`340`), which can collapse or fail to resize inside Tailwind v4 flex/grid tracks.
3. **Model Analytics polish:**
   - Experiment comparison plotted 4 bars including `ROC-AUC` rather than focusing cleanly on **Precision, Recall, and F1** with readable value labels.
   - The 2×2 Confusion Matrix used flat equal-opacity boxes instead of a count-scaled heatmap with Actual/Predicted axis headers, row/total percentages, and a scale legend.
4. **Empty SQLite DB behavior:**
   - When no scans have been submitted yet (`total_scans === 0`), Overview charts correctly show honest empty states instead of fabricated placeholder graphs. Model Analytics always displays real saved evaluation metadata from `models/experiments/*/model_metadata.json`.

---

## 2. Implemented Charts & Exact API Data Mappings

Zero backend code, API schemas, detection logic, or `extension/` files were modified. Zero sample or hardcoded chart values exist.

### Overview Dashboard ([OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx))

| # | Chart | Component | Backend Source & Field | Palette | Empty State |
| --- | --- | --- | --- | --- | --- |
| 1 | **Scan Activity Over Time** | Recharts `LineChart` (auto-buckets real timestamps by minute/hour/day) | `GET /api/v1/history?limit=200&offset=0` → `items[].created_at`, `items[].verdict` | `#A8D7F7` (Total Scans), `#FF3030` (High Risk), `#F4F500` active dot | Shown when `timelinePoints.length === 0` |
| 2 | **Verdict Distribution** | Recharts `PieChart` donut (`height={220}`) | `GET /api/v1/stats` → `by_verdict` (`low_risk`, `uncertain`, `high_risk`) | `#10B981` (Low Risk), `#F59E0B` (Uncertain), `#FF3030` (High Risk) | Shown when `verdictData.length === 0` |
| 3 | **Detection Sources** | Recharts horizontal `BarChart` (`height={250}`) | `GET /api/v1/stats` → `by_decision_source` | `#FF3030` Blocklist, `#10B981` Allowlist, `#f97316` Threat Intel, `#A8D7F7` ML Model, `#F4F500` ML+Rep, `#F59E0B` Fallback | Shown when `decisionData.length === 0` |
| 4 | **Client Source Distribution** | Recharts `PieChart` donut (`height={220}`) | `GET /api/v1/stats` → `by_client_source` | `#F4F500` Admin Console, `#A8D7F7` Extension, `#6A96B8` Direct API | Shown when `clientData.length === 0` |
| 5 | **Feedback Status Breakdown** | Recharts `BarChart` (`height={220}`) | `GET /api/v1/stats` → `feedback.by_status` | `#F59E0B` Pending, `#A8D7F7` Reviewed, `#10B981` Confirmed FP, `#6A96B8` Dismissed | Shown when `totalFeedback === 0` |

### Model Analytics ([ModelPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ModelPage.jsx))

| # | Chart | Component | Backend Source & Field | Palette | Empty / Caveat |
| --- | --- | --- | --- | --- | --- |
| 6 | **Model Experiment Comparison** | Recharts grouped `BarChart` (`height={300}`, Y-axis `75%–100%` disclosed) with `LabelList` | `GET /api/v1/model/metrics` → `experiments[].metrics.{precision,recall,f1}` | `#A8D7F7` Precision, `#10B981` Recall, `#F4F500` F1 | Marked `Benchmark Only · Not Production-Ready`; full shortcut-bias alert above |
| 7 | **Confusion Matrix (2×2 Heatmap)** | Dynamic intensity-scaled 2×2 matrix (`Actual \ Pred` axes, class & total %, scale legend, hover ring) | `experiments[].metrics.confusion_matrix.{tn,fp,fn,tp}` | Green (`TN`), Amber (`FP`), `#FF3030` (`FN`), `#A8D7F7` (`TP`) | Honest fallback if matrix missing |
| 8 | **Top 10 Feature Importances** | Recharts horizontal `BarChart` (`height={340}`, `LabelList` %) | `experiments[].top_features.slice(0, 10)` | `#F4F500` (#1 feature), `#A8D7F7` (#2–#10) | Explicitly labeled *global training importance, not per-URL explanations* |
| + | **Baseline Comparison** | Recharts grouped `BarChart` (`height={260}`) | `experiments[].baselines` vs Random Forest | `#A8D7F7` Precision, `#10B981` Recall, `#F4F500` F1 | Updates when switching experiment tabs |

---

## 3. Live API Data-Mapping Verification

Ran against live FastAPI `TestClient` (temporary isolated SQLite DB + real repository `models/experiments/` JSON metadata):

```text
STATS by_verdict: {'high_risk': 1, 'uncertain': 2}
STATS by_decision_source: {'blocklist_override': 1, 'policy_fallback': 2}
STATS by_client_source: {'admin_console': 1, 'api': 1, 'extension': 1}
STATS feedback.by_status: {'pending': 1}
HISTORY count: 3 sample created_at: 2026-12-31T09:12:36+00:00
MODEL exp_a_full_18 P/R/F1= 0.9732 0.871 0.9193 cm_total= 46979 top_features= 10
MODEL exp_b_no_https_17 P/R/F1= 0.9711 0.8782 0.9223 cm_total= 46979 top_features= 10
MODEL exp_c_no_shortcuts_15 P/R/F1= 0.9701 0.8794 0.9225 cm_total= 46979 top_features= 10
ALL 8 CHART API MAPPINGS VERIFIED
```

Palette compliance scan across `OverviewPage.jsx` and `ModelPage.jsx`: **0** leftover old theme colors (`sky-`, `slate-`, `red-`, `#ef4444`, `#38bdf8`, `#a78bfa`, `#64748b`, `#070b14`, `#0b1120`, `#0f172a`).

---

## 4. Production Build Output

Command: `Push-Location frontend; npm run build; Pop-Location` (exit code `0`)

```text
> cehpoint-admin-dashboard@1.0.0 build
> vite build

vite v6.4.6 building for production...
transforming...
✓ 2023 modules transformed.
rendering chunks...
computing gzip size...
dist/index.html                   1.02 kB │ gzip:   0.55 kB
dist/assets/index-B_UL6bYc.css   52.72 kB │ gzip:   9.21 kB
dist/assets/icons-Cm-KcJfD.js    23.32 kB │ gzip:   6.27 kB
dist/assets/index-DlRHGEpy.js   119.94 kB │ gzip:  28.48 kB
dist/assets/charts-YAxM751V.js  571.73 kB │ gzip: 160.72 kB
✓ built in 3.98s
```

---

## 5. Files Modified / Created
- Modified: [OverviewPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/OverviewPage.jsx)
- Modified: [ModelPage.jsx](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/frontend/src/pages/ModelPage.jsx)
- Created: [day3_dashboard_charts_completion.md](file:///c:/Users/Ebinazer%20R/Pictures/CEHPOINT-PHISHING-DETECTION/reports/day3_dashboard_charts_completion.md)

## 6. Notes & Limitations
- **Why Overview graphs appear empty on a fresh DB:** Overview charts intentionally render empty states when `scan_history` or `feedback_reports` is empty. Run a few scans in **URL Scanner** (or via `POST /api/v1/scan`) to see all 5 Overview charts populate immediately with real data.
- **Scan Activity history window:** Fetches up to the latest `200` scans (`GET /api/v1/history?limit=200`); this scope is disclosed in the chart subtitle when `total_scans > 200`.
- **Interactive browser inspection:** Chrome remote debugging (`DevToolsActivePort`) was unavailable in this session, so visually verify chart tooltips and mobile wrapping locally with `npm run dev`.
- **Model Analytics caveat:** All displayed model charts reflect held-out PhiUSIIL benchmark artifacts (`production_ready: false`, `benchmark_only: true`) with known shortcut bias.
- Stopping here before browser extension development as requested.
