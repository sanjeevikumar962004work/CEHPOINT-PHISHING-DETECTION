# GramBeddings Dataset Acquisition & Read-Only Audit

**Audit status:** **STOPPED / BLOCKED AT ACQUISITION GATE** (no dataset archive downloaded).  
**Audit date:** 2026-12-30  
**Scope:** Official landing page (`https://web.cs.hacettepe.edu.tr/~selman/grambeddings-dataset/`), official GitHub repository (`https://github.com/fcdalgic/GramBeddings`), and official download request form (`Grambeddings Dataset Download Form`).

No project source code, feature extraction code, or existing PhiUSIIL dataset files were modified, merged, or used for training.

---

## Summary of Blocker

The official Hacettepe University dataset page does **not** provide a direct unauthenticated download link. Its **Download Now!** button redirects to a required Google Form asking for:

- Name - Surname
- Institution / Company / University
- Self-rated anti-phishing skills (1–5)
- Self-rated NLP skills (1–5)
- Purpose of dataset request
- Intended goals with the dataset

Because the official download is gated behind a registration form—and because no formal open-data license or redistribution grant is published for the dataset itself—automated acquisition was **stopped** without submitting the form or downloading the archive.

---

## Verified Official Documentation & Terms (Checks 11–12)

### 11. Dataset Licence and Redistribution Terms

| Component | Official Source | Stated Terms | Redistribution / Commercial Use |
| --- | --- | --- | --- |
| **GitHub codebase** (`fcdalgic/GramBeddings`) | [`LICENSE`](https://github.com/fcdalgic/GramBeddings/blob/main/LICENSE) | **MIT License** (`Copyright (c) 2022 Fırat Coşkun DALGIÇ`) — covers the code ("Software"). | Permitted under MIT terms. |
| **GramBeddings dataset files** | Official landing page & Google Form | Landing page states **no formal license**. Google Form states: *"the Grambeddings dataset is free for academic purposes."* | **Not verified.** No CC BY, CC0, MIT, or redistribution/commercial-use grant is published for the dataset itself. |

> **Citation note:** Official GitHub README links to the paper: Bozkır, A. S., Dalgıç, F. C., & Aydos, M. (2023), *"GramBeddings: An End-To-End Neural Model for Phishing URL-Classification Through N-Gram Embeddings"*, *Computers & Security* (`S016740482200356X`).

### 12. Published Description & Observed Documentation Discrepancies

The official landing page and Google Form describe:

- **Published scale:** `800,000` labeled URLs (`400K` phishing + `400K` legitimate), pre-split into `320K + 320K` train and `80K + 80K` test.
- **Collection period:** May 2019 – June 2021 (page also describes this as "2.5 years", though May 2019 to June 2021 spans ~25–26 months).
- **Published statistics (not independently verified):** Average phishing URL length `86.21`, average legitimate URL length `46.43`, `128,119` unique phishing domains.
- **Published rationale:** Explicitly states legitimate samples were gathered via periodic weekly sampling with a custom crawler to avoid "home pages only legitimate sites" bias.

**Discrepancies / ambiguities found across official sources:**

1. **Label encoding mismatch:**
   - GitHub `data/Dataset.md` states format `LABEL \t URL` with **`-1` = Legitimate** and **`1` = Phish**.
   - Official Google Form states **`Phishing = 1`** and **`Legitimate = 2`**.
2. **Archive format and file size mismatch:**
   - Google Form description names the package `"grambeddings_dataset_main.zip"` with stated size `25,150,494 KB` (~24 GB if literally kilobytes; likely a byte-vs-KB typo for ~25 MB, or a much larger archive).
   - Form completion instructions tell the user to extract a **`.rar`** archive protected with a password.
3. **GitHub repository contents:** `data/grambeddings/` contains only `ReadMe.md` pointing back to the Hacettepe landing page—no raw dataset files are stored on GitHub.

---

## Raw Dataset Audit Checklist (Checks 1–10)

Because the archive was **not** downloaded, none of the file-level checks could be executed. No counts or statistics were guessed or fabricated.

| # | Check | Status | Result |
| ---: | --- | :---: | --- |
| 1 | Actual file names, formats, sizes, and row counts | **NOT RUN (blocked)** | Dataset not downloaded into `datasets/raw/grambeddings/`. |
| 2 | Available columns and exact label values | **NOT RUN (blocked)** | Unverified until archive is downloaded; note `-1`/`1` vs `2`/`1` conflict above. |
| 3 | Number of legitimate and phishing URLs | **NOT RUN (blocked)** | Published claim is `400K` / `400K`; actual archive counts not verified. |
| 4 | HTTPS, HTTP, and scheme-less URL counts per class | **NOT RUN (blocked)** | Not published on official page; unverified without raw file. |
| 5 | Legitimate URLs with non-root paths & percentage | **NOT RUN (blocked)** | Not published; unverified without raw file. |
| 6 | Legitimate URLs with query parameters & percentage | **NOT RUN (blocked)** | Not published; unverified without raw file. |
| 7 | Invalid or unsupported URL counts | **NOT RUN (blocked)** | Unverified without raw file. |
| 8 | Exact duplicate and normalized duplicate counts | **NOT RUN (blocked)** | Unverified without raw file. |
| 9 | Registrable-domain overlap with PhiUSIIL (`175,508` domains) | **NOT RUN (blocked)** | Unverified without raw file. |
| 10 | Sufficiency for extracting the 18 lexical features offline | **NOT RUN (blocked)** | Published description implies raw URL strings only, but actual format/scheme completeness is unverified until inspected. |

---

## Recommendation

**Current status: UNVERIFIED / NOT READY FOR USE (pending manual acquisition and license check).**

- Do **not** classify GramBeddings as suitable for external evaluation or additional training yet, because:
  1. The official download requires completing the Google Form manually.
  2. The **dataset** itself lacks a clear formal license or redistribution permission beyond *"free for academic purposes"* (unlike the MIT-licensed GitHub code).
  3. Actual HTTP/HTTPS distribution, non-root path percentage, query-parameter percentage, label encoding (`-1`/`1` vs `2`/`1`), and domain overlap with PhiUSIIL remain completely unverified.

### Options Going Forward

1. **If this project is strictly academic/educational** (e.g., internship assessment without redistributing raw data): complete the [official Google Form](https://docs.google.com/forms/d/e/1FAIpQLScuwosnH9JIJYKUeTeR26xxiG6bWXhxYoHjoNSketW5MrCUxQ/viewform) yourself, save the downloaded/extracted files into `datasets/raw/grambeddings/`, and then run the read-only audit against the actual files (preserving PhiUSIIL untouched).
2. **If you need an unrestricted, clearly licensed dataset without a registration form:** consider evaluating **Mendeley "Dataset of Malicious and Benign Webpages" (`10.17632/gdx3pkwp47/2`, CC BY 4.0)** (importing only `url` and `label`) or **ISCX-URL2016** (direct UNB CIC research portal, noting its 2016 HTTP-heavy era).
