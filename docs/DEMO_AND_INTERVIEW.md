# TraceLens — Demo Script, Interview Guide & Resume Bullets

## Three-Minute Live Demonstration Script

- **0:00 – 0:30 (Overview)**: Open the loaded Northstar demo case. Point out live-computed KPIs (`2,319` events, `87` unique IPs, `73` flagged, `13` critical), failed logins, review progress, clickable time-series chart, severity donut, Top Suspicious IPs, and Rule vs ML panel. Click an active time interval to drill straight into Log Explorer.
- **0:30 – 1:05 (Cross-File Correlation)**: In **Log Explorer**, clear filters, search `192.0.2.222`, and sort **Oldest**. Highlight `F05:1–3` (three SSH failures in `auth.log`) followed 11 seconds later by `F02:26` (portal login success in `identity.json`). Open **F02:26**, show rule `R2`, contextual MITRE `T1078`, feature deviation bars, and click the three linked `F05` evidence pills. Bookmark and add an analyst note.
- **1:05 – 1:40 (Visual Timeline & Incident Clusters)**: Switch to **Timeline** (chronological connector rail) and **Findings** (show `Correlated Incident Clusters` + Rule/Model/Both/Model-only comparison strip). Click **Model only** to explain why ML stays separated for exploratory review.
- **1:40 – 2:15 (ML Lab & Honest Research)**: Open **ML Analytics**. Show the anomaly score histogram, live analyst feedback table, preserved baseline study (`10,030` events — 87 extra FP, 0 recall gain), and the independent held-out study showing how a clean historical baseline boosted `IForest v1` F1 from `0.297` to `0.512` (87.5% incident recall).
- **2:15 – 2:40 (Forensics & Custody)**: Open **Evidence**, click **Verify all**, run **Side-by-side comparison** (`F05` vs `F02` showing shared IP `192.0.2.222` and account `lina`), inspect verification history, and export the verified JSON manifest. Mention ledger rollback limitations candidly.
- **2:40 – 3:00 (Reports & Settings)**: Open **Reports**, download the multi-page PDF (`Page X of Y`, vector charts, SHA-256 inventory), JSON, and CSV. Briefly show **Settings** (custom defensive rules, `R7`–`R12` opt-in toggle, offline security posture).

## Placement Interview Explanation (60 Seconds)

> "TraceLens is an offline cybersecurity log analysis and digital forensics workbench I built with FastAPI, Next.js 16, TypeScript, encrypted SQLite, and scikit-learn. Security teams often miss attacks because failed SSH logins, web denials, and portal sign-ins sit in separate logs with mismatched time zones. TraceLens ingests five formats, normalizes everything to UTC, preserves original bytes encrypted under AES-256-GCM with `scrypt` key wrapping and SHA-256 fingerprints, and correlates cross-file incidents using sliding-window rules plus Union-Find clustering. What sets it apart is rigorous ML honesty: in my first controlled test, adding within-case Isolation Forest increased false positives from 100 to 187 with no recall gain — so I built an independent clean-baseline evaluation that boosted F1 from 0.297 to 0.512 (87.5% incident recall), while exposing why a 14-feature variant suffered feature dilution."

## Top Technical Interview Questions to Expect

1. **Why AES-GCM + AAD tags?** Confidentiality + authenticated tamper rejection + row-binding against ciphertext swapping.
2. **Time complexity of sliding-window correlation?** Sorting is $O(n \log n)$; each event is pushed/popped from `deque`s at most once, so rule evaluation is amortized $O(n)$.
3. **Why did you keep `R7`–`R12` opt-in?** Measured precision/FP trade-off on unseen synthetic evaluation: higher recall (`71.8%`) came with 8× more false positives (`846` vs `100`).
4. **How do you handle `scikit-learn` DLL policy blocks on Windows 11?** Pinning `scikit-learn>=1.6,<1.10` (`1.9.1`) cleanly avoided the Smart App Control block on `1.10.0` without altering OS security controls.
5. **What happens if two analysts edit simultaneously?** SQLite runs `BEGIN IMMEDIATE` write transactions with `timeout=15` and WAL mode; original evidence is immutable so edits cannot corrupt source bytes.
6. **What would you change for enterprise scale?** Move to PostgreSQL + encrypted object store, add streaming chunked ingestion, per-case ACLs, external ledger checkpoint signing (RFC 3161 TSA), and TLS termination.

## Resume-Ready Project Description

**TraceLens — Intelligent Cybersecurity Log Analysis & Digital Forensics Platform** *(Python, FastAPI, Next.js 16, TypeScript, SQLite, AES-256-GCM, scikit-learn, Playwright)*
- Engineered an offline 13-module SOC investigation workbench ingesting 5 log formats (CSV, JSON, JSONL, Apache, SSH) with strict UTC normalization, sliding-window correlation (`R1`–`R12`), ReDoS-safe custom rules, and Union-Find cross-file incident clustering.
- Secured evidence with AES-256-GCM encryption, `scrypt` (`N=131072`) key wrapping, SHA-256 manifests, hash-linked custody ledger, RBAC (`viewer`/`analyst`/`admin`), CSP, and formula-escaped CSV/multi-page ReportLab PDF reporting.
- Evaluated rule-based vs Isolation Forest & Robust Z-Score detection on leak-free held-out synthetic datasets (10,090 events, 40 incidents), lifting `IForest v1` F1 from 0.297 (within-case) to 0.512 (clean historical baseline, 87.5% incident recall) while documenting false-positive trade-offs.
- Built 64 automated backend tests (`pytest`), 34 `unittest` baseline checks, Playwright Chromium E2E checks across 13 modules × 9 viewports (117 checks, `320px`–`1920px`), 0 npm vulnerabilities, and one-click Windows setup/launch/backup scripts.
