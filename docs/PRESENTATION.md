# TraceLens — Engineering Presentation Deck Content

## Slide 1 — Title
**TraceLens: Intelligent Cybersecurity Log Analysis and Digital Forensics Platform**  
Heet Shah · B.Tech CSE (Cyber Security & Forensics), Third Year · MIT World Peace University, Pune  
Repository: https://github.com/Heet-shah22/TraceLens

## Slide 2 — Problem Statement
- A single security incident spans multiple isolated logs: SSH auth (`auth.log`), portal identity (`identity.json`), web access (`access.log`), and CSV/JSONL exports.
- Analysts inspecting files individually miss cross-file sequences (e.g., 3 SSH failures → portal success 11s later).
- Spreadsheet workflows break traceability between an alert, its exact original byte offset, and the analyst's disposition.

## Slide 3 — Objectives & Design Principles
1. Reconstruct normalized UTC timelines across 5 formats with stable record references (`F02:26`).
2. Explain every warning with rule IDs, score contributions, supporting evidence links, and defensive guidance.
3. Preserve immutable original bytes under AES-256-GCM encryption + SHA-256 fingerprints.
4. Measure rule-based vs ML detection honestly — including benign confounders and false positives.
5. Operate 100% offline on ordinary student hardware (zero cloud APIs, zero paid services).

## Slide 4 — System Architecture
- **Frontend**: Next.js 16 static export, TypeScript, Tailwind CSS v4, Recharts, Motion, interactive SVG (13 modules, collapsible sidebar, 320px–1920px responsive).
- **Backend**: Single-process Python FastAPI + Uvicorn bound strictly to `127.0.0.1`.
- **Storage**: SQLite (WAL mode) with AES-256-GCM authenticated encryption, `scrypt` (`N=131072`) key wrapping, and hash-linked custody ledger.
- **ML & NLP**: Scikit-learn Isolation Forest (`v1`/`v2`), Median/MAD Robust Z-Score, TF-IDF + MMR extractive lead ranking.
- **Reports**: Multi-page ReportLab PDF (`Page X of Y`, vector charts), schema v2 JSON, formula-escaped CSV.

## Slide 5 — Core & Extended Detection Engine
- **Core baseline (`R1`–`R6`)**: Brute force (`R1`), success after failures (`R2`), access denied (`R3`), sensitive account action (`R4`), privilege change (`R5`), password spray (`R6`).
- **Opt-in extended (`R7`–`R12`)**: Off-hours auth (`R7`), multi-IP account (`R8`), repeated denials (`R9`), request burst (`R10`), auth velocity (`R11`), account creation/MFA change (`R12`).
- **Custom defensive rules (`C1`–`C16`)**: ReDoS-safe literal matchers.
- **Cross-file incident correlation**: Union-Find clustering linking multi-file sequences (`INC-01`..).

## Slide 6 — Worked Demonstration (Northstar Case)
- Deterministic 5-file synthetic dataset: **2,319 events**, **87 unique IPs**, **73 flagged** (`66` rules, `35` ML, `28` overlap), **13 critical**, **36 high**, **7 medium**, **17 low**.
- Searching `192.0.2.222` (oldest first): `F05:1–3` (3 SSH failures in `auth.log`) → `F02:26` (portal login success 11s later in `identity.json`).
- Rule `R2` links all 3 preceding failures across files while keeping original bytes unchanged.

## Slide 7 — Machine Learning & Honest Research Results
- **Preserved baseline (`10,030` events, `330` positives, seeds 31–35)**: Rules TP=180/FP=100 (F1 0.590); within-case IForest TP=19/FP=135 (F1 0.079); Union raised FP to 187 with 0 recall gain.
- **Independent held-out study (clean train seeds 101–103 → unseen test seeds 201–205)**:
  - Clean historical baseline transformed `IForest v1` (F1 `0.297 → 0.512`, Incident Recall `70.0% → 87.5%`).
  - `IForest v2` (14 uncalibrated features) degraded to F1 `0.019` — demonstrating random-tree feature dilution empirically!
  - `Rules (R1-R12)` raised event recall `51.3% → 71.8%` but increased FP `100 → 846` due to off-hours noise — justifying opt-in configuration.

## Slide 8 — Digital Forensics & Security Model
- Original bytes encrypted at ingest (`sources` table); annotations stored separately (`source_meta`, `reviews`, `notes`).
- SHA-256 manifest, verify-all, expandable verification history, and side-by-side evidence comparison.
- Strict controls: `X-TraceLens`, `Sec-Fetch-Site`, `TrustedHost`, CSP, `X-Frame-Options: DENY`, 8h session TTL, rate limit (6/min), CSV formula escaping.
- Honest limits: local hash ledger detects row edits, not full DB rollback; no external TSA or legal admissibility claim.

## Slide 9 — Verification & Performance
- Automated backend tests: `unittest` (34 tests) + `pytest` (64 passing tests).
- Automated frontend verification: `tsc --noEmit`, Next.js static export, Playwright Chromium across all 13 modules & 9 viewports (`320px`–`1920px`).
- Live Windows HTTP smoke test + 1k/10k/25k/50k benchmark (see `BENCHMARKS.md`).
- Security hygiene: `npm audit` = 0 vulnerabilities; verified SQLite online backup utility.

## Slide 10 — Limitations, Future Scope & Conclusion
- **Limitations**: Synthetic scenarios, single-workstation SQLite memory model, no external TSA, no TLS on local HTTP.
- **Future Scope**: Independently labeled real/authorized datasets, PostgreSQL + object storage mode, per-case ACLs, external ledger anchoring, key rotation, and controlled analyst time study.
- **Conclusion**: TraceLens delivers an auditable, explainable, offline investigation path from raw log bytes to defensible reports — backed by transparent, reproducible research results.
