# TraceLens — Project Status

**Last Updated:** 2026-12-30  
**Developer:** Heet Shah (B.Tech CSE — Cyber Security & Forensics, MIT-WPU Pune)  
**Project Directory:** `<workspace>\TraceLens` (outside OneDrive and outside system sync folders)  
**Git Remote:** `https://github.com/Heet-shah22/TraceLens.git`  
**Base Published Commit (`main`):** `93b6424` (PR #1 merged on GitHub; CI runs `52733818217` and `52734318123` green)  
**Active Branch:** `fix/review-findings-and-upgrades` (local commits pending review; not pushed)  
**Live Local URL:** `http://127.0.0.1:8765/`

## Current Phase

All planned phases (1–16) completed, verified, and committed locally on `develop`.

## Completed Work

- **Environment & Clone**: Verified active local project directory (`<workspace>\TraceLens`, outside OneDrive), cloned from GitHub without modifying any other projects. Created `.venv`, installed `requirements-dev.txt`, pinned `scikit-learn>=1.6,<1.10` (`1.9.1`) to resolve Windows 11 Smart App Control block on `1.10.0`.
- **Security Patch**: Fixed single npm high-severity advisory (`es-toolkit` 1.53.0 → 1.54.0 via `npm audit fix`; `0 vulnerabilities` remaining). Added filename traversal/reserved-name rejection, case-normalized admin toggle, and `X-Frame-Options: DENY`.
- **Detection Engine (`server/detect.py`)**: Preserved `R1`–`R6` identically (`2,319` / `87` / `73` / `13` Northstar baseline). Added opt-in `R7`–`R12`, safe literal custom rules (`C1`–`C16`), configurable thresholds, deduplication tracking, contextual MITRE ATT&CK references, and Union-Find cross-file incident clustering.
- **Modular ML Engine (`server/ml.py` + `tools/evaluate_ml.py`)**: Added `iforest_v1` (baseline), `iforest_v2` (14 features), `robust_zscore` (MAD), historical clean-baseline fitting interface, score distribution histogram, z-score feature deviation bars, live analyst feedback table, and optional read-only localhost Ollama health check.
- **Digital Forensics (`server/schema.sql`, `server/vault.py`, `server/main.py`)**: Added idempotent `cases.status` migration (`Open`, `In Review`, `Escalated`, `Closed`), encrypted `source_meta` (provenance & tags), `verify-all`, expandable verification history, side-by-side evidence comparison, pre-verified JSON manifest export, and `reanalyze` preserving original bytes.
- **Upgraded Reports (`server/reports.py`)**: Two-pass `_NumberedCanvas` PDF (`Page X of Y`, visually verified 3/3 pages with zero orphans), KPI strip, vector severity & detector charts, SHA-256 inventory, incident clusters, ML caveats, limitations, and custody ledger. Schema v2 JSON export and formula-escaped CSV.
- **13-Module UI (`ui/app/`)**: Overview, Cases, Log Explorer (10+ filters + JSON preview), Threat Findings (clusters + MITRE + comparison), Visual Incident Timeline, Network Relationships (+ hubs), ML Analytics, Evidence Locker, Notes, Report Center, Audit History, Team, Settings (rules builder + posture), plus collapsible sidebar.
- **One-Click Windows Scripts & Shortcut**: `Start-TraceLens.cmd`, `Stop-TraceLens.cmd`, `Setup-TraceLens.cmd`, `Run-Tests.cmd`, `Backup-TraceLens.cmd` (`tools/backup.py`), plus Desktop shortcut `TraceLens.lnk`.
- **Documentation & Academic Material**: Full engineering docs (`README.md`, `ARCHITECTURE.md`, `INSTALLATION.md`, `USER_GUIDE.md`, `DATABASE_SCHEMA.md`, `API_DOCUMENTATION.md`, `DETECTION_RULES.md`, `MACHINE_LEARNING.md`, `SECURITY.md`, `TESTING.md`, `BENCHMARKS.md`, `ROADMAP.md`, `CHANGELOG.md`, `CONTRIBUTING.md`) and `docs/` academic suite (`ACADEMIC_REPORT.md`, `PRESENTATION.md`, `VIVA_50.md`, `DEMO_AND_INTERVIEW.md`, `ml_evaluation.json`).

## Verified Test Results

| Check | Result |
| --- | --- |
| `python -m unittest tests.test_core -v` | **34/34 passed** |
| `python -m pytest tests -q` | **64/64 passed** (includes `R6` independent window, `R7` shift TZ/weekend, strict baseline validation, feedback warnings, per-case ACL, bulk review, backup/isolated restore, real OS process restart persistence; 1 Starlette `httpx2` warning) |
| `cd ui && npm run check` | **0 errors** (`tsc --noEmit`) |
| `cd ui && npm run build` | **Passed** (`next build --webpack`, static export `ui/out/`) |
| `cd ui && npm audit` | **0 vulnerabilities** |
| Playwright E2E (stdio ASGI bridge) | **5/5 groups passed** (13 modules, 9 viewports `320px`–`1920px`, 0 console/page errors) |
| Playwright E2E (live loopback HTTP `127.0.0.1:18765`) | **5/5 groups passed** (disposable DB, 0 console/page errors) |
| Northstar demo reproduction | `2,319` events, `87` unique IPs, `73` flagged (`66` rules, `35` ML, `28` overlap), `13` critical |
| Multi-page PDF visual check | **3/3 pages** (`Page 1 of 3` – `Page 3 of 3`), all 11 sections rendered cleanly |
| `tools.backup` SQLite online backup | Passed (`PRAGMA integrity_check = ok`, refuses OneDrive paths) |
| 50,000-event wall-clock benchmark | Latest 4-size run: median **3.9654 s** (`12,609 events/s`), **79.97 MiB** peak Python heap (A/B vs `1e693b8`: `2.9172 s` vs `3.9701 s` in same session) |

## Pending / Future Work

- Review local commits on `develop` and approve before pushing to GitHub (`origin`).
- Evaluate on an independently labeled external authorized dataset.
- Optional PostgreSQL + object storage multi-user mode with per-case ACLs and streaming ingestion.
- External custody ledger checkpoint anchoring (RFC 3161 TSA or signed manifest) and key rotation/recovery.
- Controlled user study measuring investigator triage time.

## Known Issues / Limitations

- Local HTTP loopback has no TLS or `Secure` cookie flag; keep strictly on `127.0.0.1`.
- Starlette emits one harmless deprecation warning advising `httpx2` when running `TestClient` tests.
- Local hash-linked audit ledger detects isolated row edits, not full database rollback or tail truncation.
- `iforest_v2` (14 uncalibrated features) scored lower than `iforest_v1` historical baseline (`F1 = 0.019` vs `0.512`) due to subspace dilution; documented honestly in `MACHINE_LEARNING.md`.

## Startup Instructions

- Start: Double-click **`TraceLens.lnk`** on Desktop or **`Start-TraceLens.cmd`** (opens `http://127.0.0.1:8765/` in Microsoft Edge).
- Stop: Double-click **`Stop-TraceLens.cmd`**.
- Backup: Double-click **`Backup-TraceLens.cmd`**.
