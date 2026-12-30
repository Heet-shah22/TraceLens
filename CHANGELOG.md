# Changelog

All notable changes to TraceLens are documented here. Commit `1e693b8` is preserved verbatim on `main`.

## [Unreleased — fix/review-findings-and-upgrades]

### Fixed
- **Independent `R6` sliding window**: Gave `R6` its own `r6_attempts` deque and `r6_names` counter so shorter, equal, and longer `r6_window` durations behave accurately relative to `r1_window`.
- **Strict historical ML baseline validation**: `fit_and_score()` now raises `ValueError` for `<64` rows or mismatched feature dimensions instead of silently falling back to within-case fitting while reporting `held-out`.
- **ML evaluation rigor (`tools/evaluate_ml.py`)**: Corrected training count (`5,820` events, computed dynamically), strictly time-separated training (days 0–2) from unseen future evaluation (days 21–25) with **0 exact record overlaps and 0 timestamp overlaps**, and replaced estimated `dt1 * 0.15` latency with direct `perf_counter()` timing.
- **Backup isolated-restore bug (`tools/backup.py`)**: Fixed duplicate `ok` keyword argument in `restore_backup_isolated()`.
- **Real OS process restart test**: Replaced simulated session-clear-only verification with a live subprocess `server.launch` stop/restart/login persistence test.

### Added
- **Per-case access permissions (ACL)**: Added `cases.restricted` + `case_acl` table with idempotent migration, admin ACL API (`/api/cases/{cid}/access`), enforcement across all case endpoints, and UI ACL editor in Cases.
- **Shift-aware & timezone-aware `R7`**: Added `r7_tz_offset` (minutes from UTC) and `r7_workdays_only` weekend flagging; IST-aligned `R7` cut `R1`–`R12` false positives from `589 → 400`.
- **Analyst feedback insights**: Flagged noisy detectors (`reviewed >= 5`, `FPR >= 50%`) and recurring benign `(detector, ip, user)` signatures in ML Analytics.
- **In-app verified backups & isolated restore**: Added admin endpoints (`/api/admin/backups`, `/verify`, `/restore-isolated`) and **Vault backups** panel inside Team.
- **Investigation workflow**: Added atomic bulk review (`/api/cases/{cid}/bulk-review`), Copy SHA-256 button in Evidence Locker, and full **13×9 (117 checks) responsive Playwright matrix**.

## [93b6424] — Merged PR #1 on `main` (Published Release)

### Added
- **Detection engine (`R7`–`R12` & custom rules)**: Opt-in off-hours authentication (`R7`), multi-source account authentication (`R8`), repeated access denials (`R9`), unusual request burst (`R10`), abnormal authentication velocity (`R11`), high-impact account creation/MFA changes (`R12`), safe literal user-defined defensive rules (`C1`–`C16`), exact normalized deduplication tracking, contextual MITRE ATT&CK metadata, and Union-Find cross-file incident clustering.
- **Modular ML engine (`server/ml.py`)**: Baseline `iforest_v1`, 14-feature `iforest_v2`, Median/MAD `robust_zscore`, historical clean-baseline fitting support, score distribution histogram, per-event z-score deviation bars, live analyst feedback table, and read-only localhost Ollama health check.
- **Independent evaluation (`tools/evaluate_ml.py`)**: Preserves original baseline (`10,030` events / `330` positives), adds leak-free held-out benign training vs unseen test study with event-level & incident-level recall, and adds 4-size timing + `tracemalloc` peak memory benchmark.
- **Digital forensics upgrades**: Idempotent SQLite migration for case status lifecycle (`Open`, `In Review`, `Escalated`, `Closed`), encrypted `source_meta` (provenance & tags separate from originals), `verify-all`, expandable per-source verification history, side-by-side evidence comparison, and pre-verified JSON integrity manifest export.
- **Upgraded PDF reports (`server/reports.py`)**: Two-pass `_NumberedCanvas` (`Page X of Y`), executive KPI strip, vector severity & detector charts, evidence inventory, incident clusters, ML caveats, limitations, and chain-of-custody summary. Schema v2 JSON export with manifest.
- **13-module UI workbench**: Collapsible desktop sidebar, Case Management, Log Explorer (10+ filters + JSON preview), Threat Findings with clusters, visual Incident Timeline rail, Network Relationships + hub summaries, ML Analytics, Evidence Locker, Investigation Notes, Report Center, Audit History with search/filter, Team role matrix, and Settings/custom rules builder.
- **One-click Windows experience**: `Setup-TraceLens.cmd`, upgraded `Start-TraceLens.cmd`, `Stop-TraceLens.cmd` (verified PID only), `Run-Tests.cmd`, `Backup-TraceLens.cmd` (`tools/backup.py` using SQLite online backup API), and smart port fallback + Microsoft Edge launcher in `server/launch.py`.
- **Tests**: Added `tests/test_extended.py` (21 new unit & API tests; 55 total backend tests). Expanded `ui/e2e.cjs` to cover all 13 modules and 9 responsive viewports (`320px`–`1920px`).
- **Documentation**: Complete engineering docs and academic/placement package in `docs/`.

### Fixed
- Resolved Windows 11 Smart App Control block on `scikit-learn 1.10.0` by pinning `scikit-learn>=1.6,<1.10` (`1.9.1`).
- Resolved the single npm high-severity advisory (`es-toolkit` 1.53.0 → 1.54.0 via `npm audit fix`; now 0 vulnerabilities).
- Hardened filename validation (rejecting `..` traversal and Windows reserved device names) and case-normalized username toggles in `/api/admin/{name}/toggle`.
- Added `X-Frame-Options: DENY` header alongside existing CSP `frame-ancestors 'none'`.

## [1e693b8] — Original Verified GitHub Release
- Initial TraceLens local investigation workbench, 5-format parser, `R1`–`R6`, Isolation Forest v1, encrypted SQLite vault, 34 backend tests, Playwright Chromium suite, and GitHub Actions workflows.
