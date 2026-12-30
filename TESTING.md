# Testing & Verification Guide

## Automated Test Suites

| Suite | Command | Scope |
| --- | --- | --- |
| Core & API (`unittest`) | `.\.venv\Scripts\python.exe -m unittest tests.test_core -v` | 34 original tests: 5-format parsing, UTC offsets, rule boundaries, RBAC, session expiry, rate limit, encryption at rest, tamper checks, ledger integrity, exports |
| Full backend (`pytest`) | `.\.venv\Scripts\python.exe -m pytest tests -q` | 64 tests (`test_core.py` + `test_extended.py`): adds `R6` independent windows, `R7` shift timezone/weekend, `R8`–`R12`, custom rules, strict baseline validation, deduplication, incident clusters, ML modes & noisy-rule feedback, reserved filenames, per-case ACL, bulk review, backup/isolated restore, real OS process restart persistence, and multi-page PDF |
| TypeScript check | `cd ui && npm run check` | Strict `tsc --noEmit` across all 6 UI source modules |
| Production build | `cd ui && npm run build` | Next.js 16 static export (`ui/out/`) |
| Playwright E2E | `cd ui && npm test` | Chromium checks across all 13 modules, collapsible sidebar, full **13×9 responsive matrix (117 module×viewport checks from `320px` to `1920px`)**, downloads (Manifest, PDF, JSON, CSV), multi-file import, RBAC team toggle, logout/login, zero console/page errors |
| Live HTTP mode | `$env:TL_LIVE_URL='http://127.0.0.1:18765'; cd ui; npm test` | Exercises real loopback HTTP transport between Chromium and Uvicorn using a disposable `TRACELENS_HOME` |
| Supply-chain audit | `cd ui && npm audit` | Confirms **0 vulnerabilities** after patching `es-toolkit` to `1.54.0` |

## One-Click Runner

Double-click **`Run-Tests.cmd`** to execute `unittest`, `pytest`, `npm run check`, and Playwright Chromium tests sequentially.

## Test Isolation

All automated tests use disposable `TemporaryDirectory` workspaces and synthetic test credentials. Never run tests against `%USERPROFILE%\.tracelens\vault.sqlite3`.
