# TraceLens

**Intelligent Cybersecurity Log Analysis and Digital Forensics Platform**

[![Offline case verification](https://github.com/Heet-shah22/TraceLens/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Heet-shah22/TraceLens/actions/workflows/ci.yml)

TraceLens is an offline-first, single-workstation log analysis and digital forensics workbench that reconstructs suspicious multi-file timelines, preserves immutable original evidence under AES-256-GCM encryption, pairs explainable detection rules with honestly evaluated anomaly models, and generates audit-ready reports. Built by **Heet Shah** (B.Tech CSE — Cyber Security & Forensics, Third Year, MIT World Peace University, Pune).

![TraceLens overview showing the synthetic Northstar investigation](docs/Overview.png)

## Architecture

```mermaid
flowchart LR
  UI["Next.js 16 Static UI\n13 Modules · Recharts · SVG"] -- "Same-origin HTTP (127.0.0.1)" --> API["FastAPI + Security Middleware\nRBAC · CSP · X-TraceLens"]
  API --> ING["5-Format Strict UTC Parsers\nCSV / JSON / JSONL / Apache / SSH"]
  ING --> DET["Detection & Clustering\nR1-R6 Core · R7-R12 Opt-In · C1-C16 Custom"]
  DET --> ML["ML & Local Ranking\nIForest v1/v2 · Robust Z-Score · TF-IDF + MMR"]
  API --> VAULT[("Encrypted SQLite (WAL)\nAES-256-GCM + scrypt\nHash-Linked Custody Ledger")]
  API --> REP["Exports\nMulti-page PDF · Schema v2 JSON · CSV"]
```

## Technology Stack

- **Frontend:** Next.js 16.5 (static export), React 19, TypeScript 5.9, Tailwind CSS v4, Recharts 3, Motion, Lucide Icons
- **Backend:** Python 3.12, FastAPI, Uvicorn (single process bound strictly to `127.0.0.1`)
- **Database & Crypto:** SQLite (WAL mode), `AES-256-GCM` with fresh 96-bit nonces & AAD tags, `scrypt` (`N=131072, r=8, p=1`), SHA-256 manifests
- **ML & Local NLP:** Scikit-learn `1.9.1`, NumPy, Isolation Forest (`v1`/`v2`), Median/MAD Robust Z-Score, TF-IDF + MMR evidence-linked summaries
- **Reporting & QA:** ReportLab (`Page X of Y` + vector charts), `unittest`, `pytest`, Playwright Chromium, GitHub Actions

## Screenshots (Synthetic Data Only)

| Threat Findings & Incident Clusters | Machine Learning Analytics |
| --- | --- |
| ![TraceLens Threat Findings](docs/Findings.png) | ![TraceLens ML Analytics](docs/MLAnalytics.png) |

## Detection Rules & Scoring

- **Core baseline (`R1`–`R6`, default):** Repeated login failures (`R1`), success after failures (`R2`), access denied (`R3`), sensitive account action (`R4`), privilege change (`R5`), multiple accounts targeted (`R6`).
- **Opt-in extended (`R7`–`R12`):** Off-hours authentication (`R7`), multiple source IPs for account (`R8`), repeated access-denied events (`R9`), unusual request burst (`R10`), abnormal authentication velocity (`R11`), account creation or MFA change (`R12`). Kept opt-in because off-hours UTC triggers raised false positives in synthetic testing.
- **Custom defensive rules (`C1`–`C16`):** Safe literal matchers (`equals`, `contains`, `starts_with`, `ends_with`) — no ReDoS-prone regex.
- **Cross-file correlation:** Union-Find groups related flagged events into incident clusters (`INC-01`..), flagging multi-file sequences such as `F05:1–3 → F02:26`.

See [DETECTION_RULES.md](DETECTION_RULES.md) for exact windows, scoring formulas, and contextual MITRE ATT&CK references (context only, never attribution).

## Machine Learning Comparison (Honest Results)

**Preserved within-case baseline (`seeds 31–35`, 10,030 events, 330 labeled positives):** Rules `R1`–`R6` scored `TP=180, FP=100` (F1 `0.590`). Adding all within-case Isolation Forest alerts raised FP to `187` with **zero recall gain** (F1 `0.516`).

**Independent held-out study (`train seeds 101–103`, 5,760 clean benign → `test seeds 201–205`, 10,090 unseen events, 390 positives, 40 incidents):**

| Method | TP | FP | Precision | Event Recall | Incident Recall | F1 | FPR |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `Rules (R1-R6)` | 200 | 100 | 66.7% | 51.3% | **100.0% (40/40)** | **0.580** | 1.0% |
| `Rules (R1-R12)` | 280 | 846 | 24.9% | **71.8%** | **100.0% (40/40)** | 0.369 | 8.7% |
| `IForest v1 (within-case)` | 81 | 74 | 52.3% | 20.8% | 70.0% (28/40) | 0.297 | 0.8% |
| `IForest v1 (historical)` | **186** | 150 | 55.4% | **47.7%** | **87.5% (35/40)** | **0.512** | 1.6% |
| `IForest v2 (historical)` | 5 | 145 | 3.3% | 1.3% | 12.5% (5/40) | 0.019 | 1.5% |
| `Robust Z-Score (historical)` | 30 | **29** | 50.9% | 7.7% | 75.0% (30/40) | 0.134 | **0.3%** |

Full confusion matrices, feature-dilution analysis, and reproduction steps: [MACHINE_LEARNING.md](MACHINE_LEARNING.md).

## Measured Performance (`docs/ml_evaluation.json`)

Measured on Windows 11 64-bit, Python `3.12.10`, scikit-learn `1.9.1`. Includes parse, UTC sort, `R1`–`R6`, `iforest_v1`, and TF-IDF + MMR summary; excludes startup, HTTP transfer, AES-GCM encryption, SQLite I/O, and browser rendering.

| Events | Payload Bytes | Median (s) | Events/s | Peak Python Heap |
| ---: | ---: | ---: | ---: | ---: |
| 1,000 | 110,488 | 0.2689 | 3,719 | 2.19 MiB |
| 10,000 | 1,113,725 | 0.7693 | 12,999 | 16.35 MiB |
| 25,000 | 2,785,683 | 1.4592 | 17,133 | 40.20 MiB |
| 50,000 | 5,572,371 | 3.6309 | 13,771 | 79.88 MiB |

In back-to-back A/B testing on 50,000 events, optimization lowered median runtime from `5.0016 s` (`1fc0fee`) to **`2.9172 s`** (vs `3.9701 s` for `1e693b8` in the same session). Details: [BENCHMARKS.md](BENCHMARKS.md).

## Installation (Windows)

```text
1. First time only: Double-click Setup-TraceLens.cmd
2. Launch app:      Double-click Start-TraceLens.cmd  (http://127.0.0.1:8765/ in Edge)
3. Stop app:        Double-click Stop-TraceLens.cmd
4. Run all tests:   Double-click Run-Tests.cmd
5. Back up vault:   Double-click Backup-TraceLens.cmd
```

Or manually:

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
cd ui && npm ci && npm run check && npm run build && cd ..
.\.venv\Scripts\python.exe -m server.launch
```

On first launch, create your administrator account (username 3–40 chars, unique passphrase 12+ chars). There are **no default credentials** and **no online password recovery**. See [INSTALLATION.md](INSTALLATION.md) for the Windows `scikit-learn<1.10` Smart App Control note.

## Three-Minute Walkthrough

| Time | Action |
| --- | --- |
| 0:00 | Click **Load demo case**. Review `2,319` events, `87` unique IPs, `73` flagged, `13` critical, Top IPs, and Rule vs ML. |
| 0:30 | Open **Log Explorer**, clear filters, search `192.0.2.222`, sort **Oldest**. Three SSH failures (`F05:1–3`) precede portal login `F02:26` by 11 seconds. |
| 1:00 | Open **F02:26**, inspect `R2`, contextual MITRE `T1078`, feature z-scores, and click the three `F05` links. Bookmark and add a note. |
| 1:30 | Open **Timeline** (visual rail) and **Findings** (correlated incident clusters + Model-only filter). |
| 2:00 | Open **ML Analytics** to inspect the score histogram, live feedback precision, and held-out vs within-case studies. |
| 2:30 | Open **Evidence** (Verify all, compare `F05` vs `F02`, export manifest) and **Reports** (download PDF, JSON, CSV). |

## Testing

```powershell
.\.venv\Scripts\python.exe -m unittest tests.test_core -v
.\.venv\Scripts\python.exe -m pytest tests -q
cd ui && npm audit --audit-level=high && npm run check && npm run build && npm test && cd ..
.\.venv\Scripts\python.exe -m tools.evaluate_ml
```

See [TESTING.md](TESTING.md) for live HTTP Playwright mode and test isolation rules.

## Security Limitations

- Localhost HTTP only (no TLS or `Secure` cookie flag) — never expose publicly.
- SQLite metadata (usernames, roles, counts, timestamps, ledger digests) remains readable to local filesystem access.
- Local hash-linked audit history detects isolated row edits, not full database rollback or tail truncation; no external timestamp authority or legal admissibility claim is made.
- Plaintext exports/backups leave encryption; no online password reset or key rotation.

Full threat model: [SECURITY.md](SECURITY.md).

## Documentation & Academic Suite

[ARCHITECTURE.md](ARCHITECTURE.md) · [INSTALLATION.md](INSTALLATION.md) · [USER_GUIDE.md](USER_GUIDE.md) · [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md) · [API_DOCUMENTATION.md](API_DOCUMENTATION.md) · [DETECTION_RULES.md](DETECTION_RULES.md) · [MACHINE_LEARNING.md](MACHINE_LEARNING.md) · [SECURITY.md](SECURITY.md) · [TESTING.md](TESTING.md) · [BENCHMARKS.md](BENCHMARKS.md) · [ROADMAP.md](ROADMAP.md) · [CHANGELOG.md](CHANGELOG.md) · [CONTRIBUTING.md](CONTRIBUTING.md) · [PROJECT_STATUS.md](PROJECT_STATUS.md) · [Academic Report](docs/ACADEMIC_REPORT.md) · [Presentation Deck](docs/PRESENTATION.md) · [50 Viva Q&As](docs/VIVA_50.md) · [Demo & Interview Guide](docs/DEMO_AND_INTERVIEW.md)

Defensive, offline, educational platform only. No active scanning, exploitation, credential attacks, malware execution, or external log uploads.
