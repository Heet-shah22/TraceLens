# TraceLens

**Intelligent Cybersecurity Log Analysis and Digital Forensics Platform**

TraceLens is an offline-first, single-workstation digital forensics workbench that correlates multi-format security logs across files, preserves original evidence bytes under AES-256-GCM encryption, provides explainable rule-based and machine learning detections, and generates audit-ready investigation reports. Developed by **Heet Shah** (B.Tech CSE — Cyber Security & Forensics, MIT World Peace University, Pune).

![TraceLens overview showing the synthetic Northstar case](docs/Overview.png)

## Key Capabilities

- **5-format strict UTC ingestion**: CSV, JSON, JSONL, Apache Common/Combined, and OpenSSH `sshd` logs (1–16 files, ≤16 MiB, ≤50,000 events per batch). Never fabricates missing timestamps.
- **Explainable detection engine**: Core rules (`R1`–`R6`) preserved identically, plus opt-in extended defensive rules (`R7`–`R12`), safe literal user-defined rules (`C1`–`C16`), deduplication tracking, contextual MITRE ATT&CK references, and Union-Find cross-file incident clustering.
- **Modular, honest ML engine**: Baseline 9-feature Isolation Forest (`iforest_v1`), 14-feature `iforest_v2`, Median/MAD `robust_zscore`, clean historical-baseline evaluation, live analyst feedback precision/FPR, and offline TF-IDF + MMR evidence-linked summaries (optional read-only localhost Ollama health check).
- **Digital forensics & integrity**: AES-256-GCM + `scrypt` encrypted SQLite vault, immutable original bytes, SHA-256 fingerprints, provenance & tags metadata, verification history, side-by-side evidence comparison, pre-verified export manifest, and hash-linked custody ledger.
- **13-module SOC workbench**: Overview, Cases, Log Explorer (10+ filters + JSON preview), Threat Findings, visual Incident Timeline, Network Relationships, ML Analytics, Evidence Locker, Notes, Report Center, Audit History, Team (admin), and Settings.
- **Multi-page reports**: ReportLab PDF (`Page X of Y`, KPI strip, vector charts, SHA-256 inventory, limitations, custody log), schema v2 JSON, and formula-escaped CSV.

## Quick Start (Windows)

```text
1. First time only: Double-click Setup-TraceLens.cmd
2. Launch app:      Double-click Start-TraceLens.cmd (opens http://127.0.0.1:8765/ in Edge)
3. Stop app:        Double-click Stop-TraceLens.cmd
4. Run all tests:   Double-click Run-Tests.cmd
5. Back up vault:   Double-click Backup-TraceLens.cmd
```

On first visit, create the initial administrator account (username 3–40 chars, unique passphrase 12+ chars). There is **no default login** and **no online password recovery**. Then click **Load demo case** to generate the deterministic five-file synthetic Northstar investigation (`2,319` events, `87` unique IPs, `73` flagged, `13` critical under baseline `R1`–`R6`).

## Manual Commands

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-dev.txt
cd ui && npm ci && npm run check && npm run build && cd ..
.\.venv\Scripts\python.exe -m server.launch
```

See [INSTALLATION.md](INSTALLATION.md) for environment variables and the Windows 11 `scikit-learn<1.10` Smart App Control note.

## Documentation Map

| Guide | Contents |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | System diagram, module layout, and trust boundaries |
| [INSTALLATION.md](INSTALLATION.md) | Setup, scripts, env vars, and Windows notes |
| [USER_GUIDE.md](USER_GUIDE.md) | Walkthrough of all 13 workbench modules |
| [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md) | SQLite ER diagram, encryption, and migrations |
| [API_DOCUMENTATION.md](API_DOCUMENTATION.md) | Complete `/api/*` contract and RBAC matrix |
| [DETECTION_RULES.md](DETECTION_RULES.md) | `R1`–`R12`, custom rules, MITRE context, scoring |
| [MACHINE_LEARNING.md](MACHINE_LEARNING.md) | ML modes, baseline vs held-out study, honest findings |
| [SECURITY.md](SECURITY.md) | Threat model, controls, and custody limitations |
| [TESTING.md](TESTING.md) | Backend, Playwright, and live HTTP verification |
| [BENCHMARKS.md](BENCHMARKS.md) | 1k / 10k / 25k / 50k throughput and memory |
| [PROJECT_STATUS.md](PROJECT_STATUS.md) | Live status, test results, and next tasks |
| [docs/ACADEMIC_REPORT.md](docs/ACADEMIC_REPORT.md) | Full academic report with verified references |
| [docs/VIVA_50.md](docs/VIVA_50.md) | 50 viva questions and answers |
| [docs/PRESENTATION.md](docs/PRESENTATION.md) | Slide-by-slide engineering deck content |
| [docs/DEMO_AND_INTERVIEW.md](docs/DEMO_AND_INTERVIEW.md) | 3-minute demo script, interview Q&A, resume bullets |

This is an offline educational and defensive project. No active scanning, exploitation, credential attacks, malware execution, or external log uploads are included.
