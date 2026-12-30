# TraceLens Architecture

TraceLens is an offline-first, single-workstation digital forensics and security log analysis platform. One FastAPI process serves both the static Next.js 16 interface and the same-origin local API over `127.0.0.1`.

## System Architecture

```mermaid
flowchart LR
  subgraph Client["Browser (Microsoft Edge / Chromium)"]
    UI["Next.js 16 Static Export\nTypeScript + Tailwind + Recharts + Motion"]
  end

  subgraph Server["Local FastAPI Server (127.0.0.1)"]
    MW["Security Middleware\nX-TraceLens + Sec-Fetch-Site\nTrustedHost + CSP + No-Store"]
    API["REST API (/api/*)\nRBAC + Auth Sessions + Rate Limit"]
    ING["Parsers (server/ingest.py)\nCSV / JSON / JSONL / Apache / SSH"]
    DET["Detection Engine (server/detect.py)\nR1-R6 Core, R7-R12 Extended\nCustom Rules + Incident Clustering"]
    ML["ML Engine (server/ml.py)\nIForest v1/v2 + Robust Z-Score\nTF-IDF + MMR Summaries"]
    REP["Reports (server/reports.py)\nPDF (NumberedCanvas) / JSON / CSV"]
  end

  subgraph Vault["Encrypted Local Vault (%USERPROFILE%\\.tracelens)"]
    DB[("SQLite (WAL Mode)\nAES-256-GCM + scrypt\nHash-Linked Custody Ledger")]
  end

  UI -- "Same-Origin HTTP" --> MW --> API
  API --> ING --> DET --> ML
  API --> REP
  API --> DB
```

## Module Structure

- **`server/ingest.py`**: Strict UTF-8 parsers for CSV, JSON, JSONL, Apache Common/Combined, and OpenSSH `sshd` logs. Explicit UTC normalization; never fills missing timestamps from wall time.
- **`server/detect.py`**: Sliding-window correlation (`R1`–`R6` core baseline, `R7`–`R12` opt-in extended rules), ReDoS-free declarative custom rules, exact normalized deduplication tracking, contextual MITRE ATT&CK metadata, and Union-Find cross-file incident clustering.
- **`server/ml.py`**: Baseline 9-feature Isolation Forest (`iforest_v1`), 14-feature extended Isolation Forest (`iforest_v2`), Median/MAD Robust Z-Score (`robust_zscore`), optional clean historical baseline training interface, per-event deviation explanations, live analyst feedback metrics, and read-only localhost Ollama health probe.
- **`server/vault.py` & `server/schema.sql`**: Per-user `scrypt` key wrapping (`N=131072, r=8, p=1`), random 256-bit workspace key, `AES-256-GCM` encryption with 96-bit fresh nonces and context-bound AAD tags, SQLite WAL persistence, idempotent migrations, and hash-linked custody ledger.
- **`server/reports.py`**: Multi-page A4 ReportLab PDF generator (`_NumberedCanvas` for `Page X of Y`), vector distribution bar charts, schema v2 JSON export with manifest, and formula-injection-neutralized CSV export.
- **`server/main.py`**: Same-origin API, middleware enforcement, RBAC (`viewer`, `analyst`, `admin`), atomic case ingestion, re-analysis without altering originals, source metadata/comparison/manifest verification, and static frontend mounting.
- **`server/launch.py`**: Single-process Uvicorn runner bound to `127.0.0.1`, safe port fallback, PID tracking (`tracelens.pid`), and Microsoft Edge auto-launch.
- **`ui/app/`**: 13-module Next.js 16 static workbench (`page.tsx`, `modules.tsx`, `review.tsx`, `visuals.tsx`, `model.ts`, `style.css`).
- **`tools/`**: Reproducible benchmarking (`benchmark.py`), independent held-out ML evaluation (`evaluate_ml.py`), deterministic sample exporter (`export_demo.py`), and verified SQLite online backup (`backup.py`).

## Trust Boundaries

1. **No external telemetry or cloud APIs**: All parsing, correlation, ML fitting, TF-IDF summarization, and PDF generation run strictly offline.
2. **Evidence immutability**: Original uploaded bytes are AES-GCM encrypted into `sources` at ingestion and are never overwritten during tagging, triage, notes, or rule re-analysis.
3. **Plaintext exports**: PDF, JSON, CSV, Manifest, and `.bin` downloads leave encryption and must be stored safely by the operator.
4. **Localhost binding**: Never expose the local HTTP build directly to a public network interface without TLS, reverse-proxy hardening, external custody anchoring, and an independent security review.
