# Roadmap

## Completed Foundations

- Strict UTF-8 parsers for CSV, JSON, JSONL, Apache Common/Combined, and OpenSSH `sshd` with explicit UTC normalization.
- Core cross-file detection rules (`R1`–`R6`), extended opt-in defensive rules (`R7`–`R12`), safe literal custom rules (`C1`–`C16`), deduplication tracking, MITRE ATT&CK contextual references, and Union-Find incident clustering.
- Modular ML engine (`iforest_v1`, `iforest_v2`, `robust_zscore`, historical baseline interface), live analyst feedback metrics, and honest held-out scientific evaluation.
- AES-256-GCM + `scrypt` encrypted SQLite vault, provenance/tags metadata, side-by-side evidence comparison, verify-all, export manifest, and hash-linked custody ledger.
- 13-module Next.js 16 SOC workbench with collapsible sidebar, multi-page ReportLab PDF reports (`Page X of Y` + vector charts), one-click Windows scripts, and safe SQLite online backups.

## Next Engineering Milestones

1. **External Authorized Dataset Evaluation**: Test `iforest_v1` historical baseline on independently labeled real-world/public datasets (e.g., authorized SOC logs or published benchmark datasets) and report false alarms per day and investigator review time.
2. **PostgreSQL + Object Storage Deployment Mode**: Add an optional multi-analyst backend separating immutable encrypted evidence blobs from indexed event rows, enforcing per-case ACLs and streaming ingestion beyond 50,000 events.
3. **External Custody Anchoring**: Sign periodic ledger head digests with an external timestamp authority or offline hardware/GPG key to defend against full database rollback.
4. **Key Rotation & Recovery**: Add envelope re-wrapping workflows for passphrase rotation and dual-custody recovery procedures.
5. **Opt-In Local LLM Synthesis**: Optionally call a locally running Ollama model to draft executive prose strictly from redacted TF-IDF evidence snippets (keeping offline TF-IDF as default and never sending raw logs off-device).
6. **Controlled User Study**: Measure analyst triage speed and error rates comparing TraceLens against manual spreadsheet/grep workflows.
