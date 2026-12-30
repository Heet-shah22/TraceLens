# TraceLens — Intelligent Cybersecurity Log Analysis and Digital Forensics Platform

**Author:** Heet Shah  
**Institution:** MIT World Peace University, Pune  
**Program:** B.Tech Computer Science Engineering (Cyber Security & Forensics, Third Year)  
**Repository:** https://github.com/Heet-shah22/TraceLens  

## Abstract

Security incidents rarely reside in a single log file. An authentication sequence may distribute failed SSH attempts across `auth.log`, a successful web login in `identity.json`, and authorization denials in `access.log`. TraceLens is an offline-first, single-workstation log analysis and digital forensics workbench that ingests five log formats, normalizes timestamps to UTC, preserves original bytes unchanged under AES-256-GCM encryption, correlates cross-file findings via transparent sliding-window rules and Union-Find clustering, and ranks leads locally using TF-IDF with Maximal Marginal Relevance (MMR). In a preserved controlled synthetic experiment (10,030 events, 330 labeled positives), rule-based detection identified 180 positives with 100 false positives (F1 0.590); adding all within-case Isolation Forest alerts raised false positives to 187 without improving recall. An independent time-separated held-out evaluation (5,820 clean benign training events on days 0–2; 10,090 unseen test events on days 21–25; 40 incidents; 0 exact record or timestamp overlaps) showed `Rules (R1-R6)` achieved 100% incident recall (F1 0.580), shift-aware IST `R7` cut `R1`–`R12` false positives from 589 to 400, `IForest v1 (historical)` dropped to F1 0.156 (82.5% incident recall), and `IForest v2 (historical)` reached F1 0.398 (87.5% incident recall; `Both` reached 71.1% precision).

## 1. Introduction

Small security teams, academic labs, and incident responders frequently inspect mixed-format logs without enterprise SIEM licensing. Cloud log platforms require uploading potentially sensitive internal records to external infrastructure. TraceLens investigates how a reproducible, local, encrypted investigation workbench can preserve strict evidence traceability while evaluating unsupervised machine learning rigorously.

## 2. Problem Statement

Analysts inspecting logs individually risk missing multi-stage attacks spanning files and time zones. Manual spreadsheet triage detaches alerts from source SHA-256 digests, drops failed lines silently, mishandles DST/offsets, and lacks audit trails recording analyst decisions separately from raw evidence.

## 3. Literature Review & Background

- **NIST SP 800-86** establishes forensic integration into incident response, emphasizing data preservation, validation, analysis, and reporting separately from original artifacts.
- **NIST SP 800-92** outlines log-management fundamentals: clock synchronization, normalization, retention, and integrity verification.
- **Liu, Ting, and Zhou (2008)** introduced Isolation Forest, isolating anomalies using random recursive partitioning without distance matrices.
- **OWASP Cryptographic & Password Storage Cheat Sheets** prescribe memory-hard key derivation (`scrypt`) and authenticated encryption (`AES-GCM`) with unique nonces.

## 4. Research Gap

Academic demos commonly present anomaly detectors with unverified thresholds or leak attack samples into the training set, while omitting custody, immutability, and reproducible source references. TraceLens addresses this gap by linking every alert to exact file ordinals and SHA-256 digests, preserving negative experimental findings honestly, and measuring event-level vs incident-level performance on independent splits.

## 5. Objectives

1. Ingest and normalize CSV, JSON, JSONL, Apache, and OpenSSH logs into UTC with strict error handling.
2. Provide explainable rule-based (`R1`–`R6` core, `R7`–`R12` opt-in, `C1`–`C16` custom) and cross-file incident correlation.
3. Preserve immutable original bytes separately from annotations, tags, notes, and custody logs.
4. Compare rule-based and ML anomaly detectors fairly on both within-case and clean historical baselines.
5. Export readable, audit-ready PDF, JSON, CSV, and integrity manifest artifacts offline.

## 6. Proposed Methodology

1. **Collection & Fingerprinting**: Atomic batch ingestion (1–16 files, ≤16 MiB, ≤50,000 events) computes SHA-256 over exact uploaded bytes before parsing.
2. **Normalization**: Strict UTF-8 parsers apply explicit timezone offsets (or analyst-supplied offsets/years for naive/SSH clocks), assigning stable `<file>:<ordinal>` IDs.
3. **Detection & Correlation**: Sliding `deque` windows evaluate rules in amortized $O(n)$ time after $O(n \log n)$ UTC sorting; Union-Find clusters related cross-file findings.
4. **Statistical & ML Ranking**: Compares `iforest_v1` (9 features), `iforest_v2` (14 features), and Median/MAD `robust_zscore`. TF-IDF + MMR selects up to 3 diverse template leads.
5. **Preservation & Reporting**: AES-256-GCM + `scrypt` (`N=131072`) encrypts SQLite payloads with AAD context tags; hash-linked ledger logs custody events; ReportLab generates paginated PDF reports.

## 7. System Architecture & Database Design

See [ARCHITECTURE.md](../ARCHITECTURE.md) and [DATABASE_SCHEMA.md](../DATABASE_SCHEMA.md) for Mermaid system and ER diagrams, module breakdowns, and trust boundaries.

## 8. Implementation

- **Backend**: Python 3.12.10, FastAPI, Uvicorn, NumPy, scikit-learn 1.9.1, `cryptography`, ReportLab, SQLite (WAL).
- **Frontend**: Next.js 16.5.3 (static export), React 19, TypeScript 5.9, Tailwind CSS v4, Recharts 3, Motion, Lucide icons — 13 modules with collapsible sidebar.
- **Automation & Safety**: 5 one-click Windows `.cmd` scripts, `tools/backup.py` online SQLite backup, `tools/evaluate_ml.py` reproducible study harness.

## 9. Experimental Evaluation & Results

Full confusion matrices, accuracy, precision, recall, F1, FPR, FNR, incident recall, latency, and peak memory measurements are recorded in [MACHINE_LEARNING.md](../MACHINE_LEARNING.md), [BENCHMARKS.md](../BENCHMARKS.md), and [docs/ml_evaluation.json](ml_evaluation.json).

- **Northstar demo reproduction**: 2,319 events, 87 unique IPs, 73 flagged (66 rules, 35 ML, 28 both), 13 critical, 36 high, 7 medium, 17 low.
- **Within-case baseline (`seeds 31–35`)**: Rules F1 `0.590`; Forest F1 `0.079`; Union F1 `0.516` (+87 FP, 0 TP gain).
- **Held-out time-separated evaluation (`train 101–103` days 0–2, 5,820 events → `test 201–205` days 21–25, 10,090 events; 0 exact record or timestamp overlaps)**: `Rules (R1-R6)` achieved 100% incident recall (F1 `0.580`, `130.9 ms` direct timing); shift-aware IST `R7` reduced `R1`–`R12` FP from `589 → 400`; `IForest v1` historical scored F1 `0.156` (82.5% incident recall); `IForest v2` historical scored F1 `0.398` (87.5% incident recall, `Both` precision `71.1%`).
- **Throughput & Memory (Windows 11 64-bit, 6-core AMD laptop)**: 50,000 events processed in optimized median `3.6309 s` (`13,771 events/s`) with `79.88 MiB` peak Python heap in the 4-size run (and `2.9172 s` vs `3.9701 s` for `1e693b8` in back-to-back A/B testing; excludes I/O, encryption, transfer, and browser rendering).

## 10. Limitations

1. Synthetic evaluation datasets do not capture real enterprise noise, drift, or adversary adaptation.
2. Local SQLite snapshots load full cases into memory and expose non-content metadata (usernames, counts, timestamps).
3. Local hash-linked audit logs cannot prevent full database rollback without an external signed checkpoint or RFC 3161 TSA.
4. No TLS on local loopback HTTP; no online password reset or key rotation.

## 11. Future Scope

External authorized dataset validation, PostgreSQL + encrypted object storage backend, streaming ingestion, per-case ACLs, external ledger checkpoint anchoring, key rotation/recovery, and a controlled analyst usability study measuring triage time.

## 12. Conclusion

TraceLens demonstrates that combining strict UTC cross-file correlation, authenticated encryption, explainable scoring, and honest statistical evaluation yields a defensible, reproducible offline forensics workbench. Separating rule-based triage from exploratory ML alerts protects analysts from unverified alert fatigue while preserving full investigative context.

## Verified References

1. National Institute of Standards and Technology (NIST). *SP 800-86: Guide to Integrating Forensic Techniques into Incident Response*. https://csrc.nist.gov/pubs/sp/800/86/final
2. National Institute of Standards and Technology (NIST). *SP 800-92: Guide to Computer Security Log Management*. https://csrc.nist.gov/pubs/sp/800/92/final
3. Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). *Isolation Forest*. IEEE International Conference on Data Mining (ICDM). https://doi.org/10.1109/ICDM.2008.17
4. Scikit-learn Developers. *IsolationForest API Documentation*. https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html
5. OWASP Foundation. *Password Storage & Cryptographic Storage Cheat Sheets*. https://cheatsheetseries.owasp.org/
6. MITRE Corporation. *MITRE ATT&CK Enterprise Matrix* (contextual IDs: `T1078`, `T1098`, `T1110`, `T1110.001`, `T1110.003`, `T1136`, `T1548`, `T1556.006`). https://attack.mitre.org/
