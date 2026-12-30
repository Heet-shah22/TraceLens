# TraceLens — 50 Viva Questions and Answers

## Project Overview & Motivation

1. **What is TraceLens?** An offline-first cybersecurity log analysis and digital forensics platform built with Next.js 16, FastAPI, SQLite, AES-256-GCM encryption, scikit-learn, and ReportLab.
2. **What real-world problem does it solve?** Security incidents span separate logs (SSH, web, portal, IAM). TraceLens correlates them on one UTC timeline while preserving immutable source references.
3. **Who is the target user?** Cybersecurity students, SOC analysts, and digital forensics investigators analyzing synthetic or explicitly authorized local logs.
4. **Why offline-first?** Investigation logs may contain sensitive internal IPs, usernames, and tokens; running locally ensures zero third-party data exposure or API costs.
5. **What is the core engineering contribution?** Combining multi-format correlation, immutable encrypted evidence preservation, explainable review workflows, honest ML evaluation, and audit-ready reporting in one reproducible workbench.
6. **Does TraceLens perform offensive actions?** No. It strictly excludes network scanning, exploitation, credential attacks, malware execution, and unauthorized monitoring.
7. **Why not just use Excel or grep?** Spreadsheets detach alerts from original byte digests, mishandle mixed time zones, break sliding time windows, and lack encrypted custody histories.
8. **What does the synthetic Northstar demo show?** 2,319 events across 5 files (CSV, JSON, JSONL, Apache, SSH), 87 unique IPs, and 73 flagged events (13 critical) under core baseline rules `R1`–`R6`.
9. **Which example incident best proves cross-file correlation?** Searching `192.0.2.222` reveals `F05:1–3` (three SSH failures for `lina` in `auth.log`) followed 11 seconds later by `F02:26` (portal login success in `identity.json`), linked by rule `R2`.
10. **What does `F02:26` mean?** File `F02` (second imported file in the batch), 1-based record ordinal `26` (excluding CSV headers).

## Ingestion, Parsing & Time Normalization

11. **Which five log formats are supported?** UTF-8 CSV, JSON (object/array/`events`), JSONL/NDJSON, Apache Common/Combined access logs, and OpenSSH `sshd` logs.
12. **How are batch limits enforced?** Up to 16 files, 16 MiB combined, and 50,000 accepted events per case batch.
13. **What happens if a file contains malformed lines?** Invalid lines are rejected and counted (first 8 line numbers reported in Evidence), while valid records continue. If zero records are usable, the entire batch transaction rolls back.
14. **How does TraceLens prevent silent clock errors?** Explicit offsets always win; naive timestamps require the analyst's supplied UTC offset (e.g., `+330` for IST); yearless SSH timestamps require a reference year; missing timestamps are rejected rather than replaced with wall time.
15. **How are duplicate uploaded files handled?** Duplicate SHA-256 digests within the same batch abort ingestion atomically.
16. **How are duplicate normalized events handled?** Exact `(time, ip, user, action, status, message)` duplicates are always counted and tagged (`duplicate_of`), with an opt-in setting to exclude them from scoring without touching original bytes.
17. **Why normalize IPv4 and IPv6 addresses?** Canonical compressed representation (`ip_address(...).compressed`) prevents equivalent formats (e.g., `2001:0db8::1` vs `2001:db8::1`) from splitting correlation state.
18. **What happens on timestamp ties?** Sorting breaks ties deterministically by `(time, source, record)`. Identical timestamps alone do not prove causation.

## Detection Engine & Risk Scoring

19. **List the six core rules (`R1`–`R6`).** `R1` repeated login failures (5 in 300s), `R2` success after ≥3 failures (600s), `R3` access denied (401/403), `R4` sensitive account action, `R5` privilege change, `R6` password spray (≥4 distinct accounts in 300s).
20. **Why use sliding windows instead of fixed 5-minute clock buckets?** Fixed buckets miss bursts that straddle a boundary (e.g., 14:59:50 to 15:00:10). Sliding `deque` windows evict only expired timestamps relative to the current event.
21. **What extended rules (`R7`–`R12`) were added?** `R7` off-hours auth, `R8` multi-IP account auth, `R9` repeated access denials, `R10` unusual request burst, `R11` abnormal auth velocity, and `R12` high-impact account creation/MFA changes.
22. **Why are `R7`–`R12` opt-in by default?** On the independent evaluation, enabling `R7`–`R12` raised recall from 51.3% to 71.8% but jumped false positives from 100 to 846 (mainly benign UTC off-hours logins), plus keeping `R1`–`R6` default preserves baseline reproducibility.
23. **How do custom user-defined rules stay safe?** They use declarative literal matching (`equals`, `contains`, `starts_with`, `ends_with`) on whitelisted fields, eliminating ReDoS vulnerabilities from arbitrary regex.
24. **How is the risk score computed?** Highest matched rule base score + `10` per additional rule + `10` for an ML match (or `30` if ML-only), capped at `100`.
25. **Is the risk score a probability of compromise?** No. It is a bounded review priority queue score; compromise requires independent corroboration.
26. **How does cross-file incident clustering work?** Union-Find merges flagged events sharing an IP within 30 minutes (or matching account across `R2`/`R5`/`R8` transitions) and flags clusters spanning multiple source files.
27. **How are MITRE ATT&CK references used?** Strictly as defensive context on mapped rules (e.g., `T1110.001` on `R1`, `T1078` on `R2`), never as automated attribution.

## Machine Learning & Research Evaluation

28. **How does Isolation Forest detect anomalies?** It builds random binary trees that recursively partition features; unusual points isolate near the root with shorter average path lengths. TraceLens negates `score_samples` so higher means more anomalous.
29. **Why skip the ML model below 64 events?** Small batches lack statistical distribution for meaningful percentile thresholds; 64 is a project guardrail, not a formal guarantee.
30. **What are the 9 features of baseline `iforest_v1`?** Source, account, pair, and kind frequencies; 5-minute source activity; recent failures; distinct accounts (all `log1p`-transformed); plus cyclical UTC hour sine and cosine.
31. **What happened in the original controlled experiment (seeds 31–35)?** Across 10,030 events (330 labeled positives), Rules found TP=180/FP=100 (F1 0.590); within-case Isolation Forest found TP=19/FP=135 (F1 0.079); Union raised FP to 187 with zero recall gain.
32. **Why did we keep that negative result visible?** Scientific honesty: hiding unfavorable metrics invalidates cybersecurity research. Showing model-only findings separately prevents inflating analyst alert fatigue.
33. **What changed in the independent held-out study?** We trained strictly on clean benign batches (seeds 101–103) and tested on unseen batches (seeds 201–205) containing both brute-force and password-spraying incidents — eliminating data leakage.
34. **What was the key breakthrough of the historical benign baseline?** `IForest v1` jumped from F1 `0.297` (within-case) to **`0.512`** (historical benign), with event recall rising from `20.8%` to `47.7%` and incident recall from `70.0%` to `87.5%`!
35. **Why did 14-feature `IForest v2` perform worse (`F1 = 0.019`)?** Adding high-variance uninformative features diluted random axis splits in Isolation Forest (classic subspace dilution), showing why more features don't automatically beat a compact feature set.
36. **What is the difference between event-level and incident-level recall?** Event-level checks whether *every* record in an attack (including early probe failures before threshold `k`) is flagged; incident-level checks whether the detector catches *at least one* event in the incident (Rules achieved 40/40 = 100%).
37. **How does the local summarizer work without an LLM?** TF-IDF vectorizes up to 250 candidate leads, then Maximal Marginal Relevance (MMR) balances risk severity, batch similarity, and a diversity penalty to pick 3 distinct evidence-linked template leads.
38. **Does TraceLens send logs to Ollama or cloud AI?** No. The optional Ollama check only performs a read-only localhost `GET /api/tags` probe; logs are never sent anywhere.

## Digital Forensics, Cryptography & Security

39. **How is password-based encryption implemented?** A random 256-bit workspace key is wrapped per user using `scrypt` (`N=131072, r=8, p=1`, random 16-byte salt) and AES-GCM. Login succeeds only when AES-GCM unwraps the key cleanly.
40. **Why AES-256-GCM instead of AES-CBC?** GCM provides authenticated encryption (confidentiality + integrity via auth tag), rejecting tampered ciphertexts with `InvalidTag` (HTTP 409).
41. **What are AAD context tags?** Additional Authenticated Data strings (e.g., `case:<cid>`, `<cid><sid>`) cryptographically bind ciphertext to its table/record, preventing blob swapping across rows.
42. **How are original evidence files kept immutable?** Stored encrypted in `sources` at ingest; tags/provenance live in `source_meta`, bookmarks/dispositions in `reviews`, notes in `notes`, and re-analysis updates only `cases.snapshot`.
43. **What are the limits of the local hash-linked ledger?** It detects isolated edits or broken links, but cannot defeat a privileged attacker who rolls back the entire SQLite file or truncates a valid tail. External signed anchors/TSAs are required for legal-grade assurance.
44. **What CSRF/XSS/host protections exist?** `TrustedHostMiddleware`, required `X-TraceLens: local` header, `Sec-Fetch-Site: same-origin`, `SameSite=Strict` + `HttpOnly` cookies, strict CSP (`default-src 'self'`), `X-Frame-Options: DENY`, and `nosniff`.
45. **How are CSV exports protected against formula injection?** Cells beginning with `=`, `+`, `-`, `@`, `\r`, `\t`, or `\n` are prefixed with a single quote `'`.
46. **Why does SQLite stay outside OneDrive and Git?** Cloud sync clients can corrupt WAL-mode SQLite databases and accidentally upload encrypted evidence; Git must never track databases or keys.

## Architecture, Testing & Deployment

47. **Why SQLite instead of PostgreSQL for local mode?** Zero external service setup for students and atomic single-machine transactions. PostgreSQL is documented as a future multi-user scaling option.
48. **Why did `scikit-learn 1.10.0` fail on Windows 11?** Windows Application Control / Smart App Control blocked `_libsvm`'s DLL in `1.10.0`. Pinning `scikit-learn>=1.6,<1.10` (`1.9.1`) runs cleanly without weakening OS security.
49. **How is the application tested?** Unit/API suites (`unittest` 34 + `pytest` 64 tests covering parsing, rules, ML, RBAC, per-case ACL, crypto, tampering, backup/isolated restore, real OS restart), TypeScript + Next.js static build, Playwright Chromium across 13 modules × 9 viewports (117 checks), live loopback HTTP check, and multi-size benchmarks.
50. **What is the most important next step before operational deployment?** Validate on independently labeled authorized datasets, add external ledger checkpoint anchoring, key rotation/recovery, TLS/reverse proxy if multi-user, PostgreSQL indexing, and an external security audit.
