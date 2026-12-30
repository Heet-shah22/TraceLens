# TraceLens | Engineering plan

## Problem and objective

A login appears in an SSH file, the preceding denials in a gateway export, and a role change in an application log. An investigator needs a defensible answer to three questions. Which events relate to each other? What exactly triggered a warning? Can a reviewer find the unchanged source record? Build a local case workspace that answers all three without sending logs to a third party. Scope is offline, authorized, UTF-8 inputs from a single investigation team.

## Research question and innovation

On controlled mixed-format authentication incidents, does adding unsupervised behavioral ranking surface additional labeled events, and how many extra benign events require review? Compare the same event population under rule-only, forest-only, union and intersection policies. Record positives, confusion counts, precision, recall and F1. Include benign retries and ordinary administrative changes. A generated scenario tests implementation behavior only. Independent labeling, multiple environments and a pre-registered threshold are needed before any real-world effectiveness claim.

The engineering contribution is a reproducible review workflow. Each warning retains its source record ordinal, traceable file digest, bounded scoring explanation, context records and independent model score. Analysts can disposition a finding without changing raw evidence. A local extractive summary selects distinct leads and links back to records. This addresses a specific gap in a manual spreadsheet workflow, without claiming novelty over existing SIEM products.

## Architecture and trust boundaries

Browser (Next.js static export + TypeScript + Tailwind + Motion + Recharts) connects over same-origin loopback to one FastAPI process. The service authenticates each operation, enforces role permissions, parses original byte strings, orders UTC events, computes sliding windows and fits a per-case Isolation Forest. SQLite stores password-wrapped keys, authenticated encrypted case snapshots and originals, review records and a hash-linked activity ledger. Reports are generated locally on demand. The browser has no analytics, hosted fonts or remote inference. Each working set is bounded to keep processing predictable. Treat exports as plaintext.

## Roadmap and acceptance checks

1. Model a synthetic incident across CSV, JSON, JSONL, Apache and SSH. Check UTC offsets, missing years, invalid records, source pointers and identical file detection.
2. Implement six transparent rules, independent anomaly scoring, comparisons and local extractive summaries. Check window boundaries, benign patterns, repeated runs and cold start.
3. Implement encrypted persistence, account enrollment, administrator, analyst and viewer roles, session expiry, case lifecycle, notes, bookmarks, disposition, integrity checks, export and audit. Check errors, rollback and authorization at the API.
4. Build the responsive overview, filterable timeline, relationship view, source inspection, evidence register and report downloads. Test desktop and narrow mobile in a real browser.
5. Measure deterministic synthetic workloads, produce a report, slides and viva guide, package the project and prepare GitHub CI.
6. Future work requires independent review. Validate on separately authorized labeled data, add clock skew estimates, immutable external ledger checkpoints, key recovery and rotation, streaming ingestion and a PostgreSQL deployment with per-case ACLs. Do not expose the lab build as a public service.

## Design references

- NIST SP 800-86, Guide to Integrating Forensic Techniques into Incident Response, https://csrc.nist.gov/pubs/sp/800/86/final
- NIST SP 800-92, Guide to Computer Security Log Management, https://csrc.nist.gov/pubs/sp/800/92/final
- Liu, Ting and Zhou, Isolation Forest, ICDM 2008, https://doi.org/10.1109/ICDM.2008.17
- scikit-learn IsolationForest, https://scikit-learn.org/stable/modules/generated/sklearn.ensemble.IsolationForest.html
- OWASP Password Storage and Cryptographic Storage cheat sheets, https://cheatsheetseries.owasp.org/
