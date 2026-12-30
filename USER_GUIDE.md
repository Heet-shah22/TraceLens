# TraceLens User Guide

TraceLens provides **13 integrated investigation modules** organized into three sidebar groups (collapsible on desktop via the sidebar toggle button).

## Investigation Modules

1. **Overview**: High-level SOC snapshot computed live from the active case — 6 KPIs (Total Events, Unique IPs, Flagged Events, Critical Events, Failed Logins, Review Progress), interactive Event Activity time-series chart (12/24/48 bins; click any interval to drill down), Threat Severity donut, Top Suspicious IPs, Most Targeted Accounts, Rule vs ML comparison & integrity badge, Priority Findings table, and local TF-IDF investigation summary.
2. **Cases**: Search and filter all encrypted workspace cases, inspect status (`Open`, `In Review`, `Escalated`, `Closed`), open or switch cases, change lifecycle status, load the synthetic demo case, or import new log batches.
3. **Log Explorer**: Paginated normalized event table with 10+ filters — free-text search, subset (`Active`, `Rules`, `Model`, `Both`, `Model only`, `Saved`, `Confirmed`, `Benign`), severity, source file, event type (`kind`), detection rule, review status, minimum risk, UTC date/time range, and bookmarked-only checkbox. Toggle **JSON preview** to inspect raw normalized objects.
4. **Findings**: Threat findings triage view with Rule vs Model vs Both vs Model-only comparison cards, one-click toggle to run extended rules (`R7`–`R12`), **Correlated Incident Clusters** (cross-file and multi-step groupings), and contextual MITRE ATT&CK tags.
5. **Timeline**: Chronological visual event-sequence view grouped along a vertical severity rail with source-file tags and cross-file link indicators.
6. **Relationships**: Interactive bipartite SVG connecting Source IPs to Accounts (hover to highlight, filter by minimum event count, toggle flagged-only vs all activity, click any node or link to drill down), plus hubs listing IPs touching the most accounts and accounts seen from the most IPs.
7. **ML Analytics**: Active model configuration, score distribution histogram with threshold marker, one-click model switcher (`iforest_v1`, `iforest_v2`, `robust_zscore`), live analyst feedback precision/FPR table (computed from `Confirmed`/`Benign` dispositions), preserved baseline experiment results, independent held-out evaluation results, pipeline throughput & peak memory table, and read-only localhost Ollama health check.

## Case Files Modules

8. **Evidence**: Evidence Locker showing source ID, filename, format, acquisition UTC timestamp, file size, accepted/rejected counts, provenance label, tags, SHA-256 fingerprint, expandable verification history, **Verify** / **Verify all**, **Original** `.bin` download (analyst/admin), **Tags / source** metadata editor, **Side-by-side Evidence Comparison**, and **Export manifest** JSON.
9. **Notes**: Searchable case-level and event-linked investigation notes, bookmarked events register, and case close/reopen/status controls.
10. **Reports**: Report readiness summary, integrity status, PDF / JSON / CSV / Integrity Manifest downloads, local extractive leads, and recommended defensive actions.

## Workspace Modules

11. **Audit History**: Searchable, filterable hash-linked chain-of-custody log with sequence numbers, previous/current SHA-256 digests, and chain verification banner.
12. **Team** (Admin only): Add viewer/analyst/admin accounts, disable/enable accounts (revoking active sessions immediately), review role permission matrix, and inspect the workspace-wide audit ledger.
13. **Settings**: Configure `R1`–`R12` thresholds, toggle extended rules and deduplication, build safe literal **User-defined defensive rules** (up to 16), configure ML mode/floor/quantile, reanalyze the current case without altering original evidence bytes, save workspace defaults (admin), and verify local security posture.

## Quick Keyboard Shortcuts

- **`Enter` / `Space`** on table rows or graph nodes: Open Event Detail or drill down.
- **`Escape`**: Close Event Detail drawer, New Case modal, or mobile navigation drawer.
