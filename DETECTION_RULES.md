# Detection Rules & Risk Scoring

TraceLens separates deterministic, transparent **rule-based detections** from statistical **ML outlier scoring**. Every finding includes supporting evidence IDs, risk contributions, recommended defensive actions, and optional contextual MITRE ATT&CK metadata.

## Core Baseline Rules (`R1`–`R6`, enabled by default)

| ID | Detection Name | Default Trigger | Base Risk | Contextual MITRE Ref |
| --- | --- | --- | ---: | --- |
| `R1` | Repeated login failures | `>= 5` failed auth events from one IP in 300s | 55 | `T1110.001` (Password Guessing) |
| `R2` | Success after failed logins | Success for same IP & account after `>= 3` failures in 600s | 90 | `T1078` (Valid Accounts) |
| `R3` | Access denied | HTTP 401/403 or access-denied outside login failure handling | 22 | None claimed |
| `R4` | Sensitive account action | Recognized reset, lock, creation, deletion, or MFA change | 45 | `T1098` (Account Manipulation) |
| `R5` | Privilege change | Role/privilege grant or `sudo` without failed status | 75 | `T1548` (Abuse Elevation Control) |
| `R6` | Multiple accounts targeted | Failed auth across `>= 4` distinct accounts from one IP in 300s | 72 | `T1110.003` (Password Spraying) |

## Extended Defensive Rules (`R7`–`R12`, opt-in via Findings / Settings)

| ID | Detection Name | Default Trigger | Base Risk | Contextual MITRE Ref |
| --- | --- | --- | ---: | --- |
| `R7` | Off-hours authentication | Auth success/failure in configured UTC hour range (`0`–`5` default; wraps midnight) | 38 | `T1078` (contextual) |
| `R8` | Multiple source IPs for account | Same account authenticates from `>= 3` distinct IPs in 600s | 62 | `T1078` (contextual) |
| `R9` | Repeated access-denied events | `>= 5` denied/401/403 events from one IP in 300s | 58 | None claimed |
| `R10` | Unusual request burst | `>= 20` events from one IP in 60s | 42 | None claimed |
| `R11` | Abnormal authentication velocity | `>= 8` auth attempts for one account in 120s | 52 | `T1110` (contextual) |
| `R12` | Account creation or MFA change | `create_user`, `account_created`, `disable_mfa`, `delete_user` (non-failed) | 68 | `T1136 / T1556.006` |

## User-Defined Defensive Rules (`C1`–`C16`)

Analysts/admins may define up to 16 declarative rules matching normalized fields (`action`, `status`, `kind`, `message`, `user`, `ip`) with safe literal operators (`equals`, `contains`, `starts_with`, `ends_with`). Arbitrary regex is intentionally excluded to prevent ReDoS attacks.

## Scoring Formula

- Take the highest matched rule risk score.
- Add `+10` for each additional matched rule.
- Add `+10` if the ML anomaly detector also flagged the event.
- If **only** the ML model flagged the event, assign score `30`.
- Cap at `100`. Severity bands: **Critical** (`>= 85`), **High** (`65–84`), **Medium** (`40–64`), **Low** (`1–39`), **Normal** (`0`).

> Risk scores prioritize analyst triage. They are **not** probabilities of compromise and never trigger automated blocking. MITRE ATT&CK tags provide defensive context only, not attribution.

## Cross-File Incident Correlation & Deduplication

- **Incident clustering**: Union-Find groups flagged events sharing an IP within 30 minutes (or matching account across `R2`/`R5`/`R8` transitions), marking multi-source clusters as `Cross-file`.
- **Deduplication**: Exact normalized duplicate tuples `(time, ip, user, action, status, message)` are always counted and cross-referenced (`duplicate_of`); excluding duplicates from scoring is opt-in and never modifies original evidence files.
