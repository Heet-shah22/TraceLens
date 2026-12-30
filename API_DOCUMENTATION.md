# API Documentation

All API routes are mounted under `/api` on `http://127.0.0.1:<port>`. Every request must satisfy:

- `Host`: `localhost` or `127.0.0.1`
- `X-TraceLens: local`
- `Sec-Fetch-Site: same-origin` (or absent for non-browser clients)
- Non-`GET` requests require an explicit numeric `Content-Length` ≤ 24 MiB (no `Transfer-Encoding`)

## Endpoints

| Method | Path | Role | Purpose |
| --- | --- | --- | --- |
| `GET` | `/api/me` | Public | Returns `{setup, user, session_ttl_seconds}` |
| `POST` | `/api/auth/setup` | Fresh DB | Initializes first admin account & workspace key |
| `POST` | `/api/auth/login` | Public | Authenticates via scrypt key unwrap; sets HttpOnly cookie `tl` |
| `POST` | `/api/logout` | Any | Invalidates current in-memory session & records ledger event |
| `GET` | `/api/cases` | Any | Lists workspace cases (decrypted labels, status, closed flag) |
| `POST` | `/api/cases` | Analyst/Admin | Atomically ingests batch (1–16 files, ≤16 MiB, ≤50k events) or synthetic demo |
| `GET` | `/api/cases/{cid}` | Any | Returns complete case snapshot, notes, reviews, bookmarks, incidents, analytics, feedback, and ledger |
| `POST` | `/api/cases/{cid}` | Analyst/Admin | Mutates bookmark, note, review disposition, close, reopen, or status (`Open`/`In Review`/`Escalated`/`Closed`) |
| `POST` | `/api/cases/{cid}/reanalyze` | Analyst/Admin | Re-runs detection/ML with updated config; original bytes untouched |
| `GET` | `/api/cases/{cid}/source/verify-all` | Any | Verifies AES-GCM auth tag and SHA-256 of every source file |
| `GET` | `/api/cases/{cid}/source/{sid}/verify` | Any | Verifies a single source file and appends custody record |
| `GET` | `/api/cases/{cid}/source/{sid}/download` | Analyst/Admin | Streams verified original bytes as `<sid>.bin` |
| `POST` | `/api/cases/{cid}/source/{sid}/meta` | Analyst/Admin | Updates encrypted provenance & tags separately from original bytes |
| `GET` | `/api/cases/{cid}/compare?left=F01&right=F02` | Any | Returns shared IPs, shared accounts, and time overlap between two files |
| `GET` | `/api/cases/{cid}/manifest` | Analyst/Admin | Verifies every source before returning JSON integrity manifest |
| `GET` | `/api/cases/{cid}/report/{fmt}` | Analyst/Admin | Exports `pdf`, `json`, or `csv` report |
| `GET` | `/api/admin` | Admin | Lists members, active session count, and workspace ledger |
| `POST` | `/api/admin` | Admin | Enrolls a new `viewer`, `analyst`, or `admin` account |
| `POST` | `/api/admin/{name}/toggle` | Admin | Enables/disables an account and revokes its active sessions |
| `GET` | `/api/admin/backups` | Admin | Lists verified local SQLite online backups |
| `POST` | `/api/admin/backups` | Admin | Creates and verifies a new SQLite online backup outside OneDrive/repo |
| `POST` | `/api/admin/backups/{id}/verify` | Admin | Runs `PRAGMA integrity_check`, SHA-256 check, and schema check on a backup |
| `POST` | `/api/admin/backups/{id}/restore-isolated` | Admin | Restores backup into an isolated temp folder and verifies decryptability + ledger |
| `GET` | `/api/cases/{cid}/access` | Admin | Reads per-case restriction flag and ACL entries |
| `POST` | `/api/cases/{cid}/access` | Admin | Updates per-case `restricted` flag and `read`/`write` grants |
| `POST` | `/api/cases/{cid}/bulk-review` | Analyst/Admin | Atomically applies `Open`/`Benign`/`Confirmed` to multiple flagged events |
| `GET` | `/api/settings` | Any | Returns workspace detection config and security posture summary |
| `POST` | `/api/settings` | Admin | Saves encrypted workspace default detection config |
| `GET` | `/api/settings/ollama` | Any | Read-only localhost probe to `127.0.0.1:11434/api/tags` |
| `GET` | `/api/ml/benchmark` | Any | Returns verified `docs/benchmark.json` and `docs/ml_evaluation.json` |

## Error Handling

- `400`: Untrusted `Host` header.
- `401`: Missing/expired/revoked session or invalid credentials.
- `403`: Insufficient role or missing `X-TraceLens` / cross-site request header.
- `404`: Missing case, source, or user.
- `409`: Already initialized, closed case edit attempt, integrity check failure, or AES-GCM `InvalidTag`.
- `413`: Oversized batch or missing/chunked `Content-Length`.
- `422`: Validation or parser error (secrets are never echoed).
- `429`: More than 6 failed sign-in attempts within 60 seconds.
