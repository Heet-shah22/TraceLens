# Security & Privacy Model

TraceLens is an offline, defensive investigation workbench designed for a single trusted workstation. Use synthetic or explicitly authorized logs only. Do **not** expose this local HTTP build to a public network interface.

## Implemented Controls

- **Initial setup & key wrapping**: First user becomes administrator; no default password exists. Generates one random 256-bit workspace key wrapped per user via `scrypt` (`N=131072, r=8, p=1`, random 16-byte salt) and AES-GCM.
- **Encryption at rest**: Original source bytes, filenames, case titles, snapshots, `source_meta` (provenance/tags), reviews, notes, audit descriptions, and workspace settings are encrypted with **AES-256-GCM** using fresh 96-bit nonces and context-bound AAD tags.
- **Authentication & session management**: Random URL-safe tokens stored in memory only (restart invalidates sessions), 8-hour expiry, `HttpOnly` + `SameSite=Strict` cookies scoped to `/api`. Login throttled to 6 failed attempts per 60 seconds per process. Disabling an account immediately revokes its active sessions.
- **CSRF, XSS, framing, and host hardening**: `TrustedHostMiddleware` (`localhost`, `127.0.0.1`), required `X-TraceLens: local` header, `Sec-Fetch-Site: same-origin` check, strict `Content-Security-Policy` (`default-src 'self'`, `object-src 'none'`, `frame-ancestors 'none'`), `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`.
- **Upload & export safety**: Plain filename validation rejects path separators, control chars, `..`, and Windows reserved names (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`9`, `LPT1`–`9`). Batch cap 16 files / 16 MiB / 50,000 events. CSV exports neutralize leading formula prefixes (`=`, `+`, `-`, `@`, `\r`, `\t`, `\n`). User-defined rules use literal matching only (no ReDoS-prone regex).
- **Supply-chain checks**: `npm audit` reports **0 vulnerabilities** after patching `es-toolkit` to `1.54.0`. `requirements.txt` pins `scikit-learn>=1.6,<1.10` for Windows Application Control compatibility without disabling OS protections.
- **Vault isolation**: Databases live outside the repository (`%USERPROFILE%\.tracelens`). `tools/backup.py` refuses OneDrive paths and runs `PRAGMA integrity_check` on SQLite online backups.

## Honest Limitations

- **Exposed SQLite metadata**: Usernames, roles, enabled flags, case IDs, timestamps, status/closed flags, row counts, and ledger digests remain readable to anyone with local filesystem access. Use OS disk encryption (BitLocker) and account permissions.
- **Local HTTP transport**: Loopback HTTP has no TLS or `Secure` cookie flag. Use a trusted local browser profile.
- **Chain-of-custody limits**: SHA-256 checks consistency with bytes captured at ingestion. The local hash-linked ledger detects isolated edits, **not** a complete database rollback or tail truncation. There is no external timestamp authority and no claim of legal admissibility.
- **Plaintext exports & backups**: PDF, JSON, CSV, Manifest, and `.bin` downloads leave encryption in plaintext. Protect downloaded files separately.
- **No password reset / key recovery**: Losing all usable admin credentials makes encrypted evidence unrecoverable. Store credentials in a password manager and test offline backups periodically.
- **Read-only local LLM probe**: The optional Ollama status check only performs a local `GET http://127.0.0.1:11434/api/tags` probe; no logs are ever sent to Ollama or any third-party AI service.

## Reporting Vulnerabilities

Report issues privately to the repository owner with a minimal synthetic reproduction. Never attach real logs, credentials, or unredacted screenshots to public issues.
