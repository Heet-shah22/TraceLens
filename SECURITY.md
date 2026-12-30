# Security model

TraceLens is an offline educational workbench for a single trusted workstation and investigation team. Use synthetic or explicitly authorized logs. The operator controls data retention. Do not deploy the current build to a public interface or take live action based solely on a finding.

## Data handling

- On a fresh installation, the first person to complete setup becomes the administrator. Set it up immediately in a trusted OS session. There is no default account. Use a unique passphrase and store it in a password manager.
- The service generates one random 256-bit workspace key. Each account receives its own AES-GCM wrapping of that key under a key derived using scrypt, a random 16-byte salt, N=131072, r=8 and p=1. A key unwrap authenticates login. Data encryption uses fresh 96-bit nonces and context tags. The service keeps the unlocked key in memory during sessions.
- Source bytes, filenames, case titles, snapshots, notes, review flags and audit descriptions are encrypted. SQLite still reveals account names, roles, enabled flags, row counts, record identifiers, sizes, timestamps, links and open or closed state. File-system access to the database is a security boundary. Use OS access controls and disk encryption. Do not share database files.
- Sessions use random tokens, an eight-hour deadline, HttpOnly and SameSite=Strict cookies scoped to the API. Login allows six failed attempts per rolling minute per process. The local HTTP deployment has no TLS or Secure cookie flag. Use a trusted local browser profile. No CORS sharing is enabled. API requests require an application-specific header, a local host and same-origin browser context.
- Administrative disabling revokes active API sessions. It cannot revoke keys or data already copied by someone with local file or process access. All users share the same case list. A viewer can see normalized event content even though the export endpoints require writer access.
- SHA-256 covers original file bytes at ingestion. Verification checks authenticated decryption and recomputes the digest. The append-only application history links encrypted records across the workspace. A full database rollback or removal of a valid tail can evade detection. Preserve independent signed checkpoints if external custody assurance is required. The app has no external timestamp authority.
- Stop the process before making a protected backup of the entire data directory. Keep credentials separately. There is no password reset, automatic key rotation or account recovery. Losing all usable credentials can make evidence unrecoverable.
- Reports and original downloads leave the encrypted store in plaintext. JSON preserves Unicode. The PDF uses a Latin font with replacement characters for unsupported text. Treat downloaded originals as untrusted bytes. Never open an unknown export as executable code. CSV cells beginning with common formula prefixes are escaped. Prefer JSON for exact normalized values.
- Use the first-party parser and report generator only on a trusted workstation. File and row limits bound ordinary workloads. Pathological structured data can still use significant memory. The browser receives the full case snapshot, and each update refreshes it.

## Reporting issues

Use a private channel to the repository owner. Provide a minimal synthetic example with versions, expected behavior and observed results. Do not attach real case data, secrets or unredacted screenshots to public issues.
