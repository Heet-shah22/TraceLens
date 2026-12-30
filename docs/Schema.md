# Case data model and system boundaries

## Processing flow

1. The Next.js static client reads selected files into memory, checks the aggregate size and submits one authorized batch over the local API.
2. FastAPI checks authentication and role, then decodes, fingerprints and parses each source. A source with zero accepted records prevents the entire batch from committing.
3. The engine sorts all events in UTC and maintains five-minute deques per IP and a ten-minute queue per IP and account. A separate forest learns the batch distribution. Source and record identifiers survive sorting.
4. One SQLite transaction stores encrypted evidence, the frozen normalized snapshot and custody records. Subsequent review actions use separate transactions. No API rewrites the original bytes.
5. Every case view joins reviews and notes to the snapshot. The summary prioritizes high-risk candidates while discounting repeated terms. Reports include the latest review state.

## Physical schema

| Table | Key and relationships | Contents |
| --- | --- | --- |
| users | name | Role and enabled flag, password salt and encrypted workspace key |
| cases | id | Encrypted title and count, creation time, closure flag and encrypted event snapshot |
| sources | id, case_id references cases | One authenticated encrypted original per imported file |
| reviews | composite case_id and event_id | Encrypted bookmark and disposition. The service validates event IDs against the snapshot |
| notes | id, case_id references cases | Encrypted actor, UTC time, optional event ID and text |
| ledger | seq, optional case_id references cases | Encrypted activity, previous digest, current digest and time |

The schema lives in server/schema.sql. The case snapshot contains a source manifest, normalized events and model configuration. An event stores file ID, ordinal, timestamp, IP, user, action, status, preview, kind, rules, related event identifiers, window counts, forest score, flag, unusual feature values and risk. The whole encrypted snapshot trades SQL-level filtering for protected payloads and simple local distribution. Sorting costs O(n log n) and storage grows with the imported bytes and event count. Candidate selection caps the similarity matrix at 250 by 250.

## API access

| Action | Viewer | Analyst | Admin |
| --- | --- | --- | --- |
| See workspace cases, notes and custody history | Yes | Yes | Yes |
| Verify a source digest | Yes | Yes | Yes |
| Create cases, review, close or reopen | No | Yes | Yes |
| Download originals and export reports | No | Yes | Yes |
| Add or disable members and inspect workspace ledger | No | No | Yes |

API routes are under /api. Session setup and sign-in use POST /auth/setup and /auth/login. GET /me reports initialization state. GET and POST /cases list and import cases. GET and POST /cases/{id} load a snapshot or apply a review operation. GET /cases/{id}/source/{sid}/verify and /download handle original bytes. GET /cases/{id}/report/{format} exports PDF, CSV or JSON. Verification and downloads create ledger entries. See server/main.py for the typed request bodies.

## Scaling proposal

Evaluate PostgreSQL only after the single-workstation boundaries change. Separate immutable evidence blobs from indexed events, define per-case memberships, protect retained search indexes, process ingestion in bounded jobs and preserve a signed manifest outside the database. Benchmark I/O, peak memory and UI latency separately before raising the current limits.
