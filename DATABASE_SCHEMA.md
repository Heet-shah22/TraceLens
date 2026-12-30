# Database Schema

TraceLens uses a local **SQLite** database (`%USERPROFILE%\.tracelens\vault.sqlite3`) configured with `PRAGMA journal_mode=WAL` and `PRAGMA foreign_keys=ON`. Schema DDL lives in [server/schema.sql](server/schema.sql).

## Entity-Relationship Diagram

```mermaid
erDiagram
  users {
    TEXT name PK
    TEXT role
    BLOB salt
    BLOB wrapped
    INTEGER enabled
  }
  cases {
    TEXT id PK
    BLOB label
    TEXT created
    INTEGER closed
    TEXT status
    BLOB snapshot
  }
  sources {
    TEXT id PK
    TEXT case_id FK
    BLOB original
  }
  source_meta {
    TEXT id PK
    TEXT case_id FK
    BLOB payload
  }
  reviews {
    TEXT case_id PK
    TEXT event_id PK
    BLOB payload
  }
  notes {
    TEXT id PK
    TEXT case_id FK
    BLOB payload
  }
  ledger {
    INTEGER seq PK
    TEXT case_id FK
    TEXT at
    BLOB entry
    TEXT previous
    TEXT digest
  }
  settings {
    TEXT key PK
    BLOB payload
  }

  cases ||--o{ sources : preserves
  cases ||--o{ source_meta : annotates
  cases ||--o{ reviews : tracks
  cases ||--o{ notes : records
  cases ||--o{ ledger : audits
```

## Encryption & Metadata Exposure

All sensitive payloads (`cases.label`, `cases.snapshot`, `sources.original`, `source_meta.payload`, `reviews.payload`, `notes.payload`, `ledger.entry`, `settings.payload`) are zlib-compressed JSON (or raw bytes for `sources.original`) encrypted with **AES-256-GCM** using a random 256-bit workspace key, fresh 96-bit nonces, and context-bound AAD tags (e.g., `case:<cid>`, `<cid><sid>`, `smeta:<cid>:<sid>`).

Metadata remaining visible in SQLite columns: usernames, roles, enabled flags, case IDs, creation timestamps, closed/status values, source/note/review counts, and ledger timestamps/digests. Treat filesystem access to the database as a security boundary.

## Idempotent Migration

`vault.init()` runs `CREATE TABLE IF NOT EXISTS` statements and safely adds `cases.status` to pre-existing databases (`ALTER TABLE cases ADD COLUMN status TEXT NOT NULL DEFAULT 'Open'`), syncing existing `closed=1` rows to `'Closed'`.

## Future Scaling Note

SQLite encrypted snapshots keep single-workstation deployment simple and minimize exposed metadata, at the cost of loading the snapshot into memory on review. PostgreSQL with separate object storage, indexed events, per-case ACLs, and background ingestion jobs is documented as a future multi-user deployment path in [ROADMAP.md](ROADMAP.md).
