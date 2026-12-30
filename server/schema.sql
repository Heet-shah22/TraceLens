PRAGMA journal_mode=WAL;
CREATE TABLE IF NOT EXISTS users(
 name TEXT PRIMARY KEY, role TEXT NOT NULL CHECK(role IN ('admin','analyst','viewer')),
 salt BLOB NOT NULL, wrapped BLOB NOT NULL, enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS cases(
 id TEXT PRIMARY KEY, label BLOB NOT NULL, created TEXT NOT NULL,
 closed INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'Open',
 restricted INTEGER NOT NULL DEFAULT 0, snapshot BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS case_acl(
 case_id TEXT NOT NULL REFERENCES cases(id),
 username TEXT NOT NULL REFERENCES users(name),
 access TEXT NOT NULL CHECK(access IN ('read','write')),
 PRIMARY KEY(case_id,username)
);
CREATE TABLE IF NOT EXISTS sources(
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), original BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS source_by_case ON sources(case_id);
CREATE TABLE IF NOT EXISTS source_meta(
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), payload BLOB NOT NULL
);
CREATE INDEX IF NOT EXISTS source_meta_by_case ON source_meta(case_id);
CREATE TABLE IF NOT EXISTS reviews(
 case_id TEXT NOT NULL REFERENCES cases(id), event_id TEXT NOT NULL,
 payload BLOB NOT NULL, PRIMARY KEY(case_id,event_id)
);
CREATE TABLE IF NOT EXISTS notes(
 id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id),
 payload BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS ledger(
 seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT REFERENCES cases(id),
 at TEXT NOT NULL, entry BLOB NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ledger_case ON ledger(case_id,seq);
CREATE TABLE IF NOT EXISTS settings(
 key TEXT PRIMARY KEY, payload BLOB NOT NULL
);
