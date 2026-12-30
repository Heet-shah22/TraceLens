import hashlib
import json
import os
import sqlite3
import zlib
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def utc():
    return datetime.now(timezone.utc).isoformat(timespec='seconds').replace('+00:00', 'Z')


def digest(data):
    return hashlib.sha256(data).hexdigest()


def seal(key, tag, data):
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, data, tag.encode())


def unseal(key, tag, data):
    return AESGCM(key).decrypt(data[:12], data[12:], tag.encode())


def pack(key, tag, obj):
    raw = json.dumps(obj, ensure_ascii=False, separators=(',', ':')).encode()
    return seal(key, tag, zlib.compress(raw, 3))


def unpack(key, tag, data):
    return json.loads(zlib.decompress(unseal(key, tag, data)))


def derive(password, salt):
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode())


def enroll(db, key, name, password, role):
    salt = os.urandom(16)
    wrapped = seal(derive(password, salt), f'{name}|{role}', key)
    db.execute('INSERT INTO users(name,role,salt,wrapped) VALUES (?,?,?,?)', (name, role, salt, wrapped))


def init(path):
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    with connect(path, True) as db:
        db.executescript(Path(__file__).with_name('schema.sql').read_text(encoding='utf8'))
        # Safe idempotent migration for databases created before status column existed.
        cols = {row['name'] for row in db.execute('PRAGMA table_info(cases)')}
        if 'status' not in cols:
            db.execute("ALTER TABLE cases ADD COLUMN status TEXT NOT NULL DEFAULT 'Open'")
            db.execute("UPDATE cases SET status='Closed' WHERE closed=1")
        if 'restricted' not in cols:
            db.execute('ALTER TABLE cases ADD COLUMN restricted INTEGER NOT NULL DEFAULT 0')


@contextmanager
def connect(path, write=False):
    db = sqlite3.connect(path, timeout=15)
    db.row_factory = sqlite3.Row
    try:
        db.execute('PRAGMA foreign_keys=ON')
        if write:
            db.execute('BEGIN IMMEDIATE')
        else:
            db.execute('BEGIN')
        yield db
        db.commit()
    except BaseException:
        db.rollback()
        raise
    finally:
        db.close()


def record(db, key, user, action, case=None, detail=''):
    last = db.execute('SELECT digest FROM ledger ORDER BY seq DESC LIMIT 1').fetchone()
    prev = last[0] if last else '0' * 64
    at = utc()
    tag = f'{prev}|{case}|{at}'
    entry = pack(key, tag, dict(actor=user, action=action, detail=detail))
    sha = digest(tag.encode() + entry)
    db.execute('INSERT INTO ledger(case_id,at,entry,previous,digest) VALUES(?,?,?,?,?)',
               (case, at, entry, prev, sha))


def history(db, key, case=None):
    prev, valid, items = '0' * 64, True, []
    for row in db.execute('SELECT * FROM ledger ORDER BY seq'):
        tag = f'{row["previous"]}|{row["case_id"]}|{row["at"]}'
        valid &= prev == row['previous'] and digest(tag.encode() + row['entry']) == row['digest']
        prev = row['digest']
        obj = unpack(key, tag, row['entry'])
        if case is None or row['case_id'] == case:
            items.append(dict(**obj, time=row['at'], digest=prev, previous=row['previous'], case=row['case_id'], seq=row['seq']))
    return dict(valid=valid, entries=items[::-1], head=prev)


def save_setting(db, key, name, value):
    db.execute('INSERT OR REPLACE INTO settings(key,payload) VALUES (?,?)',
               (name, pack(key, f'setting:{name}', value)))


def load_setting(db, key, name, default=None):
    row = db.execute('SELECT payload FROM settings WHERE key=?', (name,)).fetchone()
    if not row:
        return default
    return unpack(key, f'setting:{name}', row['payload'])


def save_source_meta(db, key, cid, sid, meta):
    db.execute('INSERT OR REPLACE INTO source_meta(id,case_id,payload) VALUES (?,?,?)',
               (cid + sid, cid, pack(key, f'smeta:{cid}:{sid}', meta)))


def load_source_meta_map(db, key, cid):
    out = {}
    for row in db.execute('SELECT id,payload FROM source_meta WHERE case_id=?', (cid,)):
        sid = row['id'][len(cid):]
        out[sid] = unpack(key, f'smeta:{cid}:{sid}', row['payload'])
    return out


def case_access_level(db, cid, username, role):
    """Return 'admin' | 'write' | 'read' | None for the user on a given case."""
    if role == 'admin':
        return 'admin'
    row = db.execute('SELECT restricted FROM cases WHERE id=?', (cid,)).fetchone()
    if not row:
        return None
    if not row['restricted']:
        return 'read' if role == 'viewer' else 'write'
    acl = db.execute('SELECT access FROM case_acl WHERE case_id=? AND username=?', (cid, username)).fetchone()
    if not acl:
        return None
    if role == 'viewer':
        return 'read'
    return acl['access']


def get_case_acl(db, cid):
    row = db.execute('SELECT restricted FROM cases WHERE id=?', (cid,)).fetchone()
    if not row:
        return None
    entries = [
        dict(username=r['username'], access=r['access'])
        for r in db.execute('SELECT username,access FROM case_acl WHERE case_id=? ORDER BY username', (cid,))
    ]
    return dict(restricted=bool(row['restricted']), entries=entries)


def set_case_acl(db, cid, restricted, entries):
    db.execute('UPDATE cases SET restricted=? WHERE id=?', (int(bool(restricted)), cid))
    db.execute('DELETE FROM case_acl WHERE case_id=?', (cid,))
    for item in entries:
        db.execute('INSERT INTO case_acl(case_id,username,access) VALUES (?,?,?)',
                   (cid, item['username'].lower(), item['access']))
