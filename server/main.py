import base64
import binascii
import json
import os
import re
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Literal

from cryptography.exceptions import InvalidTag
from fastapi import Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.gzip import GZipMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, SecretStr
from starlette.middleware.trustedhost import TrustedHostMiddleware

from . import ml as ml_engine
from . import vault as v
from .demo import samples
from .detect import (
    DEFAULT_CONFIG,
    MITRE,
    RULES,
    analyze,
    build_catalog,
    correlate_incidents,
    enrich_analytics,
    normalize_config,
    summarize,
)
from .ingest import MAX_BYTES, MAX_EVENTS, parse
from .reports import export
from tools import backup as backup_tool

ROOT = Path(__file__).resolve().parents[1]
DB = Path(os.environ.get('TRACELENS_HOME', Path.home() / '.tracelens')) / 'vault.sqlite3'
v.init(DB)

app = FastAPI(max_body_size=24 * 1024 * 1024, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['localhost', '127.0.0.1'])
app.add_middleware(GZipMiddleware, minimum_size=1024)

sessions: dict[str, dict[str, Any]] = {}
failed: deque[float] = deque()
auth_lock = threading.Lock()
compute = threading.BoundedSemaphore(2)
TTL = 8 * 3600

RESERVED_WIN_NAMES = {
    'CON', 'PRN', 'AUX', 'NUL',
    *(f'COM{i}' for i in range(1, 10)),
    *(f'LPT{i}' for i in range(1, 10)),
}
CASE_STATUSES = ('Open', 'In Review', 'Escalated', 'Closed')


@app.middleware('http')
async def policy(req: Request, call_next):
    if req.url.path.startswith('/api/'):
        if req.headers.get('x-tracelens') != 'local' or req.headers.get('sec-fetch-site', 'same-origin') != 'same-origin':
            return JSONResponse({'detail': 'Use the local application'}, 403)
        if req.method != 'GET':
            length = req.headers.get('content-length', '')
            if not length.isdigit() or int(length) > 24 * 1024 * 1024 or 'transfer-encoding' in req.headers:
                return JSONResponse({'detail': 'Request too large or missing length'}, 413)
    res = await call_next(req)
    res.headers['Cache-Control'] = 'no-store'
    res.headers['X-Content-Type-Options'] = 'nosniff'
    res.headers['Referrer-Policy'] = 'no-referrer'
    res.headers['X-Frame-Options'] = 'DENY'
    res.headers['Content-Security-Policy'] = (
        "default-src 'self'; connect-src 'self'; img-src 'self' data:; "
        "script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    )
    return res


@app.exception_handler(RequestValidationError)
async def invalid_request(req, exc):
    errors = exc.errors()
    field = str(errors[0]['loc'][-1]) if errors and errors[0].get('loc') else 'input'
    return JSONResponse({'detail': f'Invalid {field}. Check format and length.'}, 422)


@app.exception_handler(InvalidTag)
async def integrity_error(req, exc):
    return JSONResponse({'detail': 'Encrypted data failed authentication. Restore a trusted backup.'}, 409)


@app.exception_handler(ValueError)
async def input_error(req, exc):
    return JSONResponse({'detail': str(exc)[:260]}, 422)


class Credentials(BaseModel):
    name: str = Field(pattern=r'^[A-Za-z0-9_.-]{3,40}$')
    password: SecretStr = Field(min_length=12, max_length=200)


class Member(Credentials):
    role: Literal['viewer', 'analyst', 'admin']


class Upload(BaseModel):
    name: str = Field(min_length=1, max_length=150)
    data: str
    provenance: str = Field(default='', max_length=140)


class Batch(BaseModel):
    name: str = Field(default='', max_length=90)
    files: list[Upload] = Field(default_factory=list, max_length=16)
    offset: int = Field(default=0, ge=-720, le=840)
    year: int = Field(default=2026, ge=1970, le=2100)
    authorized: bool = False
    demo: bool = False
    config: dict[str, Any] | None = None


class Change(BaseModel):
    op: Literal['bookmark', 'note', 'review', 'close', 'reopen', 'status']
    event: str = Field(default='', max_length=32)
    text: str = Field(default='', max_length=2000)


class SourceMetaUpdate(BaseModel):
    provenance: str = Field(default='', max_length=140)
    tags: list[str] = Field(default_factory=list, max_length=12)


class ConfigUpdate(BaseModel):
    config: dict[str, Any]


class AclEntry(BaseModel):
    username: str = Field(pattern=r'^[A-Za-z0-9_.-]{3,40}$')
    access: Literal['read', 'write']


class AclUpdate(BaseModel):
    restricted: bool
    entries: list[AclEntry] = Field(default_factory=list, max_length=100)


class BulkReview(BaseModel):
    events: list[str] = Field(min_length=1, max_length=250)
    disposition: Literal['Open', 'Benign', 'Confirmed']


def _require_access(db, cid: str, u: dict[str, Any], need_write: bool = False) -> str:
    if not db.execute('SELECT 1 FROM cases WHERE id=?', (cid,)).fetchone():
        raise HTTPException(404, 'Case not found')
    level = v.case_access_level(db, cid, u['name'], u['role'])
    if level is None:
        raise HTTPException(403, 'You do not have access to this case')
    if need_write and level == 'read':
        raise HTTPException(403, 'Write access required for this case')
    return level


def _validate_filename(name: str) -> None:
    if not name or name in ('.', '..') or '..' in name or re.search(r'[/\\\x00-\x1f<>:"|?*]', name):
        raise ValueError('Use a plain filename')
    stem = name.split('.', 1)[0].upper()
    if stem in RESERVED_WIN_NAMES:
        raise ValueError('Reserved system filename not allowed')


def session(req: Request):
    token = req.cookies.get('tl', '')
    with auth_lock:
        now = time.monotonic()
        for k in list(sessions):
            if sessions[k]['expires'] <= now:
                del sessions[k]
        current = sessions.get(token)
    if not current:
        raise HTTPException(401, 'Sign in again')
    with v.connect(DB) as db:
        user = db.execute('SELECT enabled FROM users WHERE name=?', (current['name'],)).fetchone()
        if not user or not user[0]:
            raise HTTPException(401, 'Account disabled')
    return current


def writer(user=Depends(session)):
    if user['role'] == 'viewer':
        raise HTTPException(403, 'An analyst or administrator is required')
    return user


def admin(user=Depends(session)):
    if user['role'] != 'admin':
        raise HTTPException(403, 'Administrator access required')
    return user


def profile(u):
    return dict(name=u['name'], role=u['role'])


@app.get('/api/me')
def me(req: Request):
    with v.connect(DB) as db:
        setup = not db.execute('SELECT 1 FROM users LIMIT 1').fetchone()
    try:
        u = session(req)
        return dict(setup=setup, user=profile(u), session_ttl_seconds=TTL)
    except HTTPException:
        return dict(setup=setup, user=None, session_ttl_seconds=TTL)


@app.post('/api/auth/{mode}')
def authenticate(mode: Literal['setup', 'login'], body: Credentials, res: Response):
    name, password = body.name.lower(), body.password.get_secret_value()
    with auth_lock, v.connect(DB, True) as db:
        now = time.monotonic()
        while failed and failed[0] < now - 60:
            failed.popleft()
        if len(failed) >= 6:
            raise HTTPException(429, 'Too many attempts. Wait one minute.')
        if mode == 'setup':
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise HTTPException(409, 'Already configured')
            key = os.urandom(32)
            role = 'admin'
            v.enroll(db, key, name, password, role)
        else:
            row = db.execute('SELECT * FROM users WHERE name=?', (name,)).fetchone()
            wrapping = v.derive(password, row['salt'] if row else os.urandom(16))
            try:
                if not row or not row['enabled']:
                    raise InvalidTag
                role = row['role']
                key = v.unseal(wrapping, f'{name}|{role}', row['wrapped'])
            except InvalidTag:
                failed.append(now)
                raise HTTPException(401, 'Invalid credentials') from None
        v.record(db, key, name, 'Workspace created' if mode == 'setup' else 'Signed in')
        token = secrets.token_urlsafe(32)
        sessions[token] = dict(name=name, key=key, role=role, expires=now + TTL)
        res.set_cookie('tl', token, httponly=True, samesite='strict', max_age=TTL, path='/api')
        return profile(sessions[token])


@app.post('/api/logout')
def logout(req: Request, res: Response, u=Depends(session)):
    with auth_lock, v.connect(DB, True) as db:
        sessions.pop(req.cookies.get('tl', ''), None)
        v.record(db, u['key'], u['name'], 'Signed out')
    res.delete_cookie('tl', path='/api')
    return {'ok': True}


@app.get('/api/admin')
def members(u=Depends(admin)):
    with v.connect(DB) as db:
        active_users = sum(1 for s in sessions.values() if s['expires'] > time.monotonic())
        return dict(
            users=[dict(r) for r in db.execute('SELECT name,role,enabled FROM users ORDER BY name')],
            ledger=v.history(db, u['key']),
            active_sessions=active_users,
        )


@app.post('/api/admin')
def add_member(body: Member, u=Depends(admin)):
    name = body.name.lower()
    with v.connect(DB, True) as db:
        if db.execute('SELECT 1 FROM users WHERE name=?', (name,)).fetchone():
            raise HTTPException(409, 'Username already exists')
        v.enroll(db, u['key'], name, body.password.get_secret_value(), body.role)
        v.record(db, u['key'], u['name'], 'Added account', detail=f'{name} ({body.role})')
    return {'ok': True}


@app.post('/api/admin/{name}/toggle')
def toggle(name: str, u=Depends(admin)):
    target = name.lower()
    if target == u['name']:
        raise HTTPException(409, 'Cannot disable yourself')
    with auth_lock, v.connect(DB, True) as db:
        if not db.execute('UPDATE users SET enabled=1-enabled WHERE name=?', (target,)).rowcount:
            raise HTTPException(404, 'Unknown user')
        for k in list(sessions):
            if sessions[k]['name'] == target:
                del sessions[k]
        v.record(db, u['key'], u['name'], 'Changed account access', detail=target)
    return {'ok': True}


@app.get('/api/admin/backups')
def admin_list_backups(u=Depends(admin)):
    return dict(backups=backup_tool.list_backups())


@app.post('/api/admin/backups')
def admin_create_backup(u=Depends(admin)):
    path = backup_tool.run_backup(DB)
    bid = path.parent.name
    ver = backup_tool.verify_backup(bid)
    with v.connect(DB, True) as db:
        v.record(db, u['key'], u['name'], 'Backup created', detail=f"{bid} ok={ver['ok']}")
    return ver


@app.post('/api/admin/backups/{backup_id}/verify')
def admin_verify_backup(backup_id: str, u=Depends(admin)):
    try:
        return backup_tool.verify_backup(backup_id)
    except FileNotFoundError:
        raise HTTPException(404, 'Backup not found') from None


@app.post('/api/admin/backups/{backup_id}/restore-isolated')
def admin_restore_isolated(backup_id: str, u=Depends(admin)):
    try:
        res = backup_tool.restore_backup_isolated(backup_id, key=u['key'])
    except FileNotFoundError:
        raise HTTPException(404, 'Backup not found') from None
    with v.connect(DB, True) as db:
        v.record(db, u['key'], u['name'], 'Backup restore verified',
                 detail=f"{backup_id} ok={res['ok']} sources={res['verified_sources']}")
    return res


@app.get('/api/settings')
def get_settings(u=Depends(session)):
    with v.connect(DB) as db:
        saved = v.load_setting(db, u['key'], 'detection_config', None)
    return dict(
        config=normalize_config(saved),
        defaults=DEFAULT_CONFIG,
        vault_path_name=DB.name,
        vault_inside_repo=ROOT in DB.resolve().parents,
        session_ttl_hours=TTL // 3600,
    )


@app.post('/api/settings')
def update_settings(body: ConfigUpdate, u=Depends(admin)):
    cfg = normalize_config(body.config)
    with v.connect(DB, True) as db:
        v.save_setting(db, u['key'], 'detection_config', cfg)
        v.record(db, u['key'], u['name'], 'Updated workspace settings',
                 detail=f"extended={cfg['extended_rules']} ml={cfg['ml_mode']} custom={len(cfg['custom_rules'])}")
    return dict(ok=True, config=cfg)


@app.get('/api/settings/ollama')
def ollama_status(u=Depends(session)):
    return ml_engine.check_ollama()


@app.get('/api/ml/benchmark')
def ml_benchmark(u=Depends(session)):
    out: dict[str, Any] = {}
    for key, fname in (('benchmark', 'benchmark.json'), ('ml_evaluation', 'ml_evaluation.json')):
        p = ROOT / 'docs' / fname
        if p.is_file():
            try:
                out[key] = json.loads(p.read_text(encoding='utf-8'))
            except (ValueError, OSError):
                out[key] = None
        else:
            out[key] = None
    return out


def load(db, key, cid):
    row = db.execute('SELECT * FROM cases WHERE id=?', (cid,)).fetchone()
    if not row:
        raise HTTPException(404, 'Case not found')
    data = dict(v.unpack(key, 'case:' + cid, row['snapshot']))
    closed = bool(row['closed'])
    status = row['status'] if 'status' in row.keys() and row['status'] else ('Closed' if closed else 'Open')
    restricted = bool(row['restricted']) if 'restricted' in row.keys() else False
    data.update(closed=closed, status=status, restricted=restricted)
    return data


def complete(db, key, cid):
    obj = load(db, key, cid)
    cfg = normalize_config(obj.get('config'))
    catalog = build_catalog(cfg)
    hist = v.history(db, key, cid)
    meta_map = v.load_source_meta_map(db, key, cid)

    obj.update(
        notes=[],
        reviews={},
        bookmarks=[],
        history=hist,
        catalog=catalog,
        mitre=MITRE,
        config=cfg,
    )

    # Enrich source metadata & per-source verification history without modifying originals
    verif_actions = {'Verified', 'Original exported', 'Integrity failure'}
    for s in obj['sources']:
        s.setdefault('acquired_at', obj['created'])
        sm = meta_map.get(s['id'], {})
        s['provenance'] = sm.get('provenance', s.get('provenance', ''))
        s['tags'] = sm.get('tags', [])
        s['verifications'] = [
            dict(time=e['time'], actor=e['actor'], action=e['action'], detail=e['detail'])
            for e in hist['entries']
            if e['action'] in verif_actions and e['detail'].startswith(s['id'] + ' ')
        ][:12]

    for r in db.execute('SELECT * FROM reviews WHERE case_id=?', (cid,)):
        eid = r['event_id']
        state = v.unpack(key, f'{cid}|{eid}', r['payload'])
        if state.get('saved'):
            obj['bookmarks'].append(eid)
        if state.get('review'):
            obj['reviews'][eid] = state['review']
    for r in db.execute('SELECT * FROM notes WHERE case_id=? ORDER BY rowid DESC', (cid,)):
        obj['notes'].append(v.unpack(key, cid + '|' + r['id'], r['payload']))

    obj['summary'] = summarize(obj['events'], obj['reviews'], catalog)
    obj['incidents'] = correlate_incidents(obj['events'], catalog)
    obj['analytics'] = enrich_analytics(obj['events'], obj['reviews'], obj['bookmarks'], catalog)
    obj['feedback'] = ml_engine.compute_feedback(obj['events'], obj['reviews'])
    return obj


@app.get('/api/cases')
def list_cases(u=Depends(session)):
    with v.connect(DB) as db:
        rows = db.execute('SELECT id,label,created,closed,status,restricted FROM cases ORDER BY rowid DESC')
        out = []
        for r in rows:
            level = v.case_access_level(db, r['id'], u['name'], u['role'])
            if level is None:
                continue
            out.append(dict(
                id=r['id'],
                created=r['created'],
                closed=bool(r['closed']),
                status=r['status'] or ('Closed' if r['closed'] else 'Open'),
                restricted=bool(r['restricted']),
                access=level,
                **v.unpack(u['key'], 'label:' + r['id'], r['label']),
            ))
        return out


def ingest(body: Batch, u):
    if body.demo:
        files = [(n, b, 'TraceLens synthetic generator (seed 17)') for n, b in samples()]
        body.offset, body.year = 0, 2026
    else:
        if not body.authorized or not body.files:
            raise ValueError('Confirm authorization and select files')
        try:
            files = [(f.name, base64.b64decode(f.data, validate=True), f.provenance.strip()) for f in body.files]
        except binascii.Error:
            raise ValueError('Invalid file encoding') from None
    if sum(len(b) for _, b, _ in files) > MAX_BYTES:
        raise HTTPException(413, 'Maximum batch size is 16 MiB')

    # Use explicit per-batch config if provided, else workspace saved default (or baseline defaults)
    cfg = normalize_config(body.config)
    if body.config is None:
        with v.connect(DB) as db:
            saved = v.load_setting(db, u['key'], 'detection_config', None)
        if saved:
            cfg = normalize_config(saved)

    cid = secrets.token_hex(6)
    key = u['key']
    created = v.utc()
    events, sources, originals, smetas = [], [], [], []
    for i, (name, raw, prov) in enumerate(files, 1):
        _validate_filename(name)
        sha = v.digest(raw)
        if any(s['sha256'] == sha for s in sources):
            raise ValueError(f'Duplicate evidence in batch: {name}')
        sid = f'F{i:02}'
        batch, meta = parse(name, raw, sid, body.offset, body.year, MAX_EVENTS - len(events))
        events.extend(batch)
        sources.append(dict(id=sid, name=name, sha256=sha, size=len(raw), acquired_at=created, provenance=prov, **meta))
        originals.append((cid + sid, cid, v.seal(key, cid + sid, raw)))
        if prov:
            smetas.append((sid, dict(provenance=prov, tags=[])))

    model = analyze(events, cfg)
    label = dict(
        name=body.name.strip() or ('Northstar • Identity review' if body.demo else files[0][0]),
        count=len(events),
        demo=body.demo,
    )
    obj = dict(
        id=cid,
        created=created,
        sources=sources,
        events=events,
        model=model,
        config=cfg,
        year=body.year,
        offset=body.offset,
        **label,
    )
    with v.connect(DB, True) as db:
        db.execute(
            'INSERT INTO cases(id,label,created,status,snapshot) VALUES (?,?,?,?,?)',
            (cid, v.pack(key, 'label:' + cid, label), created, 'Open', v.pack(key, 'case:' + cid, obj)),
        )
        db.executemany('INSERT INTO sources VALUES(?,?,?)', originals)
        for sid, sm in smetas:
            v.save_source_meta(db, key, cid, sid, sm)
        for src in sources:
            v.record(db, key, u['name'], 'Evidence imported', cid, f"{src['id']} {src['name']} SHA-256 {src['sha256']}")
        v.record(db, key, u['name'], 'Analysis complete', cid,
                 f"{len(events)} records · rules={'extended' if cfg['extended_rules'] else 'core'} · ml={cfg['ml_mode']}")
    return {'id': cid}


@app.post('/api/cases')
def create(body: Batch, u=Depends(writer)):
    with compute:
        return ingest(body, u)


@app.get('/api/cases/{cid}')
def get(cid: str, u=Depends(session)):
    with v.connect(DB) as db:
        _require_access(db, cid, u, need_write=False)
        obj = complete(db, u['key'], cid)
        obj['access'] = v.case_access_level(db, cid, u['name'], u['role'])
        return obj


@app.get('/api/cases/{cid}/access')
def get_access(cid: str, u=Depends(admin)):
    with v.connect(DB) as db:
        acl = v.get_case_acl(db, cid)
        if acl is None:
            raise HTTPException(404, 'Case not found')
        users = [dict(r) for r in db.execute('SELECT name,role,enabled FROM users ORDER BY name')]
        return dict(**acl, users=users)


@app.post('/api/cases/{cid}/access')
def update_access(cid: str, body: AclUpdate, u=Depends(admin)):
    with v.connect(DB, True) as db:
        if not db.execute('SELECT 1 FROM cases WHERE id=?', (cid,)).fetchone():
            raise HTTPException(404, 'Case not found')
        valid_users = {r[0] for r in db.execute('SELECT name FROM users')}
        cleaned = []
        seen = set()
        for item in body.entries:
            uname = item.username.lower()
            if uname not in valid_users:
                raise ValueError(f'Unknown user: {uname}')
            if uname not in seen:
                seen.add(uname)
                cleaned.append(dict(username=uname, access=item.access))
        v.set_case_acl(db, cid, body.restricted, cleaned)
        v.record(db, u['key'], u['name'], 'Updated case access', cid,
                 f"restricted={body.restricted} grants={len(cleaned)}")
    return dict(ok=True, restricted=body.restricted, entries=cleaned)


@app.post('/api/cases/{cid}/bulk-review')
def bulk_review(cid: str, body: BulkReview, u=Depends(writer)):
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=True)
        obj = load(db, u['key'], cid)
        if obj['closed']:
            raise HTTPException(409, 'Reopen the case before editing')
        by_id = {e['id']: e for e in obj['events']}
        updated = 0
        for eid in dict.fromkeys(body.events):
            target = by_id.get(eid)
            if not target or not target.get('risk'):
                continue
            tag = f'{cid}|{eid}'
            old = db.execute('SELECT payload FROM reviews WHERE case_id=? AND event_id=?', (cid, eid)).fetchone()
            state = v.unpack(u['key'], tag, old[0]) if old else {}
            state['review'] = body.disposition if body.disposition != 'Open' else ''
            db.execute('INSERT OR REPLACE INTO reviews VALUES (?,?,?)', (cid, eid, v.pack(u['key'], tag, state)))
            updated += 1
        v.record(db, u['key'], u['name'], 'Bulk review', cid, f'{updated} events -> {body.disposition}')
    return dict(ok=True, updated=updated)


@app.post('/api/cases/{cid}')
def change(cid: str, body: Change, u=Depends(writer)):
    key, actor = u['key'], u['name']
    op, eid, text = body.op, body.event, body.text.strip()
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=True)
        obj = load(db, key, cid)
        if obj['closed'] and op not in ('reopen', 'status'):
            raise HTTPException(409, 'Reopen the case before editing')
        if op == 'status':
            if text not in CASE_STATUSES:
                raise ValueError('Invalid case status')
            db.execute('UPDATE cases SET status=?, closed=? WHERE id=?', (text, int(text == 'Closed'), cid))
            v.record(db, key, actor, 'Status changed', cid, text)
            return {'ok': True}

        target = next((e for e in obj['events'] if e['id'] == eid), None)
        if not target and (eid or op in ('review', 'bookmark')):
            raise ValueError('Unknown event')
        detail = eid
        if op in ('close', 'reopen'):
            new_status = 'Closed' if op == 'close' else 'Open'
            db.execute('UPDATE cases SET closed=?, status=? WHERE id=?', (int(op == 'close'), new_status, cid))
        elif op == 'note':
            if not text:
                raise ValueError('Note is empty')
            nid = secrets.token_hex(12)
            note = dict(text=text, time=v.utc(), actor=actor, event=eid)
            db.execute('INSERT INTO notes VALUES (?,?,?)', (nid, cid, v.pack(key, cid + '|' + nid, note)))
            detail = f'{eid} {v.digest(text.encode())}'
        else:
            old = db.execute('SELECT payload FROM reviews WHERE case_id=? AND event_id=?', (cid, eid)).fetchone()
            tag = f'{cid}|{eid}'
            state = v.unpack(key, tag, old[0]) if old else {}
            if op == 'bookmark':
                state['saved'] = not state.get('saved', False)
                detail += ' saved' if state['saved'] else ' removed'
            else:
                if not target['risk'] or text not in ('Open', 'Benign', 'Confirmed'):
                    raise ValueError('Invalid disposition')
                state['review'] = text if text != 'Open' else ''
                detail += ' ' + text
            db.execute('INSERT OR REPLACE INTO reviews VALUES (?,?,?)', (cid, eid, v.pack(key, tag, state)))
        v.record(db, key, actor, op.capitalize(), cid, detail)
    return {'ok': True}


@app.post('/api/cases/{cid}/reanalyze')
def reanalyze(cid: str, body: ConfigUpdate, u=Depends(writer)):
    """Re-run detection and ML with updated settings without modifying original evidence bytes."""
    cfg = normalize_config(body.config)
    with compute, v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=True)
        obj = load(db, u['key'], cid)
        if obj['closed']:
            raise HTTPException(409, 'Reopen the case before reanalyzing')
        model = analyze(obj['events'], cfg)
        obj['model'] = model
        obj['config'] = cfg
        snapshot = {k: val for k, val in obj.items() if k not in ('closed', 'status', 'restricted')}
        db.execute('UPDATE cases SET snapshot=? WHERE id=?', (v.pack(u['key'], 'case:' + cid, snapshot), cid))
        v.record(
            db, u['key'], u['name'], 'Reanalyzed', cid,
            f"extended={cfg['extended_rules']} dedup={cfg['deduplicate']} ml={cfg['ml_mode']} custom={len(cfg['custom_rules'])}",
        )
    return dict(ok=True, model=model, config=cfg)


def _verify_one(db, key, cid, src, actor, action_override=None):
    sid = src['id']
    row = db.execute('SELECT original FROM sources WHERE id=? AND case_id=?', (cid + sid, cid)).fetchone()
    try:
        data = v.unseal(key, cid + sid, row[0]) if row else None
    except InvalidTag:
        data = None
    actual = v.digest(data) if data is not None else None
    ok = actual == src['sha256']
    action = action_override if (ok and action_override) else ('Verified' if ok else 'Integrity failure')
    v.record(db, key, actor, action, cid, sid + ' ' + (actual or 'Missing or damaged'))
    return ok, actual, data


@app.get('/api/cases/{cid}/source/verify-all')
def verify_all(cid: str, u=Depends(session)):
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=False)
        obj = load(db, u['key'], cid)
        results = {}
        all_ok = True
        for src in obj['sources']:
            ok, actual, _ = _verify_one(db, u['key'], cid, src, u['name'])
            results[src['id']] = dict(ok=ok, sha256=actual)
            all_ok &= ok
    return dict(all_ok=all_ok, results=results)


@app.post('/api/cases/{cid}/source/{sid}/meta')
def update_source_meta(cid: str, sid: str, body: SourceMetaUpdate, u=Depends(writer)):
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=True)
        obj = load(db, u['key'], cid)
        if obj['closed']:
            raise HTTPException(409, 'Reopen the case before editing metadata')
        if not any(s['id'] == sid for s in obj['sources']):
            raise HTTPException(404, 'No such source')
        tags = []
        for t in body.tags:
            clean = re.sub(r'\s+', ' ', t).strip()[:28]
            if clean and clean not in tags:
                tags.append(clean)
        meta = dict(provenance=body.provenance.strip()[:140], tags=tags)
        v.save_source_meta(db, u['key'], cid, sid, meta)
        v.record(db, u['key'], u['name'], 'Updated source metadata', cid, f"{sid} tags={','.join(tags) or 'none'}")
    return dict(ok=True, **meta)


@app.get('/api/cases/{cid}/source/{sid}/{mode}')
def original(cid: str, sid: str, mode: Literal['verify', 'download'], u=Depends(session)):
    key = u['key']
    if mode == 'download' and u['role'] == 'viewer':
        raise HTTPException(403, 'Viewer cannot download originals')
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=(mode == 'download'))
        obj = load(db, key, cid)
        src = next((s for s in obj['sources'] if s['id'] == sid), None)
        if not src:
            raise HTTPException(404, 'No such source')
        ok, actual, data = _verify_one(
            db, key, cid, src, u['name'],
            action_override='Original exported' if mode == 'download' else None,
        )
    if mode == 'verify':
        return dict(ok=ok, sha256=actual)
    if not ok:
        raise HTTPException(409, 'Integrity check failed')
    return Response(data, media_type='application/octet-stream', headers={'Content-Disposition': f'attachment; filename="{sid}.bin"'})


@app.get('/api/cases/{cid}/compare')
def compare_sources(cid: str, left: str, right: str, u=Depends(session)):
    with v.connect(DB) as db:
        _require_access(db, cid, u, need_write=False)
        obj = load(db, u['key'], cid)
    s_left = next((s for s in obj['sources'] if s['id'] == left), None)
    s_right = next((s for s in obj['sources'] if s['id'] == right), None)
    if not s_left or not s_right:
        raise HTTPException(404, 'Select two valid evidence files')

    def summarize_src(sid: str):
        ev = [e for e in obj['events'] if e['source'] == sid]
        ips = {e['ip'] for e in ev if e['ip']}
        users = {e['user'] for e in ev if e['user']}
        flagged = sum(1 for e in ev if e.get('risk', 0) > 0)
        span = [ev[0]['time'], ev[-1]['time']] if ev else None
        return ev, ips, users, flagged, span

    l_ev, l_ips, l_users, l_flag, l_span = summarize_src(left)
    r_ev, r_ips, r_users, r_flag, r_span = summarize_src(right)
    shared_ips = sorted(l_ips & r_ips)
    shared_users = sorted(l_users & r_users)
    overlap = None
    if l_span and r_span:
        lo, hi = max(l_span[0], r_span[0]), min(l_span[1], r_span[1])
        if lo <= hi:
            overlap = [lo, hi]
    return dict(
        left=dict(id=left, name=s_left['name'], format=s_left['format'], events=len(l_ev), flagged=l_flag, unique_ips=len(l_ips), unique_users=len(l_users), sha256=s_left['sha256'], span=l_span),
        right=dict(id=right, name=s_right['name'], format=s_right['format'], events=len(r_ev), flagged=r_flag, unique_ips=len(r_ips), unique_users=len(r_users), sha256=s_right['sha256'], span=r_span),
        shared_ips=shared_ips[:30],
        shared_ip_count=len(shared_ips),
        shared_users=shared_users[:30],
        shared_user_count=len(shared_users),
        time_overlap=overlap,
    )


@app.get('/api/cases/{cid}/manifest')
def export_manifest(cid: str, u=Depends(writer)):
    """Verify every source before generating an integrity export manifest."""
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=True)
        obj = load(db, u['key'], cid)
        meta_map = v.load_source_meta_map(db, u['key'], cid)
        items = []
        all_ok = True
        for src in obj['sources']:
            ok, actual, _ = _verify_one(db, u['key'], cid, src, u['name'])
            all_ok &= ok
            sm = meta_map.get(src['id'], {})
            items.append(dict(
                id=src['id'],
                name=src['name'],
                format=src['format'],
                size=src['size'],
                accepted=src['count'],
                rejected=src['rejected'],
                expected_sha256=src['sha256'],
                verified_sha256=actual,
                integrity_ok=ok,
                acquired_at=src.get('acquired_at', obj['created']),
                provenance=sm.get('provenance', src.get('provenance', '')),
                tags=sm.get('tags', []),
            ))
        hist = v.history(db, u['key'], cid)
        v.record(db, u['key'], u['name'], 'Manifest exported', cid, f"all_ok={all_ok} files={len(items)}")
        generated = v.utc()
    payload = dict(
        manifest_version='1.0',
        case_id=cid,
        case_name=obj['name'],
        status=obj['status'],
        generated_at=generated,
        generated_by=u['name'],
        all_integrity_ok=all_ok,
        ledger_valid=hist['valid'],
        ledger_head=hist['head'],
        sources=items,
        limitations='Local SHA-256 verification and hash-linked ledger check consistency with imported bytes; no external timestamp authority or legal admissibility certification is provided.',
    )
    return Response(
        json.dumps(payload, indent=2, ensure_ascii=False).encode('utf-8'),
        media_type='application/json',
        headers={'Content-Disposition': f'attachment; filename="TraceLens-{cid}-manifest.json"'},
    )


@app.get('/api/cases/{cid}/report/{fmt}')
def report(cid: str, fmt: Literal['json', 'csv', 'pdf'], u=Depends(writer)):
    with v.connect(DB, True) as db:
        _require_access(db, cid, u, need_write=True)
        v.record(db, u['key'], u['name'], 'Report generated', cid, fmt.upper())
        obj = complete(db, u['key'], cid)
        result = export(obj, fmt, u['name'], v.utc())
    return Response(
        result,
        media_type={'csv': 'text/csv', 'json': 'application/json', 'pdf': 'application/pdf'}[fmt],
        headers={'Content-Disposition': f'attachment; filename="TraceLens-{cid}.{fmt}"'},
    )


app.mount('/', StaticFiles(directory=ROOT / 'ui' / 'out', html=True, check_dir=False), name='workbench')
