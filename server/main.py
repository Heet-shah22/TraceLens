import base64
import binascii
import os
import re
import secrets
import threading
import time
from collections import deque
from pathlib import Path
from typing import Literal
from cryptography.exceptions import InvalidTag
from fastapi import FastAPI, HTTPException, Request, Response, Depends
from fastapi.responses import JSONResponse
from fastapi.exceptions import RequestValidationError
from fastapi.staticfiles import StaticFiles
from fastapi.middleware.gzip import GZipMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, SecretStr
from . import vault as v
from .demo import samples
from .detect import analyze, summarize, RULES
from .ingest import parse,MAX_EVENTS,MAX_BYTES
from .reports import export

ROOT = Path(__file__).resolve().parents[1]
DB = Path(os.environ.get('TRACELENS_HOME',Path.home()/'.tracelens'))/'vault.sqlite3'
v.init(DB)
app = FastAPI(max_body_size=24*1024*1024,docs_url=None,redoc_url=None,openapi_url=None)
app.add_middleware(TrustedHostMiddleware,allowed_hosts=['localhost','127.0.0.1'])
app.add_middleware(GZipMiddleware,minimum_size=1024)
sessions = {}
failed = deque()
auth_lock = threading.Lock()
compute = threading.BoundedSemaphore(2)
TTL = 8*3600


@app.middleware('http')
async def policy(req:Request, call_next):
    if req.url.path.startswith('/api/'):
        if req.headers.get('x-tracelens')!='local' or req.headers.get('sec-fetch-site','same-origin')!='same-origin':
            return JSONResponse({'detail':'Use the local application'},403)
        if req.method!='GET':
            length = req.headers.get('content-length','')
            if not length.isdigit() or int(length)>24*1024*1024 or 'transfer-encoding' in req.headers:
                return JSONResponse({'detail':'Request too large or missing length'},413)
    res = await call_next(req)
    res.headers['Cache-Control']='no-store'
    res.headers['X-Content-Type-Options']='nosniff'
    res.headers['Referrer-Policy']='no-referrer'
    res.headers['Content-Security-Policy']="default-src 'self'; connect-src 'self'; img-src 'self' data:; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    return res


@app.exception_handler(RequestValidationError)
async def invalid_request(req,exc):
    errors=exc.errors()
    field=str(errors[0]['loc'][-1]) if errors and errors[0].get('loc') else 'input'
    return JSONResponse({'detail':f'Invalid {field}. Check format and length.'},422)


@app.exception_handler(InvalidTag)
async def integrity_error(req,exc):
    return JSONResponse({'detail':'Encrypted data failed authentication. Restore a trusted backup.'},409)


@app.exception_handler(ValueError)
async def input_error(req,exc):
    return JSONResponse({'detail':str(exc)[:260]},422)


class Credentials(BaseModel):
    name:str=Field(pattern=r'^[A-Za-z0-9_.-]{3,40}$')
    password:SecretStr=Field(min_length=12,max_length=200)

class Member(Credentials):
    role:Literal['viewer','analyst','admin']

class Upload(BaseModel):
    name:str=Field(min_length=1,max_length=150)
    data:str

class Batch(BaseModel):
    name:str=Field(default='',max_length=90)
    files:list[Upload]=Field(default_factory=list,max_length=16)
    offset:int=Field(default=0,ge=-720,le=840)
    year:int=Field(default=2026,ge=1970,le=2100)
    authorized:bool=False
    demo:bool=False

class Change(BaseModel):
    op:Literal['bookmark','note','review','close','reopen']
    event:str=Field(default='',max_length=32)
    text:str=Field(default='',max_length=2000)


def session(req:Request):
    token = req.cookies.get('tl','')
    with auth_lock:
        for k in list(sessions):
            if sessions[k]['expires']<=time.monotonic():
                del sessions[k]
        current = sessions.get(token)
    if not current:
        raise HTTPException(401,'Sign in again')
    with v.connect(DB) as db:
        user = db.execute('SELECT enabled FROM users WHERE name=?',(current['name'],)).fetchone()
        if not user or not user[0]:
            raise HTTPException(401,'Account disabled')
    return current


def writer(user=Depends(session)):
    if user['role']=='viewer':
        raise HTTPException(403,'An analyst or administrator is required')
    return user


def admin(user=Depends(session)):
    if user['role']!='admin':
        raise HTTPException(403,'Administrator access required')
    return user


def profile(u):
    return dict(name=u['name'],role=u['role'])


@app.get('/api/me')
def me(req:Request):
    with v.connect(DB) as db:
        setup=not db.execute('SELECT 1 FROM users LIMIT 1').fetchone()
    try:
        return dict(setup=setup,user=profile(session(req)))
    except HTTPException:
        return dict(setup=setup,user=None)


@app.post('/api/auth/{mode}')
def authenticate(mode:Literal['setup','login'],body:Credentials,res:Response):
    name,password=body.name.lower(),body.password.get_secret_value()
    with auth_lock,v.connect(DB,True) as db:
        now=time.monotonic()
        while failed and failed[0]<now-60:
            failed.popleft()
        if len(failed)>=6:
            raise HTTPException(429,'Too many attempts. Wait one minute.')
        if mode=='setup':
            if db.execute('SELECT 1 FROM users LIMIT 1').fetchone():
                raise HTTPException(409,'Already configured')
            key=os.urandom(32)
            role='admin'
            v.enroll(db,key,name,password,role)
        else:
            row=db.execute('SELECT * FROM users WHERE name=?',(name,)).fetchone()
            wrapping=v.derive(password,row['salt'] if row else os.urandom(16))
            try:
                if not row or not row['enabled']:
                    raise InvalidTag
                role=row['role']
                key=v.unseal(wrapping,f'{name}|{role}',row['wrapped'])
            except InvalidTag:
                failed.append(now)
                raise HTTPException(401,'Invalid credentials') from None
        v.record(db,key,name,'Workspace created' if mode=='setup' else 'Signed in')
        token=secrets.token_urlsafe(32)
        sessions[token]=dict(name=name,key=key,role=role,expires=now+TTL)
        res.set_cookie('tl',token,httponly=True,samesite='strict',max_age=TTL,path='/api')
        return profile(sessions[token])


@app.post('/api/logout')
def logout(req:Request,res:Response,u=Depends(session)):
    with auth_lock,v.connect(DB,True) as db:
        sessions.pop(req.cookies.get('tl',''),None)
        v.record(db,u['key'],u['name'],'Signed out')
    res.delete_cookie('tl',path='/api')
    return {'ok':True}


@app.get('/api/admin')
def members(u=Depends(admin)):
    with v.connect(DB) as db:
        return dict(users=[dict(r) for r in db.execute('SELECT name,role,enabled FROM users')],
                    ledger=v.history(db,u['key']))


@app.post('/api/admin')
def add_member(body:Member,u=Depends(admin)):
    name=body.name.lower()
    with v.connect(DB,True) as db:
        if db.execute('SELECT 1 FROM users WHERE name=?',(name,)).fetchone():
            raise HTTPException(409,'Username already exists')
        v.enroll(db,u['key'],name,body.password.get_secret_value(),body.role)
        v.record(db,u['key'],u['name'],'Added account',detail=f'{name} ({body.role})')
    return {'ok':True}


@app.post('/api/admin/{name}/toggle')
def toggle(name:str,u=Depends(admin)):
    if name==u['name']:
        raise HTTPException(409,'Cannot disable yourself')
    with auth_lock,v.connect(DB,True) as db:
        if not db.execute('UPDATE users SET enabled=1-enabled WHERE name=?',(name,)).rowcount:
            raise HTTPException(404,'Unknown user')
        for k in list(sessions):
            if sessions[k]['name']==name:
                del sessions[k]
        v.record(db,u['key'],u['name'],'Changed account access',detail=name)
    return {'ok':True}


def load(db,key,cid):
    row=db.execute('SELECT * FROM cases WHERE id=?',(cid,)).fetchone()
    if not row:
        raise HTTPException(404,'Case not found')
    return dict(v.unpack(key,'case:'+cid,row['snapshot']),closed=bool(row['closed']))


def complete(db,key,cid):
    obj=load(db,key,cid)
    obj.update(notes=[],reviews={},bookmarks=[],history=v.history(db,key,cid),catalog=RULES)
    for r in db.execute('SELECT * FROM reviews WHERE case_id=?',(cid,)):
        eid=r['event_id']
        state=v.unpack(key,f'{cid}|{eid}',r['payload'])
        if state.get('saved'):
            obj['bookmarks'].append(eid)
        if state.get('review'):
            obj['reviews'][eid]=state['review']
    for r in db.execute('SELECT * FROM notes WHERE case_id=? ORDER BY rowid DESC',(cid,)):
        obj['notes'].append(v.unpack(key,cid+'|'+r['id'],r['payload']))
    obj['summary']=summarize(obj['events'],obj['reviews'])
    return obj


@app.get('/api/cases')
def list_cases(u=Depends(session)):
    with v.connect(DB) as db:
        return [dict(id=r['id'],created=r['created'],closed=bool(r['closed']),
                     **v.unpack(u['key'],'label:'+r['id'],r['label']))
                for r in db.execute('SELECT id,label,created,closed FROM cases ORDER BY rowid DESC')]


def ingest(body,u):
    if body.demo:
        files=samples()
        body.offset,body.year=0,2026
    else:
        if not body.authorized or not body.files:
            raise ValueError('Confirm authorization and select files')
        try:
            files=[(f.name,base64.b64decode(f.data,validate=True)) for f in body.files]
        except binascii.Error:
            raise ValueError('Invalid file encoding') from None
    if sum(len(b) for _,b in files)>MAX_BYTES:
        raise HTTPException(413,'Maximum batch size is 16 MiB')
    cid=secrets.token_hex(6)
    key=u['key']
    events,sources,originals=[],[],[]
    for i,(name,raw) in enumerate(files,1):
        if re.search(r'[/\\\x00-\x1f]',name):
            raise ValueError('Use a plain filename')
        sha=v.digest(raw)
        if any(s['sha256']==sha for s in sources):
            raise ValueError(f'Duplicate evidence in batch: {name}')
        sid=f'F{i:02}'
        batch,meta=parse(name,raw,sid,body.offset,body.year,MAX_EVENTS-len(events))
        events.extend(batch)
        sources.append(dict(id=sid,name=name,sha256=sha,size=len(raw),**meta))
        originals.append((cid+sid,cid,v.seal(key,cid+sid,raw)))
    model=analyze(events)
    created=v.utc()
    label=dict(name=body.name.strip() or ('Northstar • Identity review' if body.demo else files[0][0]),
               count=len(events),demo=body.demo)
    obj=dict(id=cid,created=created,sources=sources,events=events,model=model,
             year=body.year,offset=body.offset,**label)
    with v.connect(DB,True) as db:
        db.execute('INSERT INTO cases(id,label,created,snapshot) VALUES (?,?,?,?)',
                   (cid,v.pack(key,'label:'+cid,label),created,v.pack(key,'case:'+cid,obj)))
        db.executemany('INSERT INTO sources VALUES(?,?,?)',originals)
        for src in sources:
            v.record(db,key,u['name'],'Evidence imported',cid,f"{src['id']} {src['name']} SHA-256 {src['sha256']}")
        v.record(db,key,u['name'],'Analysis complete',cid,f'{len(events)} records')
    return {'id':cid}


@app.post('/api/cases')
def create(body:Batch,u=Depends(writer)):
    with compute:
        return ingest(body,u)


@app.get('/api/cases/{cid}')
def get(cid:str,u=Depends(session)):
    with v.connect(DB) as db:
        return complete(db,u['key'],cid)


@app.post('/api/cases/{cid}')
def change(cid:str,body:Change,u=Depends(writer)):
    key,actor=u['key'],u['name']
    op,eid,text=body.op,body.event,body.text.strip()
    with v.connect(DB,True) as db:
        obj=load(db,key,cid)
        if obj['closed'] and op!='reopen':
            raise HTTPException(409,'Reopen the case before editing')
        target=next((e for e in obj['events'] if e['id']==eid),None)
        if not target and (eid or op in ('review','bookmark')):
            raise ValueError('Unknown event')
        detail=eid
        if op in ('close','reopen'):
            db.execute('UPDATE cases SET closed=? WHERE id=?',(int(op=='close'),cid))
        elif op=='note':
            if not text:
                raise ValueError('Note is empty')
            nid=secrets.token_hex(12)
            note=dict(text=text,time=v.utc(),actor=actor,event=eid)
            db.execute('INSERT INTO notes VALUES (?,?,?)',(nid,cid,v.pack(key,cid+'|'+nid,note)))
            detail=f'{eid} {v.digest(text.encode())}'
        else:
            old=db.execute('SELECT payload FROM reviews WHERE case_id=? AND event_id=?',(cid,eid)).fetchone()
            tag=f'{cid}|{eid}'
            state=v.unpack(key,tag,old[0]) if old else {}
            if op=='bookmark':
                state['saved']=not state.get('saved',False)
                detail+= ' saved' if state['saved'] else ' removed'
            else:
                if not target['risk'] or text not in ('Open','Benign','Confirmed'):
                    raise ValueError('Invalid disposition')
                state['review']=text if text!='Open' else ''
                detail+=' '+text
            db.execute('INSERT OR REPLACE INTO reviews VALUES (?,?,?)',(cid,eid,v.pack(key,tag,state)))
        v.record(db,key,actor,op.capitalize(),cid,detail)
    return {'ok':True}


@app.get('/api/cases/{cid}/source/{sid}/{mode}')
def original(cid:str,sid:str,mode:Literal['verify','download'],u=Depends(session)):
    key=u['key']
    if mode=='download' and u['role']=='viewer':
        raise HTTPException(403,'Viewer cannot download originals')
    with v.connect(DB,True) as db:
        obj=load(db,key,cid)
        src=next((s for s in obj['sources'] if s['id']==sid),None)
        if not src:
            raise HTTPException(404,'No such source')
        row=db.execute('SELECT original FROM sources WHERE id=? AND case_id=?',(cid+sid,cid)).fetchone()
        try:
            data=v.unseal(key,cid+sid,row[0]) if row else None
        except InvalidTag:
            data=None
        actual=v.digest(data) if data is not None else None
        ok=actual==src['sha256']
        action=('Verified' if mode=='verify' else 'Original exported') if ok else 'Integrity failure'
        v.record(db,key,u['name'],action,cid,sid+' '+(actual or 'Missing or damaged'))
    if mode=='verify':
        return dict(ok=ok,sha256=actual)
    if not ok:
        raise HTTPException(409,'Integrity check failed')
    return Response(data,media_type='application/octet-stream',headers={'Content-Disposition':f'attachment; filename="{sid}.bin"'})


@app.get('/api/cases/{cid}/report/{fmt}')
def report(cid:str,fmt:Literal['json','csv','pdf'],u=Depends(writer)):
    with v.connect(DB,True) as db:
        if not db.execute('SELECT 1 FROM cases WHERE id=?',(cid,)).fetchone():
            raise HTTPException(404,'Case not found')
        v.record(db,u['key'],u['name'],'Report generated',cid,fmt.upper())
        obj=complete(db,u['key'],cid)
        result=export(obj,fmt,u['name'],v.utc())
    return Response(result,media_type={'csv':'text/csv','json':'application/json','pdf':'application/pdf'}[fmt],
                    headers={'Content-Disposition':f'attachment; filename="TraceLens-{cid}.{fmt}"'})


app.mount('/',StaticFiles(directory=ROOT/'ui'/'out',html=True,check_dir=False),name='workbench')
