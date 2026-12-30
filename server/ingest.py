"""Strict, offline parsers. Never infer a missing clock from the wall time."""
import csv
import io
import json
import re
from datetime import datetime, timezone, timedelta
from ipaddress import ip_address

MAX_EVENTS = 50_000
MAX_BYTES = 16 * 1024 * 1024
APACHE = re.compile(r'^(\S+) \S+ (\S+) \[([^\]]+)\] "([^"]*)" (\d{3})\b')
SSH = re.compile(r'^(\w{3}\s+\d{1,2} \d\d:\d\d:\d\d|\S+) (.*?)sshd(?:-session)?(?:\[\d+\])?: (.*)$')
LOGIN = re.compile(r'(Failed|Accepted) \S+ for (?:invalid user )?(\S+) from (\S+)', re.I)
MONTHS = 'Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec'.split()


def timestamp(value, offset, year):
    s = str(value).strip()
    if re.fullmatch(r'\d{10}(?:\.\d+)?|\d{13}', s):
        t = datetime.fromtimestamp(float(s) / (1000 if len(s)==13 and '.' not in s else 1), timezone.utc)
    elif re.match(r'^[A-Za-z]{3}\s', s):
        if not year:
            raise ValueError('SSH logs need a reference year')
        m, d, clock = s.split()
        t = datetime.fromisoformat(f'{year:04}-{MONTHS.index(m)+1:02}-{int(d):02}T{clock}')
    elif re.match(r'^\d{1,2}/\w{3}/', s):
        d, m, rest = s.split('/', 2)
        t = datetime.strptime(f'{d}/{MONTHS.index(m)+1}/{rest}', '%d/%m/%Y:%H:%M:%S %z')
    else:
        t = datetime.fromisoformat(s)
    if t.tzinfo is None:
        t = t.replace(tzinfo=timezone(timedelta(minutes=offset)))
    return t.astimezone(timezone.utc).isoformat(timespec='microseconds').replace('+00:00','Z')


def line_record(line):
    if line.startswith('{'):
        return json.loads(line), 'JSONL'
    m = APACHE.search(line)
    if m:
        ip, user, ts, request, status = m.groups()
        return dict(timestamp=ts, ip=ip, user=user, action='http', status=status,
                    message=f'{request} · HTTP {status}'), 'Apache'
    m = SSH.search(line)
    if m:
        ts, host, message = m.groups()
        login = LOGIN.search(message)
        if login:
            status, user, ip = login.groups()
            return dict(timestamp=ts, ip=ip, user=user, action='login', status=status,
                        message=message), 'SSH'
        return dict(timestamp=ts, action='ssh', message=message), 'SSH'
    raise ValueError('unrecognized record')


def normalize(row, offset, year):
    if not isinstance(row,dict) or None in row:
        raise ValueError('invalid columns')
    row = {str(k).lower().strip():v for k,v in row.items()}

    def val(*keys, default=''):
        for key in keys:
            if key in row and row[key] is not None:
                value = str(row[key]).strip()
                if value and value != '-':
                    return value
        return default

    ts = timestamp(val('timestamp','@timestamp','time','datetime','date','ts'),offset,year)
    ip = val('ip','source_ip','src_ip','remote_addr','client_ip','ip_address','source','src')
    ip = ip_address(ip).compressed if ip else ''
    user = val('user','username','account','principal','user_name')
    action = re.sub(r'[\s.-]+','_',val('action','event','event_type','type','activity').lower())
    status = val('status','outcome','result','status_code').lower()
    msg = val('message','description','details','request','path')
    if len(user)>128 or len(action)>100 or len(status)>100 or not (action or msg or status):
        raise ValueError('invalid event fields')
    if action in ('login_failed','failed_login','login_failure','authentication_failure'):
        action,status = 'login','failed'
    if action in ('login_success','successful_login','success_login','login_succeeded','authentication_success'):
        action,status = 'login','success'
    auth = action in ('login','logon','sign_in','signin','authentication','ssh_login','auth')
    if auth and status in ('failed','fail','failure','denied','invalid','401','403','error','rejected'):
        kind = 'failure'
    elif auth and status in ('success','successful','succeeded','accepted','ok','allowed','200'):
        kind = 'success'
    elif status in ('401','403','forbidden','denied','unauthorized','blocked') or action in ('unauthorized','access_denied','unauthorized_access'):
        kind = 'denied'
    elif action in ('privilege_change','privilege_escalation','role_change','grant_admin','add_admin','role_grant','sudo','grant_privilege') and status not in ('failed','failure','error'):
        kind = 'privilege'
    elif action in ('create_user','delete_user','user_created','user_deleted','user_create','account_created','account_disabled','password_reset','account_locked','mfa_disabled','disable_mfa'):
        kind = 'account'
    else:
        kind = 'other'
    description = msg or ' '.join([action.replace('_',' '),status]).strip()
    return dict(time=ts,ip=ip,user=user,kind=kind,action=action,status=status,message=description[:500])


def parse(name, data, source, offset=0, year=None, capacity=MAX_EVENTS):
    try:
        text = data.decode('utf-8-sig').strip('\ufeff')
    except UnicodeError:
        raise ValueError(f'{name} requires UTF-8 text') from None
    if '\x00' in text or not text.strip():
        raise ValueError(f'{name} is empty or binary')
    events, errors, formats = [], [], set()
    rejected = 0

    def add(i, row, fmt):
        nonlocal rejected
        if len(events)>=capacity:
            raise ValueError(f'Case exceeds {MAX_EVENTS:,} events')
        try:
            if fmt=='line':
                row,fmt = line_record(row)
            e = normalize(row,offset,year)
        except (ValueError, OverflowError, OSError, TypeError, RecursionError):
            rejected += 1
            if len(errors)<8:
                errors.append(i)
            return
        formats.add(fmt)
        events.append(dict(e,id=f'{source}:{i}',source=source,record=i))

    clean = text.lstrip()
    suffix = name.lower().rsplit('.',1)[-1]
    try:
        if suffix=='csv' or (not clean.startswith(('[','{')) and ',' in clean.split('\n',1)[0] and not SSH.match(clean.split('\n',1)[0]) and not APACHE.match(clean.split('\n',1)[0])):
            reader = csv.DictReader(io.StringIO(text,newline=''),strict=True)
            keys = [k.strip().lower() for k in reader.fieldnames or []]
            if len(keys)!=len(set(keys)):
                raise ValueError('Duplicate CSV columns')
            for i,row in enumerate(reader,1):
                add(i,row,'CSV')
        elif clean.startswith('[') or (clean.startswith('{') and suffix not in ('jsonl','ndjson')):
            try:
                rows = json.loads(text)
            except json.JSONDecodeError:
                for i,line in enumerate(text.splitlines(),1):
                    if line.strip():
                        add(i,line.strip(),'line')
            else:
                if isinstance(rows,dict):
                    rows = rows.get('events', [rows])
                if not isinstance(rows,list):
                    raise ValueError('Invalid events collection')
                for i,row in enumerate(rows,1):
                    add(i,row,'JSON')
        else:
            for i,line in enumerate(text.splitlines(),1):
                if line.strip():
                    add(i,line.strip(),'line')
    except (csv.Error,RecursionError):
        raise ValueError(f'Malformed input in {name}') from None
    if not events:
        raise ValueError(f'No usable records in {name}. Check timestamps, reference year, IP addresses and format.')
    return events,dict(format=' + '.join(sorted(formats)),count=len(events),rejected=rejected,errors=errors)
