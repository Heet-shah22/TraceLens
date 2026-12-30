"""Transparent correlation rules, custom defensive matchers, incident clustering, and ML scoring."""
from __future__ import annotations

from collections import Counter, defaultdict, deque
from datetime import datetime, timedelta, timezone
import math
from typing import Any

import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer

from . import ml as ml_engine

CORE_RULES: dict[str, tuple[str, int, str]] = {
    'R1': ('Repeated login failures', 55, 'Review rate limits and confirm whether the user was retrying.'),
    'R2': ('Success after failed logins', 90, 'Confirm the sign-in with the account owner and review active sessions.'),
    'R3': ('Access denied', 22, 'Check the requested resource and expected permissions.'),
    'R4': ('Sensitive account action', 45, 'Compare the account action with an approved change request.'),
    'R5': ('Privilege change', 75, 'Verify the grant with the system owner and review subsequent activity.'),
    'R6': ('Multiple accounts targeted', 72, 'Check shared gateways and review authentication across affected users.'),
}

EXTENDED_RULES: dict[str, tuple[str, int, str]] = {
    'R7': ('Off-hours authentication', 38, 'Verify the login against authorized shift schedules or remote work records.'),
    'R8': ('Multiple source IPs for account', 62, 'Confirm whether the user changed networks/VPNs or shares credentials.'),
    'R9': ('Repeated access-denied events', 58, 'Review blocked paths, permissions, and source IP authorization.'),
    'R10': ('Unusual request burst', 42, 'Check whether automated tooling, retries, or abusive polling caused the spike.'),
    'R11': ('Abnormal authentication velocity', 52, 'Verify account activity rate and consider MFA/rate-limiting review.'),
    'R12': ('Account creation or MFA change', 68, 'Confirm change approval ticket, initiator identity, and MFA enrollment state.'),
}

RULES: dict[str, tuple[str, int, str]] = {
    **CORE_RULES,
    **EXTENDED_RULES,
    'ML': ('Behavioral outlier', 30, 'Compare this activity with an independent baseline before escalating.'),
}

# Contextual MITRE ATT&CK references (defensive context only; never attribution).
MITRE: dict[str, dict[str, str] | None] = {
    'R1': dict(id='T1110.001', tactic='Credential Access', name='Brute Force: Password Guessing', note='Contextual only; benign retries can match.'),
    'R2': dict(id='T1078', tactic='Initial Access', name='Valid Accounts', note='Contextual only; confirm session with account owner.'),
    'R3': None,
    'R4': dict(id='T1098', tactic='Persistence', name='Account Manipulation', note='Contextual only; compare with change requests.'),
    'R5': dict(id='T1548', tactic='Privilege Escalation', name='Abuse Elevation Control Mechanism', note='Contextual only; verify authorized role grant.'),
    'R6': dict(id='T1110.003', tactic='Credential Access', name='Brute Force: Password Spraying', note='Contextual only; check shared NAT gateways.'),
    'R7': dict(id='T1078', tactic='Defense Evasion', name='Valid Accounts (Off-Hours)', note='Contextual only; verify user timezone and shift.'),
    'R8': dict(id='T1078', tactic='Initial Access', name='Valid Accounts (Multi-Source)', note='Contextual only; VPN or roaming can change IP.'),
    'R9': None,
    'R10': None,
    'R11': dict(id='T1110', tactic='Credential Access', name='Brute Force (Velocity)', note='Contextual only; automated retries can trigger.'),
    'R12': dict(id='T1136 / T1556.006', tactic='Persistence / Defense Evasion', name='Create Account / Modify Auth (MFA)', note='Contextual only; verify approved IAM ticket.'),
    'ML': None,
}

FEATURES = ml_engine.FEATURES_V1
LEVELS = ['Critical', 'High', 'Medium', 'Low']

HIGH_IMPACT_ACCOUNT_ACTIONS = {
    'create_user', 'user_created', 'user_create', 'account_created',
    'mfa_disabled', 'disable_mfa', 'delete_user', 'user_deleted',
}

CUSTOM_FIELDS = {'action', 'status', 'kind', 'message', 'user', 'ip'}
CUSTOM_OPS = {'equals', 'contains', 'starts_with', 'ends_with'}

DEFAULT_CONFIG: dict[str, Any] = {
    'extended_rules': False,
    'deduplicate': False,
    'r1_count': 5,
    'r1_window': 300,
    'r2_count': 3,
    'r2_window': 600,
    'r6_accounts': 4,
    'r6_window': 300,
    'r7_start_hour': 0,
    'r7_end_hour': 5,
    'r7_tz_offset': 0,
    'r7_workdays_only': False,
    'r8_ips': 3,
    'r8_window': 600,
    'r9_count': 5,
    'r9_window': 300,
    'r10_count': 20,
    'r10_window': 60,
    'r11_count': 8,
    'r11_window': 120,
    'ml_mode': 'iforest_v1',
    'ml_floor': 0.57,
    'ml_quantile': 0.985,
    'iforest_trees': 96,
    'iforest_seed': 42,
    'custom_rules': [],
}


def severity(s: int) -> str:
    return 'Critical' if s >= 85 else 'High' if s >= 65 else 'Medium' if s >= 40 else 'Low' if s else 'Normal'


def normalize_config(raw: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and clamp detection settings, falling back to safe defaults."""
    cfg = dict(DEFAULT_CONFIG)
    if not raw:
        return cfg

    def clamp_int(key: str, lo: int, hi: int) -> None:
        if key in raw and raw[key] is not None:
            cfg[key] = max(lo, min(hi, int(raw[key])))

    def clamp_float(key: str, lo: float, hi: float) -> None:
        if key in raw and raw[key] is not None:
            cfg[key] = max(lo, min(hi, float(raw[key])))

    cfg['extended_rules'] = bool(raw.get('extended_rules', False))
    cfg['deduplicate'] = bool(raw.get('deduplicate', False))
    cfg['r7_workdays_only'] = bool(raw.get('r7_workdays_only', False))
    clamp_int('r1_count', 2, 100)
    clamp_int('r1_window', 30, 3600)
    clamp_int('r2_count', 1, 50)
    clamp_int('r2_window', 30, 7200)
    clamp_int('r6_accounts', 2, 100)
    clamp_int('r6_window', 30, 3600)
    clamp_int('r7_start_hour', 0, 23)
    clamp_int('r7_end_hour', 0, 23)
    clamp_int('r7_tz_offset', -720, 840)
    clamp_int('r8_ips', 2, 50)
    clamp_int('r8_window', 30, 7200)
    clamp_int('r9_count', 2, 100)
    clamp_int('r9_window', 30, 3600)
    clamp_int('r10_count', 5, 500)
    clamp_int('r10_window', 10, 600)
    clamp_int('r11_count', 3, 200)
    clamp_int('r11_window', 15, 3600)
    clamp_int('iforest_trees', 16, 256)
    clamp_int('iforest_seed', 0, 999999)
    clamp_float('ml_floor', 0.0, 1.0)
    clamp_float('ml_quantile', 0.5, 0.999)
    mode = str(raw.get('ml_mode', 'iforest_v1'))
    cfg['ml_mode'] = mode if mode in ('iforest_v1', 'iforest_v2', 'robust_zscore', 'off') else 'iforest_v1'

    custom = []
    for i, item in enumerate((raw.get('custom_rules') or [])[:16], 1):
        if not isinstance(item, dict):
            continue
        field = str(item.get('field', 'message')).lower().strip()
        op = str(item.get('operator', 'contains')).lower().strip()
        val = str(item.get('value', '')).strip()[:120]
        name = str(item.get('name', f'Custom rule {i}')).strip()[:64]
        if field not in CUSTOM_FIELDS or op not in CUSTOM_OPS or not val or not name:
            continue
        rid = str(item.get('id') or f'C{i}').strip()[:14]
        if not rid.startswith('C'):
            rid = f'C{i}'
        custom.append(dict(
            id=rid,
            name=name,
            field=field,
            operator=op,
            value=val,
            risk=max(1, min(100, int(item.get('risk', 45)))),
            recommendation=str(item.get('recommendation', 'Review event against local security policy.')).strip()[:200],
            enabled=bool(item.get('enabled', True)),
        ))
    cfg['custom_rules'] = custom
    return cfg


def build_catalog(cfg: dict[str, Any] | None = None) -> dict[str, list[Any] | tuple[str, int, str]]:
    cat: dict[str, Any] = dict(RULES)
    for cr in (cfg or {}).get('custom_rules', []):
        cat[cr['id']] = (cr['name'], cr['risk'], cr['recommendation'])
    return cat


def _in_hour_window(hour: int, start: int, end: int) -> bool:
    if start == end:
        return False
    if start < end:
        return start <= hour < end
    return hour >= start or hour < end


def _match_custom(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    if not rule.get('enabled', True):
        return False
    hay = str(event.get(rule['field'], '')).lower()
    needle = rule['value'].lower()
    op = rule['operator']
    if op == 'equals':
        return hay == needle
    if op == 'contains':
        return needle in hay
    if op == 'starts_with':
        return hay.startswith(needle)
    if op == 'ends_with':
        return hay.endswith(needle)
    return False


def analyze(
    events: list[dict[str, Any]],
    config: dict[str, Any] | None = None,
    train_matrix: np.ndarray | None = None,
) -> dict[str, Any]:
    """Sort events in UTC, evaluate rules & custom matchers, and run ML anomaly scoring."""
    cfg = normalize_config(config)
    ext = cfg['extended_rules']
    dedup = cfg['deduplicate']
    active_custom = [r for r in cfg['custom_rules'] if r.get('enabled', True)]
    custom_scores = {r['id']: r['risk'] for r in active_custom}
    ml_mode = cfg['ml_mode']
    need_v2 = ml_mode in ('iforest_v2', 'robust_zscore')

    events.sort(key=lambda e: (e['time'], e['source'], e['record']))

    # Track exact normalized duplicate tuples cheaply without rewriting untouched keys.
    seen_sigs: dict[tuple[str, str, str, str, str, str], str] = {}
    duplicate_count = 0
    for e in events:
        sig = (e['time'], e['ip'], e['user'], e['action'], e['status'], e['message'])
        first_id = seen_sigs.get(sig)
        if first_id is not None:
            e['duplicate_of'] = first_id
            duplicate_count += 1
        else:
            seen_sigs[sig] = e['id']
            if 'duplicate_of' in e:
                del e['duplicate_of']

    if dedup and duplicate_count:
        active_events = [e for e in events if 'duplicate_of' not in e]
    else:
        active_events = events
    ip_counts = Counter(e['ip'] for e in active_events)
    users = Counter(e['user'] for e in active_events)
    pairs = Counter((e['ip'], e['user']) for e in active_events)
    kinds = Counter(e['kind'] for e in active_events)
    ip_actions: dict[str, set[str]] = defaultdict(set)
    ip_failures_total: Counter[str] = Counter()
    if need_v2:
        for e in active_events:
            eip = e['ip']
            if eip:
                ip_actions[eip].add(e['action'] or e['kind'])
                if e['kind'] == 'failure':
                    ip_failures_total[eip] += 1

    attempts: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)
    r6_attempts: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)
    r6_names: dict[str, Counter[str]] = defaultdict(Counter)
    matching: dict[tuple[str, str], deque[tuple[float, str]]] = defaultdict(deque)
    recent: dict[str, deque[float]] = defaultdict(deque)
    names: dict[str, Counter[str]] = defaultdict(Counter)

    # Extended rule sliding state
    user_ips: dict[str, deque[tuple[float, str, str]]] = defaultdict(deque)
    user_ip_counts: dict[str, Counter[str]] = defaultdict(Counter)
    denied_win: dict[str, deque[tuple[float, str]]] = defaultdict(deque)
    burst_win: dict[str, deque[float]] = defaultdict(deque)
    auth_vel_win: dict[str, deque[float]] = defaultdict(deque)
    last_ip_time: dict[str, float] = {}

    features_v1: list[list[float]] = []
    features_v2: list[list[float]] = []

    r1_n, r1_w = cfg['r1_count'], cfg['r1_window']
    r2_n, r2_w = cfg['r2_count'], cfg['r2_window']
    r6_n, r6_w = cfg['r6_accounts'], cfg['r6_window']
    r7_s, r7_e = cfg['r7_start_hour'], cfg['r7_end_hour']
    r7_tz = timezone(timedelta(minutes=cfg['r7_tz_offset']))
    r7_workdays_only = cfg['r7_workdays_only']
    r8_n, r8_w = cfg['r8_ips'], cfg['r8_window']
    r9_n, r9_w = cfg['r9_count'], cfg['r9_window']
    r10_n, r10_w = cfg['r10_count'], cfg['r10_window']
    r11_n, r11_w = cfg['r11_count'], cfg['r11_window']

    two_pi_24 = (2.0 * math.pi) / 24.0
    from_iso = datetime.fromisoformat
    msin = math.sin
    mcos = math.cos
    append_v1 = features_v1.append
    append_v2 = features_v2.append
    rule_base = {k: val[1] for k, val in RULES.items()}
    if custom_scores:
        rule_base.update(custom_scores)

    for e in events:
        if dedup and 'duplicate_of' in e:
            e['rules'] = []
            e['context'] = []
            e['failures'] = 0
            e['accounts'] = 0
            e['matching'] = 0
            e['ml'] = False
            e['anomaly'] = None
            e['signals'] = []
            e['feature_deltas'] = []
            e['risk'] = 0
            e['severity'] = 'Normal'
            continue

        ip = e['ip']
        user = e['user']
        kind = e['kind']
        t = from_iso(e['time'])
        now = t.timestamp()
        pair = (ip, user)
        failures, same, activity = attempts[ip], matching[pair], recent[ip]
        known = names[ip]
        while failures and failures[0][0] < now - r1_w:
            _, who, _ = failures.popleft()
            if who:
                known[who] -= 1
                if not known[who]:
                    del known[who]
        # Independent R6 sliding window so r6_window < / == / > r1_window all behave accurately.
        r6_win = r6_attempts[ip]
        r6_known = r6_names[ip]
        while r6_win and r6_win[0][0] < now - r6_w:
            _, old_who, _ = r6_win.popleft()
            if old_who:
                r6_known[old_who] -= 1
                if not r6_known[old_who]:
                    del r6_known[old_who]
        while same and same[0][0] < now - r2_w:
            same.popleft()
        while activity and activity[0] < now - 300:
            activity.popleft()
        activity.append(now)

        # Extended windows (needed when ext=True or v2 features enabled)
        multi_ip_n = 0
        burst_n = 0
        gap_sec = 0.0
        if ext or need_v2:
            if ip:
                prev_t = last_ip_time.get(ip)
                gap_sec = min(86400.0, max(0.0, now - prev_t)) if prev_t is not None else 0.0
                last_ip_time[ip] = now
                bw = burst_win[ip]
                while bw and bw[0] < now - r10_w:
                    bw.popleft()
                bw.append(now)
                burst_n = len(bw)
            if user and ip and kind in ('failure', 'success'):
                uw = user_ips[user]
                uc = user_ip_counts[user]
                while uw and uw[0][0] < now - r8_w:
                    _, old_ip, _ = uw.popleft()
                    uc[old_ip] -= 1
                    if not uc[old_ip]:
                        del uc[old_ip]
                uw.append((now, ip, e['id']))
                uc[ip] += 1
                multi_ip_n = len(uc)

        rules: list[str] = []
        context: list[str] = []
        if kind == 'failure' and ip:
            failures.append((now, user, e['id']))
            r6_win.append((now, user, e['id']))
            if user:
                same.append((now, e['id']))
                known[user] += 1
                r6_known[user] += 1
            if len(failures) >= r1_n:
                rules.append('R1')
                context.extend(failures[-j][2] for j in range(2, min(len(failures) + 1, 6)))
            if len(r6_known) >= r6_n:
                rules.append('R6')
                if 'R1' not in rules:
                    context.extend(row[2] for row in list(r6_win)[:-1])
        if kind == 'success' and ip and user:
            if len(same) >= r2_n:
                rules.append('R2')
                context.extend(x[1] for x in list(same)[-5:])
            same.clear()
        if kind in ('denied', 'account', 'privilege'):
            rules.append({'denied': 'R3', 'account': 'R4', 'privilege': 'R5'}[kind])

        # Extended defensive rules (R7–R12)
        if ext:
            if kind in ('failure', 'success'):
                local_t = t.astimezone(r7_tz)
                off_hour = _in_hour_window(local_t.hour, r7_s, r7_e)
                weekend = r7_workdays_only and local_t.weekday() >= 5
                if off_hour or weekend:
                    rules.append('R7')
            if kind in ('failure', 'success') and user and ip and multi_ip_n >= r8_n:
                rules.append('R8')
                ctx_ids = [rid for _, _, rid in user_ips[user] if rid != e['id']][-4:]
                context.extend(rid for rid in ctx_ids if rid not in context)
            if kind == 'denied' and ip:
                dw = denied_win[ip]
                while dw and dw[0][0] < now - r9_w:
                    dw.popleft()
                dw.append((now, e['id']))
                if len(dw) >= r9_n:
                    rules.append('R9')
                    context.extend(rid for _, rid in list(dw)[:-1][-4:] if rid not in context)
            if ip and burst_n >= r10_n:
                rules.append('R10')
            if kind in ('failure', 'success') and user:
                aw = auth_vel_win[user]
                while aw and aw[0] < now - r11_w:
                    aw.popleft()
                aw.append(now)
                if len(aw) >= r11_n:
                    rules.append('R11')
            if e['action'] in HIGH_IMPACT_ACCOUNT_ACTIONS and e['status'] not in ('failed', 'failure', 'error'):
                rules.append('R12')

        # Safe declarative custom defensive rules
        if active_custom:
            for cr in active_custom:
                if _match_custom(e, cr):
                    rules.append(cr['id'])

        angle = two_pi_24 * (t.hour + t.minute / 60.0)
        row_v1 = [
            ip_counts[ip] if ip else 0,
            users[user] if user else 0,
            pairs[pair] if ip and user else 0,
            kinds[kind],
            len(activity) if ip else 0,
            len(failures),
            len(known),
            msin(angle),
            mcos(angle),
        ]
        append_v1(row_v1)
        if need_v2:
            total_ip = ip_counts[ip] if ip else 0
            fail_ratio = (ip_failures_total[ip] / total_ip) if total_ip else 0.0
            append_v2(row_v1 + [
                fail_ratio,
                float(burst_n),
                gap_sec,
                float(len(ip_actions[ip])) if ip else 0.0,
                float(multi_ip_n),
            ])

        e['rules'] = rules
        e['context'] = context
        e['failures'] = len(failures)
        e['accounts'] = len(r6_known)
        e['matching'] = len(same) if kind != 'success' else len(context)
        e['ml'] = False
        e['anomaly'] = None
        e['signals'] = []
        e['feature_deltas'] = []

    model = ml_engine.fit_and_score(
        active_events,
        features_v1,
        features_v2 if need_v2 else None,
        cfg,
        train_matrix=train_matrix,
    )
    model['duplicate_count'] = duplicate_count
    model['deduplicated'] = dedup
    model['extended_rules'] = ext

    for e in active_events:
        erules = e['rules']
        if erules:
            if len(erules) == 1:
                risk = rule_base.get(erules[0], 0)
            else:
                best = 0
                for r in erules:
                    sc = rule_base.get(r, 0)
                    if sc > best:
                        best = sc
                risk = best + 10 * (len(erules) - 1)
            if e['ml']:
                risk += 10
            if risk > 100:
                risk = 100
        elif e['ml']:
            risk = 30
        else:
            e['risk'] = 0
            e['severity'] = 'Normal'
            continue
        e['risk'] = risk
        e['severity'] = 'Critical' if risk >= 85 else 'High' if risk >= 65 else 'Medium' if risk >= 40 else 'Low'

    return model


def _rule_score(rule_id: str, catalog: dict[str, Any] | None = None) -> int:
    if rule_id in RULES:
        return RULES[rule_id][1]
    if catalog and rule_id in catalog:
        return int(catalog[rule_id][1])
    return 0


def title(e: dict[str, Any], catalog: dict[str, Any] | None = None) -> str:
    if e['risk']:
        if e['rules']:
            best = max(e['rules'], key=lambda r: _rule_score(r, catalog))
            if best in RULES:
                return RULES[best][0]
            if catalog and best in catalog:
                return str(catalog[best][0])
        return RULES['ML'][0]
    return e['action'] or e['kind']


def correlate_incidents(events: list[dict[str, Any]], catalog: dict[str, Any] | None = None, window_sec: int = 1800) -> list[dict[str, Any]]:
    """Group flagged events into cross-file or multi-step incident clusters using Union-Find."""
    flagged = [e for e in events if e.get('risk', 0) > 0]
    if not flagged:
        return []
    n = len(flagged)
    parent = list(range(n))

    def find(i: int) -> int:
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(a: int, b: int) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[ra] = rb

    last_by_ip: dict[str, tuple[float, int]] = {}
    last_by_user: dict[str, tuple[float, int]] = {}
    for idx, e in enumerate(flagged):
        ts = datetime.fromisoformat(e['time']).timestamp()
        if e['ip']:
            prev = last_by_ip.get(e['ip'])
            if prev is not None and ts - prev[0] <= window_sec:
                union(prev[1], idx)
            last_by_ip[e['ip']] = (ts, idx)
        if e['user']:
            prev = last_by_user.get(e['user'])
            if prev is not None and ts - prev[0] <= window_sec and (e['ip'] and flagged[prev[1]]['ip'] == e['ip'] or 'R2' in e['rules'] or 'R5' in e['rules'] or 'R8' in e['rules']):
                union(prev[1], idx)
            last_by_user[e['user']] = (ts, idx)

    groups: dict[int, list[dict[str, Any]]] = defaultdict(list)
    for idx, e in enumerate(flagged):
        groups[find(idx)].append(e)

    clusters = []
    for members in groups.values():
        if len(members) < 2 and len({m['source'] for m in members}) < 2 and max(m['risk'] for m in members) < 65:
            continue
        sources = sorted({m['source'] for m in members})
        ips = sorted({m['ip'] for m in members if m['ip']})
        accounts = sorted({m['user'] for m in members if m['user']})
        rules = sorted({r for m in members for r in m['rules'] + (['ML'] if m['ml'] else [])})
        max_risk = max(m['risk'] for m in members)
        clusters.append(dict(
            start=members[0]['time'],
            end=members[-1]['time'],
            count=len(members),
            sources=sources,
            cross_file=len(sources) > 1 or any(
                c.split(':')[0] != m['source'] for m in members for c in m.get('context', [])
            ),
            ips=ips[:6],
            accounts=accounts[:6],
            rules=rules,
            max_risk=max_risk,
            severity=severity(max_risk),
            events=[m['id'] for m in members[:40]],
            headline=title(max(members, key=lambda m: m['risk']), catalog),
        ))
    clusters.sort(key=lambda c: (-int(c['cross_file']), -c['max_risk'], -c['count'], c['start']))
    for i, cl in enumerate(clusters, 1):
        cl['id'] = f'INC-{i:02d}'
    return clusters[:30]


def enrich_analytics(events: list[dict[str, Any]], reviews: dict[str, str], bookmarks: list[str], catalog: dict[str, Any] | None = None) -> dict[str, Any]:
    """Compute live dashboard analytics directly from case events (zero hardcoded metrics)."""
    unique_ips = {e['ip'] for e in events if e['ip']}
    failed_logins = sum(1 for e in events if e['kind'] == 'failure')
    denied_count = sum(1 for e in events if e['kind'] == 'denied')
    flagged = [e for e in events if e['risk']]
    reviewed_count = sum(1 for e in flagged if e['id'] in reviews and reviews[e['id']] in ('Confirmed', 'Benign'))
    suspicious_ips = Counter(e['ip'] for e in flagged if e['ip'] and reviews.get(e['id']) != 'Benign')
    targeted_accounts = Counter(e['user'] for e in flagged if e['user'] and reviews.get(e['id']) != 'Benign')
    rule_counts = Counter(r for e in flagged for r in e['rules'])
    kind_counts = Counter(e['kind'] for e in events)
    mitre_counts = Counter()
    for e in flagged:
        seen_t = set()
        for r in e['rules']:
            m = MITRE.get(r)
            if m and m['id'] not in seen_t:
                seen_t.add(m['id'])
                mitre_counts[f"{m['id']} · {m['name']}"] += 1
    return dict(
        unique_ips=len(unique_ips),
        failed_logins=failed_logins,
        denied_events=denied_count,
        reviewed_count=reviewed_count,
        review_progress=round(reviewed_count / len(flagged), 4) if flagged else 1.0,
        bookmarked_count=len(bookmarks),
        top_ips=[dict(ip=ip, count=n) for ip, n in suspicious_ips.most_common(8)],
        top_accounts=[dict(user=u, count=n) for u, n in targeted_accounts.most_common(8)],
        rule_counts=[dict(rule=r, label=(catalog[r][0] if catalog and r in catalog else RULES.get(r, (r,))[0]), count=n) for r, n in rule_counts.most_common()],
        kind_counts={k: v for k, v in kind_counts.most_common()},
        mitre_hits=[dict(technique=t, count=n) for t, n in mitre_counts.most_common(8)],
    )


def summarize(events: list[dict[str, Any]], reviews: dict[str, str], catalog: dict[str, Any] | None = None) -> dict[str, Any]:
    """Select salient, diverse, source-grounded leads using TF-IDF and MMR."""
    flags = [e for e in events if e['risk']]
    queue = [e for e in flags if reviews.get(e['id']) != 'Benign']
    counts = Counter(e['severity'] for e in queue)
    counts_by_rule = Counter(r for e in queue for r in e['rules'] + (['ML'] if e['ml'] else []))
    candidates: dict[tuple[str, str, str], dict[str, Any]] = {}
    for e in sorted(queue, key=lambda x: -x['risk']):
        candidates.setdefault((title(e, catalog), e['ip'], e['user']), e)
        if len(candidates) == 250:
            break
    items = list(candidates.values())
    leads = []
    if items:
        vectors = TfidfVectorizer().fit_transform([f"{title(e, catalog)} {e['kind']} {e['ip']} {e['user']}" for e in items])
        sim = (vectors @ vectors.T).toarray()
        quality = np.array([e['risk'] / 100 for e in items]) * .8 + sim.mean(axis=0) * .2
        for _ in range(min(len(items), 3)):
            i = int(quality.argmax())
            e = items[i]
            who = e['user'] or 'unidentified account'
            best_r = max(e['rules'], key=lambda r: _rule_score(r, catalog), default='')
            detail = {
                'R2': f" with at least {e['matching']} failures in ten minutes",
                'R1': f" with {e['failures']} failures in five minutes",
                'R6': f" across {e['accounts']} accounts",
            }.get(best_r, '')
            leads.append(dict(
                id=e['id'],
                text=f"{title(e, catalog)}{detail} for {who} from {e['ip'] or 'an unknown source'} at {e['time'][:19].replace('T', ' ')} UTC.",
            ))
            quality -= .45 * sim[i]
            quality[i] = -100
    action_list = []
    for r in sorted(counts_by_rule, key=lambda r: -_rule_score(r, catalog)):
        rec = RULES[r][2] if r in RULES else (catalog[r][2] if catalog and r in catalog else '')
        if rec and rec not in action_list:
            action_list.append(rec)
    return dict(
        text=f"{len(events):,} events produced {len(flags):,} flagged records. {len(queue):,} remain after analyst review, including {counts['Critical']} critical and {counts['High']} high. {len(flags) - len(queue)} marked benign.",
        leads=leads,
        actions=action_list,
        rules=sum(bool(e['rules']) for e in flags),
        ml=sum(e['ml'] for e in flags),
        both=sum(e['ml'] and bool(e['rules']) for e in flags),
        flagged=len(flags),
        levels={s: counts[s] for s in LEVELS},
        active=len(queue),
    )
