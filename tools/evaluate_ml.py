"""Independent scientific ML evaluation and multi-size performance benchmark.

1. Preserves the exact original controlled baseline study (seeds 31-35, 10,030 events).
2. Evaluates within-case vs time-separated clean benign historical baselines
   (Week 1 train seeds 101-103: 5,820 events -> Week 4 unseen test seeds 201-205: 10,090 events)
   with explicit overlap audit (0 exact record overlaps, 0 timestamp overlaps).
3. Measures every detector's wall-clock latency directly with zero estimated multipliers.
4. Benchmarks full pipeline (parse + sort + detect + summarize) at 1k, 10k, 25k, and 50k events.
"""
from __future__ import annotations

import json
import platform
import random
import statistics
import tracemalloc
from collections import Counter, defaultdict, deque
from datetime import datetime
from pathlib import Path
from time import perf_counter

import numpy as np
import sklearn

from server import ml as ml_engine
from server.demo import samples
from server.detect import analyze, summarize
from server.ingest import parse
from tools.benchmark import study as baseline_study


def _build_batch(seed: int, include_attacks: bool = True, n_ordinary: int = 1900, base_epoch: int = 1700000000):
    rng = random.Random(seed)
    rows = []
    truth: set[int] = set()
    incident_map: dict[int, int] = {}

    def add(t, addr, user, action, status, inc_id=0):
        rows.append(dict(time=base_epoch + t, ip=addr, user=user, action=action, status=status))
        rec = len(rows)
        if inc_id:
            truth.add(rec)
            incident_map[rec] = inc_id

    for _ in range(n_ordinary):
        i = rng.randint(1, 28)
        # Ordinary daytime-biased activity (roughly 06:00-22:00 UTC) plus small uniform noise
        sec = int(rng.triangular(0, 86399, 50400)) if rng.random() < 0.85 else rng.randrange(86400)
        add(sec, f'192.0.2.{i}', f'user{i}', rng.choice(['login', 'logout', 'file_read']), 'success')

    # Benign confounders (retries, approved role change, occasional 403) with seed-jittered timing
    for j in range(5):
        sec = 6000 * j + 500 + rng.randrange(0, 900)
        for i in range(5):
            add(sec + i, f'198.51.100.{j + 1}', 'office', 'login', 'failed')
        add(sec + 10, f'198.51.100.{j + 1}', 'office', 'login', 'success')
        add(sec + 20 + rng.randrange(0, 30), '192.0.2.4', 'user4', 'grant_admin', 'success')
        add(sec + 40 + rng.randrange(0, 30), '192.0.2.9', 'user9', 'http', '403')

    if include_attacks:
        # Scenario A: targeted brute-force -> success -> privilege change -> access
        for j in range(6):
            inc_id = j + 1
            sec = 7000 * j + 1200 + rng.randrange(0, 600)
            addr = f'203.0.113.{j + 10}'
            for i in range(8):
                add(sec + 10 * i, addr, 'staff', 'login', 'failed', inc_id)
            add(sec + 85, addr, 'staff', 'login', 'success', inc_id)
            add(sec + 90, addr, 'staff', 'grant_admin', 'success', inc_id)
            add(sec + 110, f'203.0.113.{j + 80}', 'staff', 'file_read', 'success', inc_id)
        # Scenario B: password spray across 5 distinct accounts
        for j in range(2):
            inc_id = 7 + j
            sec = 20000 * j + 3300 + rng.randrange(0, 600)
            addr = f'203.0.113.{j + 120}'
            for i in range(5):
                add(sec + 15 * i, addr, f'user{i + 1}', 'login', 'failed', inc_id)
            add(sec + 90, addr, 'user2', 'login', 'success', inc_id)

    events = parse('study.json', json.dumps(rows).encode(), 'S')[0]
    return events, truth, incident_map, len(rows)


def _extract_raw_features(events: list[dict], need_v2: bool = True):
    """Compute v1 (9-col) or v2 (14-col) feature matrix matching server/detect.py."""
    events.sort(key=lambda e: (e['time'], e['source'], e['record']))
    ip_counts = Counter(e['ip'] for e in events)
    users = Counter(e['user'] for e in events)
    pairs = Counter((e['ip'], e['user']) for e in events)
    kinds = Counter(e['kind'] for e in events)
    ip_actions = defaultdict(set)
    ip_fails = Counter()
    for e in events:
        if e['ip']:
            ip_actions[e['ip']].add(e['action'] or e['kind'])
            if e['kind'] == 'failure':
                ip_fails[e['ip']] += 1
    attempts, recent, burst_win, user_ips = (defaultdict(deque) for _ in range(4))
    names, user_ip_counts = defaultdict(Counter), defaultdict(Counter)
    last_t = {}
    out = []
    for e in events:
        ip, user, kind = e['ip'], e['user'], e['kind']
        t = datetime.fromisoformat(e['time'])
        now = t.timestamp()
        failures, activity = attempts[ip], recent[ip]
        known = names[ip]
        while failures and failures[0][0] < now - 300:
            _, who = failures.popleft()
            if who:
                known[who] -= 1
                if not known[who]:
                    del known[who]
        while activity and activity[0] < now - 300:
            activity.popleft()
        activity.append(now)
        gap = 0.0
        burst_n = 0
        multi_ip_n = 0
        if ip:
            prev = last_t.get(ip)
            gap = min(86400.0, max(0.0, now - prev)) if prev is not None else 0.0
            last_t[ip] = now
            bw = burst_win[ip]
            while bw and bw[0] < now - 60:
                bw.popleft()
            bw.append(now)
            burst_n = len(bw)
        if user and ip and kind in ('failure', 'success'):
            uw, uc = user_ips[user], user_ip_counts[user]
            while uw and uw[0][0] < now - 600:
                _, old_ip = uw.popleft()
                uc[old_ip] -= 1
                if not uc[old_ip]:
                    del uc[old_ip]
            uw.append((now, ip))
            uc[ip] += 1
            multi_ip_n = len(uc)
        if kind == 'failure' and ip:
            failures.append((now, user))
            if user:
                known[user] += 1
        angle = 2 * np.pi * (t.hour + t.minute / 60) / 24
        row = [
            ip_counts[ip] if ip else 0,
            users[user] if user else 0,
            pairs[(ip, user)] if ip and user else 0,
            kinds[kind],
            len(activity) if ip else 0,
            len(failures),
            len(known),
            float(np.sin(angle)),
            float(np.cos(angle)),
        ]
        if need_v2:
            tot = ip_counts[ip] if ip else 0
            row += [
                (ip_fails[ip] / tot) if tot else 0.0,
                float(burst_n),
                gap,
                float(len(ip_actions[ip])) if ip else 0.0,
                float(multi_ip_n),
            ]
        out.append(row)
    return out


def _score_metrics(runs_counts: list[dict], total_incidents: int, incident_hits: int, elapsed_ms: float, total_events: int):
    tp = sum(r['tp'] for r in runs_counts)
    fp = sum(r['fp'] for r in runs_counts)
    fn = sum(r['fn'] for r in runs_counts)
    tn = sum(r['tn'] for r in runs_counts)
    prec = tp / max(1, tp + fp)
    rec = tp / max(1, tp + fn)
    f1 = 2 * tp / max(1, 2 * tp + fp + fn)
    fpr = fp / max(1, fp + tn)
    fnr = fn / max(1, fn + tp)
    acc = (tp + tn) / max(1, tp + fp + fn + tn)
    return dict(
        tp=tp, fp=fp, fn=fn, tn=tn,
        accuracy=round(acc, 4),
        precision=round(prec, 4),
        recall=round(rec, 4),
        f1=round(f1, 4),
        fpr=round(fpr, 4),
        fnr=round(fnr, 4),
        incident_hits=incident_hits,
        incident_total=total_incidents,
        incident_recall=round(incident_hits / max(1, total_incidents), 4),
        latency_ms=round(elapsed_ms, 2),
        events_per_sec=round(total_events / max(1e-6, elapsed_ms / 1000.0)),
    )


def independent_study():
    # Time-separated clean historical benign training pool: Week 1 (days 0, 1, 2) -> 5,820 events.
    train_events_all = []
    train_v1_rows, train_v2_rows = [], []
    for idx, s in enumerate((101, 102, 103)):
        day_base = 1700000000 + idx * 86400
        ev, _, _, _ = _build_batch(s, include_attacks=False, base_epoch=day_base)
        train_events_all.extend(ev)
        train_v1_rows.extend(_extract_raw_features(ev, need_v2=False))
        train_v2_rows.extend(_extract_raw_features(ev, need_v2=True))
    train_v1 = ml_engine._transform_matrix(train_v1_rows, 'iforest_v1')
    train_v2 = ml_engine._transform_matrix(train_v2_rows, 'iforest_v2')

    # Completely separate future evaluation period: Week 4 (days 21..25) -> 10,090 events.
    methods = [
        'Rules (R1-R6)',
        'Rules (R1-R12)',
        'Rules (R1-R12 shift IST)',
        'IForest v1 (within-case)',
        'IForest v1 (historical)',
        'IForest v2 (historical)',
        'Robust Z-Score (historical)',
        'Union (R1-R6 + IFv1 hist)',
        'Both (R1-R6 & IFv1 hist)',
        'Union (R1-R6 + IFv2 hist)',
        'Both (R1-R6 & IFv2 hist)',
    ]
    counts = {m: [] for m in methods}
    inc_hits = {m: 0 for m in methods}
    timings = {m: 0.0 for m in methods}
    test_events_all = []
    total_incidents = 0
    total_events = 0
    total_positives = 0

    for idx, seed in enumerate(range(201, 206)):
        day_base = 1700000000 + (21 + idx) * 86400
        base_events, truth, inc_map, n_rows = _build_batch(seed, include_attacks=True, base_epoch=day_base)
        test_events_all.extend(base_events)
        total_events += n_rows
        total_positives += len(truth)
        total_incidents += len(set(inc_map.values()))

        def eval_one(name: str, pred: set[int], ms: float):
            tp = len(truth & pred)
            counts[name].append(dict(tp=tp, fp=len(pred - truth), fn=len(truth - pred), tn=n_rows - len(pred | truth)))
            inc_hits[name] += len({inc_map[r] for r in (truth & pred)})
            timings[name] += ms

        # Direct measurement: Rules (R1-R6) ONLY (ml_mode='off')
        ev_r6 = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_r6, dict(extended_rules=False, ml_mode='off'))
        dt_r6 = (perf_counter() - t0) * 1000
        r6 = {e['record'] for e in ev_r6 if e['rules']}
        eval_one('Rules (R1-R6)', r6, dt_r6)

        # Direct measurement: Rules (R1-R12) UTC default
        ev_r12 = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_r12, dict(extended_rules=True, ml_mode='off'))
        dt_r12 = (perf_counter() - t0) * 1000
        r12 = {e['record'] for e in ev_r12 if e['rules']}
        eval_one('Rules (R1-R12)', r12, dt_r12)

        # Direct measurement: Rules (R1-R12) shift-aware (IST UTC+05:30, off-hours 00:00-05:00 local)
        ev_r12_ist = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_r12_ist, dict(extended_rules=True, ml_mode='off', r7_tz_offset=330))
        dt_r12_ist = (perf_counter() - t0) * 1000
        r12_ist = {e['record'] for e in ev_r12_ist if e['rules']}
        eval_one('Rules (R1-R12 shift IST)', r12_ist, dt_r12_ist)

        # Direct measurement: IForest v1 (within-case)
        ev_wc = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_wc, dict(extended_rules=False, ml_mode='iforest_v1'))
        dt_wc = (perf_counter() - t0) * 1000
        ifv1_wc = {e['record'] for e in ev_wc if e['ml']}
        eval_one('IForest v1 (within-case)', ifv1_wc, dt_wc)

        # Direct measurement: IForest v1 (historical benign baseline)
        ev_h1 = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_h1, dict(extended_rules=False, ml_mode='iforest_v1'), train_matrix=train_v1)
        dt_h1 = (perf_counter() - t0) * 1000
        ifv1_h = {e['record'] for e in ev_h1 if e['ml']}
        eval_one('IForest v1 (historical)', ifv1_h, dt_h1)

        # Direct measurement: IForest v2 (14-feature historical benign baseline)
        ev_h2 = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_h2, dict(extended_rules=False, ml_mode='iforest_v2'), train_matrix=train_v2)
        dt_h2 = (perf_counter() - t0) * 1000
        ifv2_h = {e['record'] for e in ev_h2 if e['ml']}
        eval_one('IForest v2 (historical)', ifv2_h, dt_h2)

        # Direct measurement: Robust Z-Score (MAD historical benign baseline)
        ev_rz = [dict(e) for e in base_events]
        t0 = perf_counter()
        analyze(ev_rz, dict(extended_rules=False, ml_mode='robust_zscore'), train_matrix=train_v2)
        dt_rz = (perf_counter() - t0) * 1000
        rz_h = {e['record'] for e in ev_rz if e['ml']}
        eval_one('Robust Z-Score (historical)', rz_h, dt_rz)

        # Direct combined wall-clock sums (independent R6 run + independent ML run)
        eval_one('Union (R1-R6 + IFv1 hist)', r6 | ifv1_h, dt_r6 + dt_h1)
        eval_one('Both (R1-R6 & IFv1 hist)', r6 & ifv1_h, dt_r6 + dt_h1)
        eval_one('Union (R1-R6 + IFv2 hist)', r6 | ifv2_h, dt_r6 + dt_h2)
        eval_one('Both (R1-R6 & IFv2 hist)', r6 & ifv2_h, dt_r6 + dt_h2)

    # Explicit train/test overlap audit
    train_rec_keys = {(e['time'], e['ip'], e['user'], e['action'], e['status']) for e in train_events_all}
    test_rec_keys = {(e['time'], e['ip'], e['user'], e['action'], e['status']) for e in test_events_all}
    train_ts = {e['time'] for e in train_events_all}
    test_ts = {e['time'] for e in test_events_all}
    train_ips = {e['ip'] for e in train_events_all if e['ip']}
    test_ips = {e['ip'] for e in test_events_all if e['ip']}
    overlap_audit = dict(
        train_events=len(train_events_all),
        test_events=len(test_events_all),
        exact_record_overlap=len(train_rec_keys & test_rec_keys),
        timestamp_overlap=len(train_ts & test_ts),
        shared_org_ips=len(train_ips & test_ips),
        train_time_span=[min(train_ts), max(train_ts)],
        test_time_span=[min(test_ts), max(test_ts)],
        note='Training (days 0-2) and evaluation (days 21-25) are strictly time-separated with 0 exact record overlaps and 0 timestamp overlaps. Shared IPs intentionally represent the same organization baseline.',
    )

    return dict(
        protocol=f'Time-separated clean training baseline (seeds 101-103, {len(train_events_all):,} benign events, days 0-2) evaluated on unseen future batches (seeds 201-205, days 21-25) with direct per-method timing.',
        overlap_audit=overlap_audit,
        train_events=len(train_events_all),
        total_events=total_events,
        total_positives=total_positives,
        total_incidents=total_incidents,
        methods={m: _score_metrics(counts[m], total_incidents, inc_hits[m], timings[m], total_events) for m in methods},
    )


def timing_benchmark(sizes=(1000, 10000, 25000, 50000)):
    out = []
    for n in sizes:
        runs = []
        source = samples(size=n)
        for _ in range(3):
            t0 = perf_counter()
            events = []
            for j, (name, data) in enumerate(source, 1):
                events.extend(parse(name, data, f'F{j:02}', 0, 2026)[0])
            t1 = perf_counter()
            model = analyze(events)
            t2 = perf_counter()
            summary = summarize(events, {})
            t3 = perf_counter()
            assert len(events) == n
            runs.append(dict(parse_s=round(t1 - t0, 4), detect_s=round(t2 - t1, 4), summary_s=round(t3 - t2, 4), total_s=round(t3 - t0, 4)))
        tracemalloc.start()
        mem_events = []
        for j, (name, data) in enumerate(source, 1):
            mem_events.extend(parse(name, data, f'F{j:02}', 0, 2026)[0])
        analyze(mem_events)
        summarize(mem_events, {})
        _, peak = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        median = statistics.median(r['total_s'] for r in runs)
        out.append(dict(
            events=n,
            bytes=sum(len(b) for _, b in source),
            runs=runs,
            median_s=round(median, 4),
            events_per_second=round(n / median),
            peak_python_mib=round(peak / (1024 * 1024), 2),
            threshold=model['threshold'],
            flagged=summary['flagged'],
            stages=['parse', 'sort', 'detect (R1-R6 + IForest v1)', 'summarize (TF-IDF + MMR)'],
            excluded=['app startup', 'network transfer', 'AES-GCM encryption', 'SQLite I/O', 'browser rendering'],
        ))
    return out


if __name__ == '__main__':
    print('Running original baseline study (seeds 31-35)...')
    orig = baseline_study()
    print('Running time-separated independent study (train 101-103 days 0-2, test 201-205 days 21-25)...')
    indep = independent_study()
    print('Overlap audit:', json.dumps(indep['overlap_audit'], indent=2))
    print('Running 4-size performance & memory benchmark (1k, 10k, 25k, 50k)...')
    perf = timing_benchmark((1000, 10000, 25000, 50000))
    payload = dict(
        os=platform.system(),
        python=platform.python_version(),
        sklearn=sklearn.__version__,
        baseline_study=orig,
        independent_study=indep,
        performance=perf,
    )
    out_path = Path('docs/ml_evaluation.json')
    out_path.write_text(json.dumps(payload, indent=2) + '\n', encoding='utf-8')
    print(f'Wrote {out_path}')
