"""Extended verification suite for R7-R12, custom rules, ML pipeline, forensics, and reports."""
import base64
import json
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path

from fastapi.testclient import TestClient

TMP = tempfile.TemporaryDirectory()
os.environ['TRACELENS_HOME'] = TMP.name

from server import main
from server import ml as ml_engine
from server import vault as v
from server.demo import samples
from server.detect import MITRE, analyze, correlate_incidents, enrich_analytics, normalize_config, summarize
from server.ingest import parse
from tools.backup import run_backup


def _client():
    return TestClient(main.app, base_url='http://localhost', headers={'x-tracelens': 'local'})


def _file(name, data):
    return dict(name=name, data=base64.b64encode(data).decode())


def _rows(seq):
    payload = [
        dict(timestamp=1700000000 + sec, ip=ip, user=user, action=action, status=status)
        for sec, ip, user, action, status in seq
    ]
    return parse('x.json', json.dumps(payload).encode(), 'F01')[0]


class ExtendedDetectionTests(unittest.TestCase):
    def test_baseline_demo_preserved(self):
        events = sum([parse(n, b, f'F{i:02}', 0, 2026)[0] for i, (n, b) in enumerate(samples(), 1)], [])
        model = analyze(events)  # Default config keeps R1-R6 baseline exact
        self.assertTrue(model['enabled'])
        self.assertEqual(model['mode'], 'iforest_v1')
        self.assertEqual(len(events), 2319)
        s = summarize(events, {})
        self.assertEqual((s['rules'], s['ml'], s['both'], s['flagged']), (66, 35, 28, 73))
        self.assertEqual(s['levels'], {'Critical': 13, 'High': 36, 'Medium': 7, 'Low': 17})
        self.assertEqual(len({e['ip'] for e in events if e['ip']}), 87)

    def test_r6_independent_window_shorter_equal_longer(self):
        # 1) Shorter r6_window (60s) than r1_window (300s): 4 accounts spread 30s apart -> span 90s > 60s -> NO R6
        e_short = _rows([
            (0, '192.0.2.50', 'u1', 'login', 'failed'),
            (30, '192.0.2.50', 'u2', 'login', 'failed'),
            (60, '192.0.2.50', 'u3', 'login', 'failed'),
            (90, '192.0.2.50', 'u4', 'login', 'failed'),
        ])
        analyze(e_short, {'r1_window': 300, 'r6_window': 60, 'r6_accounts': 4})
        self.assertNotIn('R6', e_short[-1]['rules'])
        self.assertEqual(e_short[-1]['accounts'], 3)

        # 2) Equal r6_window (300s) and r1_window (300s): 4 accounts within 90s -> R6 triggers
        e_eq = _rows([
            (0, '192.0.2.50', 'u1', 'login', 'failed'),
            (30, '192.0.2.50', 'u2', 'login', 'failed'),
            (60, '192.0.2.50', 'u3', 'login', 'failed'),
            (90, '192.0.2.50', 'u4', 'login', 'failed'),
        ])
        analyze(e_eq, {'r1_window': 300, 'r6_window': 300, 'r6_accounts': 4})
        self.assertIn('R6', e_eq[-1]['rules'])
        self.assertEqual(e_eq[-1]['accounts'], 4)

        # 3) Longer r6_window (600s) than r1_window (60s): 4 accounts spaced 100s apart -> span 300s
        # Previously broken because R1 evicted failures after 60s; must now trigger R6!
        e_long = _rows([
            (0, '192.0.2.50', 'u1', 'login', 'failed'),
            (100, '192.0.2.50', 'u2', 'login', 'failed'),
            (200, '192.0.2.50', 'u3', 'login', 'failed'),
            (300, '192.0.2.50', 'u4', 'login', 'failed'),
        ])
        analyze(e_long, {'r1_window': 60, 'r6_window': 600, 'r6_accounts': 4})
        self.assertIn('R6', e_long[-1]['rules'])
        self.assertEqual(e_long[-1]['accounts'], 4)
        self.assertEqual(e_long[-1]['failures'], 1)
        self.assertEqual(len(e_long[-1]['context']), 3)

    def test_r7_shift_timezone_and_weekend(self):
        # 2026-08-18 is Tuesday:
        # 21:00 UTC == 02:30 IST (+330) -> inside IST [0,5) off-hours!
        # 02:00 UTC == 07:30 IST (+330) -> outside IST [0,5) off-hours!
        # 2026-08-22 is Saturday 10:00 UTC (15:30 IST) -> flagged only when r7_workdays_only=True
        raw = json.dumps([
            dict(timestamp='2026-08-18T02:00:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
            dict(timestamp='2026-08-18T21:00:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
            dict(timestamp='2026-08-22T10:00:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
        ]).encode()
        events = parse('shift.json', raw, 'F01')[0]
        analyze(events, {'extended_rules': True, 'r7_start_hour': 0, 'r7_end_hour': 5, 'r7_tz_offset': 330, 'r7_workdays_only': True})
        self.assertNotIn('R7', events[0]['rules'])
        self.assertIn('R7', events[1]['rules'])
        self.assertIn('R7', events[2]['rules'])

    def test_r7_off_hours(self):
        # 2026-08-18T02:15:00Z is inside default [0, 5) UTC window; 14:15:00Z is outside
        raw = json.dumps([
            dict(timestamp='2026-08-18T02:15:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
            dict(timestamp='2026-08-18T14:15:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
        ]).encode()
        events = parse('hours.json', raw, 'F01')[0]
        analyze(events, {'extended_rules': True})
        self.assertIn('R7', events[0]['rules'])
        self.assertNotIn('R7', events[1]['rules'])

    def test_r7_midnight_wrap(self):
        raw = json.dumps([
            dict(timestamp='2026-08-18T23:30:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
            dict(timestamp='2026-08-18T12:30:00Z', ip='192.0.2.5', user='alice', action='login', status='success'),
        ]).encode()
        events = parse('wrap.json', raw, 'F01')[0]
        analyze(events, {'extended_rules': True, 'r7_start_hour': 22, 'r7_end_hour': 5})
        # analyze() sorts chronologically in UTC: 12:30 is index 0, 23:30 is index 1
        self.assertNotIn('R7', events[0]['rules'])
        self.assertIn('R7', events[1]['rules'])

    def test_r8_multi_source_account(self):
        events = _rows([
            (0, '192.0.2.1', 'bob', 'login', 'success'),
            (100, '192.0.2.2', 'bob', 'login', 'success'),
            (200, '192.0.2.3', 'bob', 'login', 'success'),
        ])
        analyze(events, {'extended_rules': True, 'r8_ips': 3, 'r8_window': 600})
        self.assertNotIn('R8', events[1]['rules'])
        self.assertIn('R8', events[2]['rules'])
        self.assertTrue(len(events[2]['context']) >= 2)

    def test_r9_repeated_denied(self):
        events = _rows([(i * 10, '198.51.100.7', 'u', 'http', '403') for i in range(5)])
        analyze(events, {'extended_rules': True, 'r9_count': 5, 'r9_window': 300})
        self.assertNotIn('R9', events[3]['rules'])
        self.assertIn('R9', events[4]['rules'])

    def test_r10_request_burst(self):
        events = _rows([(i, '198.51.100.8', 'u', 'file_read', 'success') for i in range(20)])
        analyze(events, {'extended_rules': True, 'r10_count': 20, 'r10_window': 60})
        self.assertNotIn('R10', events[18]['rules'])
        self.assertIn('R10', events[19]['rules'])

    def test_r11_auth_velocity(self):
        events = _rows([(i * 5, f'192.0.2.{i + 1}', 'carol', 'login', 'failed') for i in range(8)])
        analyze(events, {'extended_rules': True, 'r11_count': 8, 'r11_window': 120})
        self.assertNotIn('R11', events[6]['rules'])
        self.assertIn('R11', events[7]['rules'])

    def test_r12_account_creation_and_mfa(self):
        events = _rows([
            (0, '192.0.2.1', 'admin1', 'create_user', 'success'),
            (10, '192.0.2.1', 'admin1', 'disable_mfa', 'success'),
            (20, '192.0.2.1', 'admin1', 'password_reset', 'success'),
        ])
        analyze(events, {'extended_rules': True})
        self.assertIn('R12', events[0]['rules'])
        self.assertIn('R12', events[1]['rules'])
        self.assertNotIn('R12', events[2]['rules'])

    def test_custom_defensive_rules(self):
        events = _rows([
            (0, '192.0.2.1', 'svc_backup', 'export_db', 'success'),
            (10, '192.0.2.2', 'alice', 'page_view', 'success'),
        ])
        cfg = {
            'custom_rules': [{
                'id': 'C1',
                'name': 'Database export watch',
                'field': 'action',
                'operator': 'contains',
                'value': 'export_db',
                'risk': 60,
                'recommendation': 'Verify scheduled backup ticket.',
                'enabled': True,
            }]
        }
        analyze(events, cfg)
        self.assertIn('C1', events[0]['rules'])
        self.assertEqual(events[0]['risk'], 60)
        self.assertEqual(events[1]['risk'], 0)

    def test_deduplication_preserves_count_and_original(self):
        events = _rows([
            (0, '192.0.2.9', 'dup', 'grant_admin', 'success'),
            (0, '192.0.2.9', 'dup', 'grant_admin', 'success'),
            (1, '192.0.2.9', 'dup', 'page_view', 'success'),
        ])
        m = analyze(events, {'deduplicate': True})
        self.assertEqual(m['duplicate_count'], 1)
        self.assertTrue(m['deduplicated'])
        self.assertEqual(events[0]['risk'], 75)
        self.assertEqual(events[1]['risk'], 0)
        self.assertEqual(events[1]['duplicate_of'], events[0]['id'])

    def test_cross_file_incident_correlation(self):
        events = sum([parse(n, b, f'F{i:02}', 0, 2026)[0] for i, (n, b) in enumerate(samples(), 1)], [])
        analyze(events)
        clusters = correlate_incidents(events)
        self.assertTrue(any(c['cross_file'] and '192.0.2.222' in c['ips'] for c in clusters))
        self.assertTrue(all(c['id'].startswith('INC-') for c in clusters))

    def test_ml_modes_and_feedback(self):
        events = sum([parse(n, b, f'F{i:02}', 0, 2026)[0] for i, (n, b) in enumerate(samples(), 1)], [])
        for mode in ('iforest_v1', 'iforest_v2', 'robust_zscore', 'off'):
            m = analyze(events, {'ml_mode': mode})
            self.assertEqual(m['mode'], mode)
            if mode == 'off':
                self.assertFalse(m['enabled'])
            else:
                self.assertTrue(m['enabled'])
                self.assertTrue(len(m['distribution']) == 20)
                self.assertTrue(len(m['feature_stats']) >= 9)
        flagged = [e for e in events if e['risk'] > 0][:2]
        # Force analyze back on to check feedback
        analyze(events, {'ml_mode': 'iforest_v1'})
        reviews = {flagged[0]['id']: 'Confirmed', flagged[1]['id']: 'Benign'}
        fb = ml_engine.compute_feedback(events, reviews)
        self.assertEqual((fb['confirmed'], fb['benign'], fb['reviewed']), (1, 1, 2))
        self.assertIn('R1', MITRE)

    def test_config_clamping_rejects_bad_custom_fields(self):
        cfg = normalize_config({
            'r1_count': -5,
            'ml_mode': 'bogus',
            'custom_rules': [{'name': 'Bad', 'field': '__proto__', 'operator': 'regex', 'value': 'a+'}],
        })
        self.assertEqual(cfg['r1_count'], 2)
        self.assertEqual(cfg['ml_mode'], 'iforest_v1')
        self.assertEqual(cfg['custom_rules'], [])

    def test_analytics_computed_dynamically(self):
        events = sum([parse(n, b, f'F{i:02}', 0, 2026)[0] for i, (n, b) in enumerate(samples(), 1)], [])
        analyze(events)
        an = enrich_analytics(events, {}, [])
        self.assertEqual(an['unique_ips'], 87)
        self.assertTrue(an['failed_logins'] > 0)
        self.assertTrue(len(an['top_ips']) > 0)
        self.assertTrue(len(an['top_accounts']) > 0)


class ExtendedApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.db_path = Path(TMP.name) / 'extended.sqlite3'
        main.DB = cls.db_path
        v.init(main.DB)
        cls.a = _client()
        assert cls.a.post('/api/auth/setup', json=dict(name='admin1', password='extended test passphrase')).status_code == 200
        cls.cid = cls.a.post('/api/cases', json={'demo': True}).json()['id']

    def test_reserved_filename_and_traversal_rejected(self):
        payload = dict(name='bad', authorized=True, files=[_file('CON.csv', b'ts,message\n1700000000,hi')])
        self.assertEqual(self.a.post('/api/cases', json=payload).status_code, 422)
        payload2 = dict(name='bad', authorized=True, files=[_file('..secret.csv', b'ts,message\n1700000000,hi')])
        self.assertEqual(self.a.post('/api/cases', json=payload2).status_code, 422)

    def test_case_status_lifecycle(self):
        for st in ('In Review', 'Escalated', 'Closed', 'Open'):
            r = self.a.post(f'/api/cases/{self.cid}', json={'op': 'status', 'text': st})
            self.assertEqual(r.status_code, 200)
            self.assertEqual(self.a.get(f'/api/cases/{self.cid}').json()['status'], st)
        self.assertEqual(self.a.post(f'/api/cases/{self.cid}', json={'op': 'status', 'text': 'Bogus'}).status_code, 422)

    def test_source_meta_verify_all_compare_and_manifest(self):
        r_meta = self.a.post(f'/api/cases/{self.cid}/source/F01/meta', json={'provenance': 'Lab gateway', 'tags': ['edge', 'primary']})
        self.assertEqual(r_meta.status_code, 200)
        r_va = self.a.get(f'/api/cases/{self.cid}/source/verify-all')
        self.assertEqual(r_va.status_code, 200)
        self.assertTrue(r_va.json()['all_ok'])
        self.assertEqual(len(r_va.json()['results']), 5)

        r_cmp = self.a.get(f'/api/cases/{self.cid}/compare?left=F05&right=F02')
        self.assertEqual(r_cmp.status_code, 200)
        self.assertIn('192.0.2.222', r_cmp.json()['shared_ips'])
        self.assertIn('lina', r_cmp.json()['shared_users'])

        r_man = self.a.get(f'/api/cases/{self.cid}/manifest')
        self.assertEqual(r_man.status_code, 200)
        manifest = r_man.json()
        self.assertTrue(manifest['all_integrity_ok'])
        self.assertTrue(manifest['ledger_valid'])
        self.assertEqual(manifest['sources'][0]['tags'], ['edge', 'primary'])

        # Verification history should be populated on source F01
        case_data = self.a.get(f'/api/cases/{self.cid}').json()
        self.assertTrue(len(case_data['sources'][0]['verifications']) >= 1)

    def test_reanalyze_preserves_original_bytes(self):
        before = self.a.get(f'/api/cases/{self.cid}/source/F02/download').content
        r = self.a.post(f'/api/cases/{self.cid}/reanalyze', json={'config': {'extended_rules': True, 'ml_mode': 'iforest_v2'}})
        self.assertEqual(r.status_code, 200)
        self.assertTrue(r.json()['config']['extended_rules'])
        self.assertEqual(r.json()['model']['mode'], 'iforest_v2')
        after = self.a.get(f'/api/cases/{self.cid}/source/F02/download').content
        self.assertEqual(before, after)
        # Restore baseline config for clean follow-up checks
        self.a.post(f'/api/cases/{self.cid}/reanalyze', json={'config': {'extended_rules': False, 'ml_mode': 'iforest_v1'}})

    def test_workspace_settings_and_rbac(self):
        r = self.a.post('/api/settings', json={'config': {'extended_rules': False, 'r1_count': 6}})
        self.assertEqual(r.status_code, 200)
        got = self.a.get('/api/settings').json()
        self.assertEqual(got['config']['r1_count'], 6)
        self.assertFalse(got['vault_inside_repo'])

        self.assertEqual(self.a.get('/api/settings/ollama').status_code, 200)
        self.assertEqual(self.a.get('/api/ml/benchmark').status_code, 200)

    def test_multipage_pdf_and_json_manifest(self):
        pdf_bytes = self.a.get(f'/api/cases/{self.cid}/report/pdf').content
        self.assertTrue(pdf_bytes.startswith(b'%PDF'))
        self.assertGreater(len(pdf_bytes), 4000)
        # Ensure _NumberedCanvas flushed all pages including final custody page
        self.assertGreaterEqual(pdf_bytes.count(b'/Type /Page\n'), 2)
        j = self.a.get(f'/api/cases/{self.cid}/report/json').json()
        self.assertEqual(j['schema_version'], '2.0')
        self.assertEqual(len(j['manifest']), 5)

    def test_safe_sqlite_backup(self):
        dest_root = Path(TMP.name) / 'backups'
        backup_file = run_backup(self.db_path, dest_root)
        self.assertTrue(backup_file.is_file())
        conn = sqlite3.connect(backup_file)
        try:
            self.assertEqual(conn.execute('PRAGMA integrity_check').fetchone()[0], 'ok')
            self.assertGreaterEqual(conn.execute('SELECT COUNT(*) FROM cases').fetchone()[0], 1)
        finally:
            conn.close()
        with self.assertRaises(ValueError):
            run_backup(self.db_path, Path(TMP.name) / 'OneDrive' / 'bad')

    def test_migration_from_original_schema(self):
        old_db = Path(TMP.name) / 'legacy_1e693b8.sqlite3'
        conn = sqlite3.connect(old_db)
        try:
            conn.executescript("""
                CREATE TABLE users(name TEXT PRIMARY KEY, role TEXT NOT NULL, salt BLOB NOT NULL, wrapped BLOB NOT NULL, enabled INTEGER NOT NULL DEFAULT 1);
                CREATE TABLE cases(id TEXT PRIMARY KEY, label BLOB NOT NULL, created TEXT NOT NULL, closed INTEGER NOT NULL DEFAULT 0, snapshot BLOB NOT NULL);
                CREATE TABLE sources(id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), original BLOB NOT NULL);
                CREATE TABLE reviews(case_id TEXT NOT NULL REFERENCES cases(id), event_id TEXT NOT NULL, payload BLOB NOT NULL, PRIMARY KEY(case_id,event_id));
                CREATE TABLE notes(id TEXT PRIMARY KEY, case_id TEXT NOT NULL REFERENCES cases(id), payload BLOB NOT NULL);
                CREATE TABLE ledger(seq INTEGER PRIMARY KEY AUTOINCREMENT, case_id TEXT REFERENCES cases(id), at TEXT NOT NULL, entry BLOB NOT NULL, previous TEXT NOT NULL, digest TEXT NOT NULL);
            """)
            key = os.urandom(32)
            raw = b'timestamp,ip,user,action,status\n1700000000,192.0.2.1,alice,login,success\n'
            events = parse('legacy.csv', raw, 'F01')[0]
            analyze(events)
            sha = v.digest(raw)
            snap_open = dict(id='legopen', name='Legacy Open', count=1, demo=False, created=v.utc(),
                             sources=[dict(id='F01', name='legacy.csv', format='CSV', count=1, rejected=0, errors=[], size=len(raw), sha256=sha)],
                             events=events, model=dict(enabled=False, threshold=None, features=[]), year=2026, offset=0)
            snap_closed = dict(snap_open, id='legclos', name='Legacy Closed')
            conn.execute('INSERT INTO cases(id,label,created,closed,snapshot) VALUES (?,?,?,?,?)',
                         ('legopen', v.pack(key, 'label:legopen', {'name': 'Legacy Open', 'count': 1, 'demo': False}), v.utc(), 0, v.pack(key, 'case:legopen', snap_open)))
            conn.execute('INSERT INTO cases(id,label,created,closed,snapshot) VALUES (?,?,?,?,?)',
                         ('legclos', v.pack(key, 'label:legclos', {'name': 'Legacy Closed', 'count': 1, 'demo': False}), v.utc(), 1, v.pack(key, 'case:legclos', snap_closed)))
            conn.execute('INSERT INTO sources(id,case_id,original) VALUES (?,?,?)', ('legopenF01', 'legopen', v.seal(key, 'legopenF01', raw)))
            conn.commit()
        finally:
            conn.close()

        v.init(old_db)
        with v.connect(old_db) as db:
            rows = {r['id']: (r['closed'], r['status']) for r in db.execute('SELECT id,closed,status FROM cases')}
            self.assertEqual(rows['legopen'], (0, 'Open'))
            self.assertEqual(rows['legclos'], (1, 'Closed'))
            blob = db.execute('SELECT original FROM sources WHERE id=?', ('legopenF01',)).fetchone()[0]
            self.assertEqual(v.digest(v.unseal(key, 'legopenF01', blob)), sha)

    def test_restart_persistence_and_backup_restore_integrity(self):
        orig_db = main.DB
        orig_sessions = dict(main.sessions)
        try:
            iso_db = Path(TMP.name) / 'iso_live.sqlite3'
            restore_db = Path(TMP.name) / 'iso_restored.sqlite3'
            backup_root = Path(TMP.name) / 'iso_backups'
            main.DB = iso_db
            main.sessions.clear()
            v.init(iso_db)

            c1 = _client()
            cred = dict(name='persister', password='isolated persistence passphrase')
            self.assertEqual(c1.post('/api/auth/setup', json=cred).status_code, 200)
            cid = c1.post('/api/cases', json={'demo': True}).json()['id']
            self.assertEqual(c1.post(f'/api/cases/{cid}', json={'op': 'bookmark', 'event': 'F02:26'}).status_code, 200)
            self.assertEqual(c1.post(f'/api/cases/{cid}', json={'op': 'note', 'event': 'F02:26', 'text': 'cross-file verified'}).status_code, 200)
            before_sha = c1.get(f'/api/cases/{cid}/source/F05/verify').json()['sha256']
            before_case = c1.get(f'/api/cases/{cid}').json()
            self.assertEqual(before_case['count'], 2319)
            self.assertEqual(before_case['analytics']['unique_ips'], 87)
            self.assertEqual(before_case['summary']['flagged'], 73)
            f02_26 = next(e for e in before_case['events'] if e['id'] == 'F02:26')
            self.assertEqual(f02_26['context'], ['F05:1', 'F05:2', 'F05:3'])

            # Simulate server restart by clearing in-memory sessions
            main.sessions.clear()
            self.assertEqual(c1.get(f'/api/cases/{cid}').status_code, 401)
            c2 = _client()
            self.assertEqual(c2.post('/api/auth/login', json=cred).status_code, 200)
            after_restart = c2.get(f'/api/cases/{cid}').json()
            self.assertIn('F02:26', after_restart['bookmarks'])
            self.assertEqual(after_restart['notes'][0]['text'], 'cross-file verified')

            # Create verified online backup and restore into an isolated path
            backup_file = run_backup(iso_db, backup_root)
            restore_db.write_bytes(backup_file.read_bytes())
            main.DB = restore_db
            main.sessions.clear()
            c3 = _client()
            self.assertEqual(c3.post('/api/auth/login', json=cred).status_code, 200)
            restored_case = c3.get(f'/api/cases/{cid}').json()
            self.assertIn('F02:26', restored_case['bookmarks'])
            self.assertEqual(restored_case['notes'][0]['text'], 'cross-file verified')
            after_sha = c3.get(f'/api/cases/{cid}/source/F05/verify').json()['sha256']
            self.assertEqual(before_sha, after_sha)
            self.assertTrue(c3.get(f'/api/cases/{cid}/manifest').json()['all_integrity_ok'])
        finally:
            main.DB = orig_db
            main.sessions.clear()
            main.sessions.update(orig_sessions)

    def test_historical_ml_baseline_disjoint(self):
        import numpy as np
        rng = np.random.default_rng(7)
        train = np.column_stack([
            np.log1p(rng.integers(1, 5, size=100)),
            np.log1p(rng.integers(1, 5, size=100)),
            np.log1p(rng.integers(1, 3, size=100)),
            np.log1p(rng.integers(20, 40, size=100)),
            np.log1p(rng.integers(1, 3, size=100)),
            np.zeros(100),
            np.log1p(np.ones(100)),
            np.sin(rng.uniform(0, 2 * np.pi, size=100)),
            np.cos(rng.uniform(0, 2 * np.pi, size=100)),
        ])
        events = sum([parse(n, b, f'F{i:02}', 0, 2026)[0] for i, (n, b) in enumerate(samples(), 1)], [])
        model = analyze(events, {'ml_mode': 'iforest_v1'}, train_matrix=train)
        self.assertTrue(model['enabled'])
        self.assertEqual(model['reference'], 'held-out')

        # Insufficient (<64) or wrong-width baselines must raise ValueError, never silently fall back
        with self.assertRaises(ValueError):
            analyze(events, {'ml_mode': 'iforest_v1'}, train_matrix=train[:20])
        with self.assertRaises(ValueError):
            analyze(events, {'ml_mode': 'iforest_v1'}, train_matrix=train[:, :5])

    def test_feedback_noisy_detector_and_benign_patterns(self):
        events = sum([parse(n, b, f'F{i:02}', 0, 2026)[0] for i, (n, b) in enumerate(samples(), 1)], [])
        analyze(events)
        r1_events = [e for e in events if 'R1' in e['rules']][:6]
        reviews = {e['id']: 'Benign' for e in r1_events[:5]}
        reviews[r1_events[5]['id']] = 'Confirmed'
        fb = ml_engine.compute_feedback(events, reviews)
        self.assertTrue(any(n['detector'] == 'R1' and n['false_positive_rate'] >= 0.5 for n in fb['noisy_detectors']))
        self.assertTrue(len(fb['benign_patterns']) >= 1)

    def test_per_case_acl_and_bulk_review(self):
        # Create analyst & viewer users
        analyst_cred = dict(name='acl_analyst', password='acl test analyst passphrase')
        viewer_cred = dict(name='acl_viewer', password='acl test viewer passphrase')
        self.a.post('/api/admin', json=dict(analyst_cred, role='analyst'))
        self.a.post('/api/admin', json=dict(viewer_cred, role='viewer'))

        sec_cid = self.a.post('/api/cases', json={'demo': True, 'name': 'Restricted case'}).json()['id']
        # Restrict case to nobody except admins
        r = self.a.post(f'/api/cases/{sec_cid}/access', json={'restricted': True, 'entries': []})
        self.assertEqual(r.status_code, 200)

        ca = _client()
        self.assertEqual(ca.post('/api/auth/login', json=analyst_cred).status_code, 200)
        self.assertNotIn(sec_cid, [x['id'] for x in ca.get('/api/cases').json()])
        self.assertEqual(ca.get(f'/api/cases/{sec_cid}').status_code, 403)
        self.assertEqual(ca.get(f'/api/cases/{sec_cid}/report/pdf').status_code, 403)

        # Grant read-only to analyst -> can view & verify, cannot write/download
        self.assertEqual(
            self.a.post(f'/api/cases/{sec_cid}/access', json={'restricted': True, 'entries': [{'username': 'acl_analyst', 'access': 'read'}]}).status_code,
            200,
        )
        self.assertEqual(ca.get(f'/api/cases/{sec_cid}').status_code, 200)
        self.assertEqual(ca.get(f'/api/cases/{sec_cid}/source/F01/verify').status_code, 200)
        self.assertEqual(ca.post(f'/api/cases/{sec_cid}', json={'op': 'note', 'text': 'nope'}).status_code, 403)
        self.assertEqual(ca.get(f'/api/cases/{sec_cid}/source/F01/download').status_code, 403)

        # Grant write to analyst -> can bulk-review & download
        self.assertEqual(
            self.a.post(f'/api/cases/{sec_cid}/access', json={'restricted': True, 'entries': [{'username': 'acl_analyst', 'access': 'write'}]}).status_code,
            200,
        )
        flagged_ids = [e['id'] for e in ca.get(f'/api/cases/{sec_cid}').json()['events'] if e['risk'] > 0][:3]
        br = ca.post(f'/api/cases/{sec_cid}/bulk-review', json={'events': flagged_ids, 'disposition': 'Confirmed'})
        self.assertEqual(br.status_code, 200)
        self.assertEqual(br.json()['updated'], 3)
        self.assertEqual(ca.get(f'/api/cases/{sec_cid}/source/F01/download').status_code, 200)

        # Viewer still blocked from restricted case
        cv = _client()
        self.assertEqual(cv.post('/api/auth/login', json=viewer_cred).status_code, 200)
        self.assertEqual(cv.get(f'/api/cases/{sec_cid}').status_code, 403)

    def test_admin_backup_verify_and_isolated_restore(self):
        orig_backup_dir = os.environ.get('TRACELENS_BACKUP_DIR')
        try:
            os.environ['TRACELENS_BACKUP_DIR'] = str(Path(TMP.name) / 'api_backups')
            created = self.a.post('/api/admin/backups', json={})
            self.assertEqual(created.status_code, 200)
            bid = created.json()['id']
            self.assertTrue(created.json()['ok'])

            listed = self.a.get('/api/admin/backups').json()['backups']
            self.assertTrue(any(b['id'] == bid for b in listed))

            verified = self.a.post(f'/api/admin/backups/{bid}/verify', json={})
            self.assertEqual(verified.status_code, 200)
            self.assertTrue(verified.json()['ok'])

            restored = self.a.post(f'/api/admin/backups/{bid}/restore-isolated', json={})
            self.assertEqual(restored.status_code, 200)
            self.assertTrue(restored.json()['ok'])
            self.assertTrue(restored.json()['restored_isolated'])
            self.assertTrue(restored.json()['ledger_valid'])
            self.assertGreaterEqual(restored.json()['verified_sources'], 5)
            self.assertEqual(restored.json()['failed_sources'], 0)
        finally:
            if orig_backup_dir is None:
                os.environ.pop('TRACELENS_BACKUP_DIR', None)
            else:
                os.environ['TRACELENS_BACKUP_DIR'] = orig_backup_dir

    def test_real_process_restart_persistence(self):
        import socket
        import subprocess
        import sys
        import time
        import httpx

        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('127.0.0.1', 0))
            port = s.getsockname()[1]

        url = f'http://127.0.0.1:{port}'
        headers = {'X-TraceLens': 'local'}
        env_home = Path(TMP.name) / 'real_proc_home'
        env_home.mkdir(parents=True, exist_ok=True)
        env = dict(os.environ, TRACELENS_HOME=str(env_home), TRACELENS_PORT=str(port), TRACELENS_NO_BROWSER='1')
        cred = dict(name='procadmin', password='real process restart passphrase')

        def start_srv():
            # Launch uvicorn directly so the real OS process restart test runs even before ui/out is built (e.g. CI backend step).
            proc = subprocess.Popen(
                [sys.executable, '-m', 'uvicorn', 'server.main:app', '--host', '127.0.0.1', '--port', str(port)],
                env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            )
            deadline = time.monotonic() + 25
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError('Server process exited prematurely')
                try:
                    r = httpx.get(url + '/api/me', headers=headers, timeout=1.5)
                    if r.status_code == 200:
                        return proc
                except httpx.HTTPError:
                    time.sleep(0.25)
            proc.terminate()
            raise RuntimeError('Server did not become ready in time')

        # Process 1: setup, import demo, bookmark, note, verify SHA-256
        p1 = start_srv()
        try:
            with httpx.Client(base_url=url, headers=headers, timeout=20.0) as h1:
                self.assertEqual(h1.post('/api/auth/setup', json=cred).status_code, 200)
                cid = h1.post('/api/cases', json={'demo': True}).json()['id']
                self.assertEqual(h1.post(f'/api/cases/{cid}', json={'op': 'bookmark', 'event': 'F02:26'}).status_code, 200)
                self.assertEqual(h1.post(f'/api/cases/{cid}', json={'op': 'note', 'event': 'F02:26', 'text': 'survived real restart'}).status_code, 200)
                sha_before = h1.get(f'/api/cases/{cid}/source/F05/verify').json()['sha256']
        finally:
            p1.terminate()
            p1.wait(timeout=10)

        # Process 2: fresh OS process on same vault — old session gone, persisted data intact
        p2 = start_srv()
        try:
            with httpx.Client(base_url=url, headers=headers, timeout=20.0) as h2:
                self.assertEqual(h2.get(f'/api/cases/{cid}').status_code, 401)
                self.assertEqual(h2.post('/api/auth/login', json=cred).status_code, 200)
                data = h2.get(f'/api/cases/{cid}').json()
                self.assertIn('F02:26', data['bookmarks'])
                self.assertEqual(data['notes'][0]['text'], 'survived real restart')
                sha_after = h2.get(f'/api/cases/{cid}/source/F05/verify').json()['sha256']
                self.assertEqual(sha_before, sha_after)
                self.assertTrue(data['history']['valid'])
        finally:
            p2.terminate()
            p2.wait(timeout=10)


if __name__ == '__main__':
    unittest.main()
