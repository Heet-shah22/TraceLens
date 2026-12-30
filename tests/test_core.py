import base64
import csv
import hashlib
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from server.ingest import timestamp,parse
from server.detect import analyze,summarize,severity
from server.demo import samples
from server import vault as v

TMP=tempfile.TemporaryDirectory()
os.environ['TRACELENS_HOME']=TMP.name
from server import main
from fastapi.testclient import TestClient

def client():
    return TestClient(main.app,base_url='http://localhost',headers={'x-tracelens':'local'})

def file(name,b):
    return dict(name=name,data=base64.b64encode(b).decode())

def rows(seq):
    data=[dict(timestamp=1700000000+sec,ip=ip,user=user,action=action,status=result)
          for sec,ip,user,action,result in seq]
    return parse('x.json',json.dumps(data).encode(),'F01')[0]

IP='192.0.2.40'
def failures(times):
    return [(t,IP,'jaya','login','failed') for t in times]

class Core(unittest.TestCase):
    def test_iso(self):
        self.assertEqual(timestamp('2026-01-01T00:01:00+05:30',0,2026),'2025-12-31T18:31:00.000000Z')
    def test_epoch(self):
        self.assertEqual(timestamp(1700000000,0,2001),timestamp('1700000000000',330,2026))
    def test_ssh(self):
        self.assertEqual(timestamp('Jan  3 06:10:13',330,2023),'2023-01-03T00:40:13.000000Z')
    def test_apache(self):
        raw=b'2001:db8::1 - - [18/Aug/2026:06:30:00 +0530] "GET / HTTP/1.1" 403 512'
        e=parse('access.log',raw,'x')[0][0]
        self.assertEqual((e['kind'],e['time'][11:16]),('denied','01:00'))
    def test_bad(self):
        for b in [b'',b'\x00',b'\xff',b'{}',b'not a log',b'[]',b'{"timestamp":"bad","status":"foo"}']:
            with self.assertRaises(ValueError):parse('a',b,'f')
    def test_partial(self):
        e,m=parse('x.jsonl',b'bad\n{"time":1700000000,"action":"login_failed"}\n{}','x')
        self.assertEqual((e[0]['id'],m['errors']),('x:2',[1,3]))
    def test_csv(self):
        x=b'\xef\xbb\xbftimestamp,user,message\n1700000000,b,"first\nsecond"\n'
        self.assertEqual(parse('a.csv',x,'f')[0][0]['message'],'first\nsecond')
    def test_cap(self):
        with self.assertRaises(ValueError): parse('a.csv',b'ts,message\n1700000000,a\n1700000001,b','f',capacity=1)
    def test_threshold(self):
        for end,flag in [(300,True),(301,False)]:
            e=rows(failures([0,1,2,3,end]))
            analyze(e)
            self.assertEqual('R1' in e[-1]['rules'],flag)
    def test_success(self):
        for t,who,match in [(600,'jaya',True),(601,'jaya',False),(4,'other',False)]:
            e=rows(failures([0,1,2])+[(t,IP,who,'login','success')])
            analyze(e)
            self.assertEqual('R2' in e[-1]['rules'],match)
    def test_spray(self):
        e=rows([(i,IP,str(i),'login','failed') for i in range(4)])
        analyze(e)
        self.assertEqual(e[-1]['rules'],['R6'])
    def test_severity(self):
        self.assertEqual([severity(i) for i in (0,1,40,65,85)],['Normal','Low','Medium','High','Critical'])
    def test_small(self):
        e=rows(failures(range(3)))
        self.assertFalse(analyze(e)['enabled'])
        self.assertEqual(summarize(e,{})['leads'],[])
    def test_demo(self):
        e=sum([parse(n,b,str(i),0,2026)[0] for i,(n,b) in enumerate(samples())],[])
        self.assertEqual(len(e),2319)
        self.assertTrue(analyze(e)['enabled'])
        self.assertEqual(set(r for a in e for r in a['rules']),{'R1','R2','R3','R4','R5','R6'})
        self.assertTrue(any(a['ip']=='192.0.2.222' and 'R2' in a['rules'] and a['context'][0].startswith('4:') for a in e))
        a=summarize(e,{})
        analyze(e)
        self.assertEqual(a,summarize(e,{}))
        self.assertEqual(a['flagged'],a['rules']+a['ml']-a['both'])

class Api(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        main.DB=Path(TMP.name)/'test.sqlite3'
        v.init(main.DB)
        cls.a=client()
        cls.cred=dict(name='lead',password='test only passphrase')
        assert cls.a.post('/api/auth/setup',json=cls.cred).status_code==200
        cls.raw=b'timestamp,ip,user,action,status,message\n1700000000,192.0.2.1,test,grant_admin,success,=private-marker\n'
        cls.batch=dict(name='sensitive-case',authorized=True,files=[file('special.csv',cls.raw)])
    def setUp(self):
        result=self.a.post('/api/cases',json=self.batch)
        self.cid=result.json()['id']
        self.url='/api/cases/'+self.cid
    def test_auth(self):
        b=client()
        self.assertEqual(b.get(self.url).status_code,401)
        self.assertEqual(b.post('/api/auth/setup',json=self.cred).status_code,409)
        self.assertEqual(b.post('/api/auth/login',json=dict(self.cred,password='wrong passphrase')).status_code,401)
        self.assertEqual(b.post('/api/auth/login',json=self.cred).status_code,200)
        b.post('/api/logout',json={})
        self.assertEqual(b.get(self.url).status_code,401)
    def test_block_cross_site(self):
        self.assertEqual(self.a.get(self.url,headers={'sec-fetch-site':'cross-site'}).status_code,403)
        self.assertEqual(self.a.get(self.url,headers={'host':'example.org'}).status_code,400)
    def test_viewer(self):
        cred=dict(name='visitor',password='only for tests 1234')
        self.a.post('/api/admin',json=dict(cred,role='viewer'))
        b=client()
        b.post('/api/auth/login',json=cred)
        self.assertEqual(b.get(self.url).status_code,200)
        for p in ['/api/admin',self.url+'/report/pdf',self.url+'/source/F01/download']:
            self.assertEqual(b.get(p).status_code,403)
        self.assertEqual(b.post(self.url,json={'op':'close'}).status_code,403)
        self.a.post('/api/admin/visitor/toggle',json={})
        self.assertEqual(b.get(self.url).status_code,401)
    def test_analyst(self):
        cred=dict(name='reviewer',password='only for tests 5678')
        self.a.post('/api/admin',json=dict(cred,role='analyst'))
        b=client()
        b.post('/api/auth/login',json=cred)
        self.assertEqual(b.get('/api/admin').status_code,403)
        self.assertEqual(b.post(self.url,json={'op':'note','text':'reviewed'}).status_code,200)
    def test_integrity(self):
        path=self.url+'/source/F01/'
        self.assertEqual(self.a.get(path+'verify').json()['sha256'],hashlib.sha256(self.raw).hexdigest())
        self.assertEqual(self.a.get(path+'download').content,self.raw)
        with v.connect(main.DB,True) as db:
            db.execute('UPDATE sources SET original=randomblob(80) WHERE case_id=?',(self.cid,))
        self.assertFalse(self.a.get(path+'verify').json()['ok'])
        self.assertEqual(self.a.get(path+'download').status_code,409)
    def test_atomic(self):
        before=len(self.a.get('/api/cases').json())
        for extra in [file('bad',b'broken'),file('duplicate.csv',self.raw)]:
            self.assertEqual(self.a.post('/api/cases',json=dict(self.batch,files=self.batch['files']+[extra])).status_code,422)
        self.assertEqual(len(self.a.get('/api/cases').json()),before)
    def test_unauthorized_data(self):
        self.assertEqual(self.a.post('/api/cases',json=dict(self.batch,authorized=False)).status_code,422)
    def test_review(self):
        for op,text in [('bookmark',''),('note','verified marker'),('review','Benign')]:
            self.assertEqual(self.a.post(self.url,json=dict(op=op,text=text,event='F01:1')).status_code,200)
        obj=self.a.get(self.url).json()
        self.assertEqual((obj['bookmarks'],obj['notes'][0]['text'],obj['summary']['active']),(['F01:1'],'verified marker',0))
        self.assertTrue(obj['history']['valid'])
        self.assertEqual(obj['summary']['flagged'],1)
    def test_close(self):
        for op,result in [('close',200),('note',409),('reopen',200),('note',200)]:
            self.assertEqual(self.a.post(self.url,json=dict(op=op,text='hello')).status_code,result)
    def test_exports(self):
        p=self.url+'/report/'
        self.assertTrue(self.a.get(p+'pdf').content.startswith(b'%PDF'))
        self.assertEqual(self.a.get(p+'json').json()['case']['events'][0]['message'],'=private-marker')
        rows=list(csv.DictReader(io.StringIO(self.a.get(p+'csv').content.decode('utf-8-sig'))))
        self.assertEqual(rows[0]['message'],"'=private-marker")
    def test_encrypted(self):
        for path in main.DB.parent.glob('test.sqlite3*'):
            for val in [b'sensitive-case',b'=private-marker',b'test only passphrase',b'special.csv']:
                self.assertNotIn(val,path.read_bytes())
    def test_invalid_secret_not_echoed(self):
        r=self.a.post('/api/auth/login',json={'name':'test','password':'short123'})
        self.assertEqual(r.status_code,422)
        self.assertNotIn('short123',r.text)
    def test_session_expiry(self):
        b=client()
        b.post('/api/auth/login',json=self.cred)
        main.sessions[b.cookies['tl']]['expires']=0
        self.assertEqual(b.get(self.url).status_code,401)
    def test_limit_signins(self):
        try:
            for _ in range(6):main.failed.append(main.time.monotonic())
            self.assertEqual(client().post('/api/auth/login',json=self.cred).status_code,429)
        finally:
            main.failed.clear()
    def test_original_after_review(self):
        self.a.post(self.url,json={'op':'bookmark','event':'F01:1'})
        self.a.post(self.url,json={'op':'review','event':'F01:1','text':'Confirmed'})
        self.assertEqual(self.a.get(self.url+'/source/F01/download').content,self.raw)
    def test_unknown_target(self):
        self.assertEqual(self.a.post(self.url,json={'op':'bookmark','event':'F99:9'}).status_code,422)
        self.assertEqual(self.a.get(self.url+'/source/F99/verify').status_code,404)
        self.assertEqual(self.a.get('/api/cases/missing/report/pdf').status_code,404)
    def test_case_isolation(self):
        cid=self.a.post('/api/cases',json=self.batch).json()['id']
        self.a.post(self.url,json={'op':'note','text':'only in one case'})
        self.assertFalse(self.a.get('/api/cases/'+cid).json()['notes'])
    def test_untrusted_host_and_header(self):
        plain=TestClient(main.app,base_url='http://127.0.0.1')
        self.assertEqual(plain.get('/api/me').status_code,403)
        self.assertEqual(self.a.get('/api/me').headers['cache-control'],'no-store')
    def test_full_demo(self):
        cid=self.a.post('/api/cases',json={'demo':True}).json()['id']
        obj=self.a.get('/api/cases/'+cid).json()
        self.assertEqual(obj['count'],2319)
        self.assertEqual(len(obj['sources']),5)
        matched=next(e for e in obj['events'] if e['id']=='F02:26')
        self.assertEqual(matched['context'],['F05:1','F05:2','F05:3'])
        self.assertIn('R2',matched['rules'])
    def test_ledger_tampering(self):
        key=os.urandom(32)
        path=Path(TMP.name)/'other.db'
        v.init(path)
        with v.connect(path,True) as db:
            v.record(db,key,'a','test')
            db.execute("UPDATE ledger SET digest='broken'")
            self.assertFalse(v.history(db,key)['valid'])

if __name__=='__main__':
    unittest.main()
