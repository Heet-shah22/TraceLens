"""Drive the real ASGI app over stdio for network-isolated Playwright runs."""
import base64
import json
import os
import sys
from tempfile import TemporaryDirectory
import traceback

with TemporaryDirectory() as folder:
    os.environ['TRACELENS_HOME']=folder
    from server.main import app
    from fastapi.testclient import TestClient
    with TestClient(app,base_url='http://localhost') as client:
        for line in sys.stdin:
            q=json.loads(line)
            try:
                client.cookies.clear()
                headers={k:v for k,v in q['headers'].items() if k in ('content-type','cookie','sec-fetch-site','x-tracelens')}
                r=client.request(q['method'],q['path'],content=base64.b64decode(q['data']),headers=headers)
                result=dict(status=r.status_code,headers={k:v for k,v in r.headers.items() if k not in
                    ('content-length','content-encoding','transfer-encoding')},body=base64.b64encode(r.content).decode())
            except Exception:
                traceback.print_exc(limit=5)
                result=dict(status=500,headers={},body='')
            print(json.dumps(dict(**result,id=q['id'])),flush=True)
