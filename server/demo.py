"""Seeded example across five independent UTC collections. No captured traffic."""
import csv
import io
import json
import random
from datetime import datetime,timezone,timedelta


def samples(seed=17, size=2319):
    rng = random.Random(seed)
    start = datetime(2026,8,18,tzinfo=timezone.utc)
    names = ['anika','rohan','meera','kabir','ishaan','kiara','aditi','arjun','lina','neel','sana','aarav']
    rows = []
    def add(sec,ip,user,action,status,msg=''):
        rows.append(dict(timestamp=(start+timedelta(seconds=sec)).isoformat(),ip=ip,
                         user=user,action=action,status=status,message=msg))
    for hour in [2,7,11,14,16,19,21]:
        base = hour*3600+rng.randrange(120,2400)
        ip = f'203.0.113.{hour+10}'
        target = names[hour%12]
        for i in range(9):
            add(base+i*17,ip,target if i>=3 else names[(hour+i+1)%12],'login','failed')
        if hour in (7,14,19):
            add(base+154,ip,target,'login','success')
            add(base+200,ip,target,'grant_admin','success','Granted administrator role')
        add(base+280,ip,target,'password_reset','success')
    access = []
    for i in range(38):
        at = start+timedelta(seconds=rng.randrange(86400))
        access.append(f'198.51.100.{i%7+31} - - [{at.strftime("%d")}/Aug/2026:{at:%H:%M:%S} +0000] "GET /staff/records HTTP/1.1" {403 if i%4==0 else 200} 512')
    ssh = [
        'Aug 18 14:58:00 edge sshd[912]: Failed password for lina from 192.0.2.222 port 3034 ssh2',
        'Aug 18 14:58:10 edge sshd[913]: Failed password for lina from 192.0.2.222 port 3035 ssh2',
        'Aug 18 14:58:20 edge sshd[914]: Failed password for lina from 192.0.2.222 port 3036 ssh2'
    ]
    add(14*3600+58*60+31,'192.0.2.222','lina','login','success','Session opened on engineering portal')
    while len(rows)+len(access)+len(ssh)<size:
        idx = rng.randrange(len(names))
        sec = int(rng.triangular(0,86399,52700)) if rng.random()<.92 else rng.randrange(86400)
        add(sec,f'192.0.2.{idx*6+rng.randrange(1,7)}',names[idx],
            rng.choice(['login','login','file_read','logout','page_view']),'success')
    for i in range(5,len(rows),79):
        rows[i].update(action='login',status='failed')
    out = io.StringIO(newline='')
    writer = csv.DictWriter(out,fieldnames=list(rows[0]))
    writer.writeheader()
    writer.writerows(rows[::3])
    return [('gateway.csv',out.getvalue().encode()),('identity.json',json.dumps(rows[1::3]).encode()),
            ('portal.jsonl','\n'.join(map(json.dumps,rows[2::3])).encode()),
            ('access.log','\n'.join(access).encode()),('auth.log','\n'.join(ssh).encode())]
