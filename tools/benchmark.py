"""Reproducible synthetic throughput and controlled sensitivity experiment."""
import json
import platform
import random
import statistics
from pathlib import Path
from time import perf_counter
import sklearn
from server.demo import samples
from server.ingest import parse
from server.detect import analyze,summarize


def workload(n):
    times=[]
    for i in range(3):
        source=samples(size=n)
        start=perf_counter()
        events=[]
        for j,(name,data) in enumerate(source,1):
            events.extend(parse(name,data,f'F{j:02}',0,2026)[0])
        parsed=perf_counter()
        model=analyze(events)
        summary=summarize(events,{})
        end=perf_counter()
        assert len(events)==n
        times.append([round(parsed-start,4),round(end-parsed,4),round(end-start,4)])
    median=statistics.median(t[2] for t in times)
    return dict(events=n,seconds=times,median=median,per_second=round(n/median),
                bytes=sum(len(b) for _,b in source),threshold=model['threshold'],
                counts={k:summary[k] for k in ('rules','ml','both','flagged','levels')})


def experiment(seed):
    rng=random.Random(seed)
    rows,truth=[],set()
    def add(t,addr,user,action,status,positive=False):
        rows.append(dict(time=1700000000+t,ip=addr,user=user,action=action,status=status))
        if positive:
            truth.add(len(rows))
    for _ in range(1900):
        i=rng.randint(1,28)
        add(rng.randrange(86400),f'192.0.2.{i}',f'user{i}',rng.choice(['login','logout','file_read']),'success')
    for j in range(5):
        sec=6000*j+500
        for i in range(5):
            add(sec+i,f'198.51.100.{j+1}','office','login','failed')
        add(sec+10,f'198.51.100.{j+1}','office','login','success')
        add(sec+20,'192.0.2.4','user4','grant_admin','success')
        add(sec+40,'192.0.2.9','user9','http','403')
    for j in range(6):
        sec=7000*j+1200
        addr=f'203.0.113.{j+10}'
        for i in range(8):
            add(sec+10*i,addr,'staff','login','failed',True)
        add(sec+85,addr,'staff','login','success',True)
        add(sec+90,addr,'staff','grant_admin','success',True)
        add(sec+110,f'203.0.113.{j+80}','staff','file_read','success',True)
    events=parse('study.json',json.dumps(rows).encode(),'S')[0]
    analyze(events)
    rule={e['record'] for e in events if e['rules']}
    ml={e['record'] for e in events if e['ml']}
    def metrics(pred):
        tp=len(truth&pred)
        return dict(tp=tp,fp=len(pred-truth),fn=len(truth-pred),tn=len(rows)-len(pred|truth))
    return {k:metrics(p) for k,p in [('Rules',rule),('Forest',ml),('Union',rule|ml),('Both',rule&ml)]}


def study():
    runs=[experiment(i) for i in range(31,36)]
    result={}
    for k in runs[0]:
        counts={key:sum(r[k][key] for r in runs) for key in runs[0][k]}
        t,f,n=counts['tp'],counts['fp'],counts['fn']
        result[k]=dict(**counts,precision=round(t/max(1,t+f),4),recall=round(t/(t+n),4),
                       f1=round(2*t/(2*t+f+n),4))
    return result


if __name__=='__main__':
    metrics=dict(os=platform.system(),python=platform.python_version(),sklearn=sklearn.__version__,
                 timing=[workload(n) for n in (2319,10000,50000)],study=study())
    report=json.dumps(metrics,indent=2)
    print(report)
    Path('docs/benchmark.json').write_text(report+'\n',encoding='utf8')
