"""Transparent correlation rules and independent behavioral outlier ranking."""
from collections import Counter, defaultdict, deque
from datetime import datetime
import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.feature_extraction.text import TfidfVectorizer

RULES = {
    'R1': ('Repeated login failures', 55, 'Review rate limits and confirm whether the user was retrying.'),
    'R2': ('Success after failed logins', 90, 'Confirm the sign-in with the account owner and review active sessions.'),
    'R3': ('Access denied', 22, 'Check the requested resource and expected permissions.'),
    'R4': ('Sensitive account action', 45, 'Compare the account action with an approved change request.'),
    'R5': ('Privilege change', 75, 'Verify the grant with the system owner and review subsequent activity.'),
    'R6': ('Multiple accounts targeted', 72, 'Check shared gateways and review authentication across affected users.'),
    'ML': ('Behavioral outlier', 30, 'Compare this activity with an independent baseline before escalating.')
}
FEATURES = ['source frequency','account frequency','source and account frequency',
            'event type frequency','recent source activity','recent failures',
            'distinct accounts','hour sine','hour cosine']
LEVELS = ['Critical','High','Medium','Low']


def severity(s):
    return 'Critical' if s>=85 else 'High' if s>=65 else 'Medium' if s>=40 else 'Low' if s else 'Normal'


def analyze(events):
    events.sort(key=lambda e:(e['time'],e['source'],e['record']))
    ip_counts = Counter(e['ip'] for e in events)
    users = Counter(e['user'] for e in events)
    pairs = Counter((e['ip'],e['user']) for e in events)
    kinds = Counter(e['kind'] for e in events)
    attempts, matching, recent = (defaultdict(deque) for _ in range(3))
    names = defaultdict(Counter)
    features = []
    for e in events:
        ip, user, kind = e['ip'], e['user'], e['kind']
        t = datetime.fromisoformat(e['time'])
        now = t.timestamp()
        pair = (ip,user)
        failures, same, activity = attempts[ip], matching[pair], recent[ip]
        known = names[ip]
        while failures and failures[0][0]<now-300:
            _,who,_ = failures.popleft()
            if who:
                known[who]-=1
                if not known[who]:
                    del known[who]
        while same and same[0][0]<now-600:
            same.popleft()
        while activity and activity[0]<now-300:
            activity.popleft()
        activity.append(now)
        rules, context = [], []
        if kind=='failure' and ip:
            failures.append((now,user,e['id']))
            if user:
                same.append((now,e['id']))
                known[user]+=1
            if len(failures)>=5:
                rules.append('R1')
                context.extend(failures[-j][2] for j in range(2,6))
            if len(known)>=4:
                rules.append('R6')
                if 'R1' not in rules:
                    context.extend(row[2] for row in list(failures)[:-1])
        if kind=='success' and ip and user:
            if len(same)>=3:
                rules.append('R2')
                context.extend(x[1] for x in list(same)[-5:])
            same.clear()
        if kind in ('denied','account','privilege'):
            rules.append({'denied':'R3','account':'R4','privilege':'R5'}[kind])
        angle = 2*np.pi*(t.hour+t.minute/60)/24
        row = [ip_counts[ip] if ip else 0,users[user] if user else 0,
               pairs[pair] if ip and user else 0,kinds[kind],len(activity) if ip else 0,
               len(failures),len(known),np.sin(angle),np.cos(angle)]
        features.append(row)
        e.update(rules=rules,context=context,failures=len(failures),accounts=len(known),
                 matching=len(same) if kind!='success' else len(context),ml=False,anomaly=None,signals=[])
    model = dict(enabled=False,minimum=64,threshold=None,features=FEATURES,trees=96,seed=42)
    if len(events)>=64:
        x = np.asarray(features,dtype=float)
        x[:,:7] = np.log1p(x[:,:7])
        forest = IsolationForest(n_estimators=96,max_samples=min(256,len(x)),random_state=42,n_jobs=1)
        scores = -forest.fit(x).score_samples(x)
        threshold = max(0.57,float(np.quantile(scores,0.985)))
        model.update(enabled=True,threshold=round(threshold,6))
        deviations = np.abs(x-x.mean(axis=0))/(x.std(axis=0)+1e-8)
        for e,s,delta,row in zip(events,scores,deviations,features):
            e['anomaly']=round(float(s),6)
            e['ml']=bool(s>threshold)
            if e['ml']:
                e['signals']=[f'{FEATURES[i]} = {float(row[i]):g}' for i in delta.argsort()[::-1][:2]]
    for e in events:
        scores = [RULES[r][1] for r in e['rules']]
        risk = max(scores,default=0) + 10*max(0,len(scores)-1)
        if e['ml']:
            risk += 10 if scores else 30
        e.update(risk=min(100,risk),severity=severity(risk))
    return model


def title(e):
    return RULES[max(e['rules'],key=lambda r:RULES[r][1]) if e['rules'] else 'ML'][0] if e['risk'] else e['action'] or e['kind']


def summarize(events, reviews):
    """Select salient, diverse, source-grounded leads using TF-IDF and MMR."""
    flags = [e for e in events if e['risk']]
    queue = [e for e in flags if reviews.get(e['id'])!='Benign']
    counts = Counter(e['severity'] for e in queue)
    counts_by_rule = Counter(r for e in queue for r in e['rules']+(['ML'] if e['ml'] else []))
    candidates = {}
    for e in sorted(queue,key=lambda x:-x['risk']):
        candidates.setdefault((title(e),e['ip'],e['user']),e)
        if len(candidates)==250:
            break
    items = list(candidates.values())
    leads = []
    if items:
        vectors = TfidfVectorizer().fit_transform([f"{title(e)} {e['kind']} {e['ip']} {e['user']}" for e in items])
        sim = (vectors @ vectors.T).toarray()
        quality = np.array([e['risk']/100 for e in items])*.8+sim.mean(axis=0)*.2
        for _ in range(min(len(items),3)):
            i = int(quality.argmax())
            e = items[i]
            who = e['user'] or 'unidentified account'
            detail = {'R2':f" with at least {e['matching']} failures in ten minutes",
                      'R1':f" with {e['failures']} failures in five minutes",
                      'R6':f" across {e['accounts']} accounts"}.get(max(e['rules'],key=lambda r:RULES[r][1],default=''),'')
            leads.append(dict(id=e['id'],text=f"{title(e)}{detail} for {who} from {e['ip'] or 'an unknown source'} at {e['time'][:19].replace('T',' ')} UTC."))
            quality -= .45*sim[i]
            quality[i]=-100
    return dict(text=f"{len(events):,} events produced {len(flags):,} flagged records. {len(queue):,} remain after analyst review, including {counts['Critical']} critical and {counts['High']} high. {len(flags)-len(queue)} marked benign.",
                leads=leads,actions=[RULES[r][2] for r in sorted(counts_by_rule,key=lambda r:-RULES[r][1])],
                rules=sum(bool(e['rules']) for e in flags),ml=sum(e['ml'] for e in flags),
                both=sum(e['ml'] and bool(e['rules']) for e in flags),flagged=len(flags),
                levels={s:counts[s] for s in LEVELS},active=len(queue))
