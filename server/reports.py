"""Plaintext downloads for the authorized investigator."""
import csv
import io
import json
import re
from reportlab.pdfgen.canvas import Canvas
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from .detect import title


def clean_cell(value):
    s = str(value)
    return "'"+s if s.lstrip().startswith(('=','+','-','@')) or s.startswith(('\r','\t','\n')) else s


def export(case, fmt, actor, at):
    if fmt=='json':
        return json.dumps(dict(case=case,exported_by=actor,generated=at),ensure_ascii=False,indent=2).encode()
    if fmt=='csv':
        buf = io.StringIO(newline='')
        w = csv.writer(buf)
        fields = ['id','source','record','time','ip','user','action','status','message','severity','risk','rules','anomaly','ml','context']
        w.writerow(fields+['filename','sha256','bookmarked','disposition'])
        manifest = {s['id']:s for s in case['sources']}
        for e in case['events']:
            src = manifest[e['source']]
            w.writerow([clean_cell(e[k] if not isinstance(e[k],list) else ' '.join(e[k])) for k in fields]+
                       [clean_cell(src['name']),src['sha256'],e['id'] in case['bookmarks'],case['reviews'].get(e['id'],'Open')])
        return buf.getvalue().encode('utf-8-sig')
    return pdf(case,actor,at)


def pdf(case,actor,at):
    buf = io.BytesIO()
    c = Canvas(buf,pagesize=A4)
    c.setTitle('TraceLens | Investigation report')
    page_no,y = 0,0
    def page():
        nonlocal y,page_no
        if page_no:
            c.showPage()
        page_no+=1
        c.setFillColorRGB(.045,.11,.16)
        c.rect(0,775,596,67,fill=1,stroke=0)
        c.setFont('Helvetica-Bold',16)
        c.setFillColorRGB(.36,.95,.78)
        c.drawString(38,801,'TraceLens')
        c.setFillColorRGB(.94,.96,.99)
        c.setFont('Helvetica',10)
        c.drawRightString(555,802,'DIGITAL FORENSICS    /    INVESTIGATION REPORT')
        c.setFillColorRGB(.32,.39,.45)
        c.setFont('Helvetica',8)
        c.drawString(38,28,'CONFIDENTIAL     /     CASE '+case['id']+'     /     '+at)
        c.drawRightString(555,28,str(page_no))
        y=743
    def line(s,size=10,bold=False,accent=False):
        nonlocal y
        font = 'Helvetica-Bold' if bold else 'Helvetica'
        s = re.sub(r'[\x00-\x1f]+',' ',str(s)).encode('cp1252','replace').decode('cp1252')
        chunks = re.sub(r'\S{66,}',lambda m:' '.join(m[0][i:i+64] for i in range(0,len(m[0]),64)),s)
        for text in simpleSplit(chunks,font,size,510):
            while c.stringWidth(text,font,size)>512:
                k=max(1,int(len(text)*510/c.stringWidth(text,font,size)))
                line(text[:k],size,bold,accent)
                text=text[k:]
            if y<54:
                page()
            c.setFillColorRGB(*((.015,.41,.35) if accent else (.085,.15,.21)))
            c.setFont(font,size)
            c.drawString(38,y,text)
            y-=size*1.36
        y-=4
    def heading(text):
        nonlocal y
        if y<115:
            page()
        y-=8
        line(text,13,True,True)
    page()
    s = case['summary']
    line(case['name'],19,True)
    line(f"Prepared by {actor}   /   {at}   /   {'Synthetic demonstration' if case['demo'] else 'Imported evidence'}")
    line(f"{case['events'][0]['time']} to {case['events'][-1]['time']}   /   All times UTC",9)
    heading('Executive summary')
    line(s['text'])
    line(f"Rules flagged {s['rules']} events. The model flagged {s['ml']}. Both flagged {s['both']}.")
    if not case['model']['enabled']:
        line('Model inactive. Fewer than 64 events.')
    for lead in s['leads']:
        line(f"[{lead['id']}] {lead['text']}")
    line('These are investigation leads. Account ownership, intent and compromise require independent corroboration.',9)
    heading('Recommended defensive actions')
    for a in s['actions'] or ['Preserve the original files and verify coverage before closing the case.']:
        line(a)
    heading('Evidence manifest')
    line(f"Naive timestamps use UTC offset {case['offset']:+d} minutes. Reference year {case['year']}. Record numbers start at one. Hashes refer to original bytes at ingestion.",9)
    for src in case['sources']:
        line(f"{src['id']}   {src['name']}   /   {src['format']}   /   {src['count']} accepted, {src['rejected']} rejected",10,True)
        line(f"SHA-256   {src['sha256']}",9)
    heading('Selected evidence')
    chosen = set(case['bookmarks'])|set(case['reviews'])|{l['id'] for l in s['leads']}
    for e in case['events']:
        if e['id'] in chosen:
            line(f"{e['id']}   {e['time']}   {title(e)}   {e['risk']}/100   {case['reviews'].get(e['id'],'Open')}",10,True)
            line(f"{e['ip']}   {e['user']}   {e['message']}   Rules {', '.join(e['rules']) or 'none'}   Related {', '.join(e['context']) or 'none'}",9)
    if not chosen:
        line('No selected records.')
    heading('Investigation notes')
    for n in case['notes']:
        line(f"{n['time']}   {n['actor']}   {n['event'] or 'Case'}   {n['text']}")
    if not case['notes']:
        line('No notes recorded.')
    heading('Chain of custody')
    line(f"Ledger links valid at export: {case['history']['valid']}. Complete ledger digests and normalized events are available in the JSON export.",9)
    for row in reversed(case['history']['entries']):
        line(f"{row['time']}   {row['actor']}   {row['action']}   {row['detail']}",9)
    c.save()
    return buf.getvalue()
