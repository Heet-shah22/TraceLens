"""Plaintext investigation exports (PDF, JSON, CSV) for authorized investigators."""
from __future__ import annotations

import csv
import io
import json
import re
from reportlab.lib.pagesizes import A4
from reportlab.lib.utils import simpleSplit
from reportlab.pdfgen.canvas import Canvas
from .detect import MITRE, RULES, title


def clean_cell(value):
    s = str(value)
    return "'" + s if s.lstrip().startswith(('=', '+', '-', '@')) or s.startswith(('\r', '\t', '\n')) else s


def export(case, fmt, actor, at):
    if fmt == 'json':
        manifest = [
            dict(
                id=s['id'],
                name=s['name'],
                format=s['format'],
                size=s['size'],
                count=s['count'],
                rejected=s['rejected'],
                sha256=s['sha256'],
                acquired_at=s.get('acquired_at', case['created']),
                provenance=s.get('provenance', ''),
                tags=s.get('tags', []),
            )
            for s in case['sources']
        ]
        return json.dumps(
            dict(
                schema_version='2.0',
                case=case,
                manifest=manifest,
                exported_by=actor,
                generated=at,
            ),
            ensure_ascii=False,
            indent=2,
        ).encode()
    if fmt == 'csv':
        buf = io.StringIO(newline='')
        w = csv.writer(buf)
        fields = [
            'id', 'source', 'record', 'time', 'ip', 'user', 'kind', 'action',
            'status', 'message', 'severity', 'risk', 'rules', 'anomaly', 'ml', 'context',
        ]
        w.writerow(fields + ['filename', 'sha256', 'bookmarked', 'disposition', 'incident_id'])
        manifest = {s['id']: s for s in case['sources']}
        event_incident = {}
        for inc in case.get('incidents', []):
            for eid in inc.get('events', []):
                event_incident.setdefault(eid, inc['id'])
        for e in case['events']:
            src = manifest[e['source']]
            w.writerow(
                [clean_cell(e.get(k, '') if not isinstance(e.get(k), list) else ' '.join(e.get(k, []))) for k in fields]
                + [
                    clean_cell(src['name']),
                    src['sha256'],
                    e['id'] in case['bookmarks'],
                    case['reviews'].get(e['id'], 'Open'),
                    event_incident.get(e['id'], ''),
                ]
            )
        return buf.getvalue().encode('utf-8-sig')
    return pdf(case, actor, at)


def _safe_text(s: str) -> str:
    return re.sub(r'[\x00-\x1f]+', ' ', str(s)).encode('cp1252', 'replace').decode('cp1252')


class _NumberedCanvas(Canvas):
    """Two-pass ReportLab canvas to print accurate 'Page X of Y' footers."""

    def __init__(self, *args, footer_left='', **kwargs):
        super().__init__(*args, **kwargs)
        self._saved_page_states = []
        self._footer_left = footer_left

    def showPage(self):
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self):
        # Flush the final active page before rendering Page X of Y footers.
        self._saved_page_states.append(dict(self.__dict__))
        total = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(total)
            super().showPage()
        super().save()

    def _draw_footer(self, total: int):
        self.setStrokeColorRGB(.82, .86, .90)
        self.setLineWidth(0.5)
        self.line(38, 40, 557, 40)
        self.setFillColorRGB(.32, .39, .45)
        self.setFont('Helvetica', 7.5)
        self.drawString(38, 27, _safe_text(self._footer_left))
        self.drawRightString(557, 27, f'Page {self._pageNumber} of {total}')


def pdf(case, actor, at):
    buf = io.BytesIO()
    width, height = A4
    footer_left = f"CONFIDENTIAL  |  TraceLens Case {case['id']}  |  Generated {at}  |  Authorized Defensive Review Only"
    c = _NumberedCanvas(buf, pagesize=A4, footer_left=footer_left)
    c.setTitle(f"TraceLens | Investigation Report - {case['id']}")
    c.setAuthor(actor)

    page_no, y = 0, 0
    sev_colors = {
        'Critical': (.90, .28, .37),
        'High': (.95, .58, .25),
        'Medium': (.83, .67, .20),
        'Low': (.29, .54, .92),
    }

    def page():
        nonlocal y, page_no
        if page_no:
            c.showPage()
        page_no += 1
        bar_h = 68 if page_no == 1 else 42
        bar_y = height - bar_h
        c.setFillColorRGB(.035, .051, .071)
        c.rect(0, bar_y, width, bar_h, fill=1, stroke=0)
        # Geometric TraceLens emblem
        c.setStrokeColorRGB(.388, .922, .769)
        c.setLineWidth(1.6)
        emblem_y = bar_y + bar_h / 2
        c.circle(46, emblem_y, 7.5, stroke=1, fill=0)
        c.setFillColorRGB(.388, .922, .769)
        c.circle(46, emblem_y, 2.6, stroke=0, fill=1)
        c.setFont('Helvetica-Bold', 16 if page_no == 1 else 12)
        c.drawString(60, emblem_y - (5 if page_no == 1 else 4), 'TraceLens')
        c.setFillColorRGB(.85, .89, .93)
        c.setFont('Helvetica', 8.5)
        c.drawRightString(width - 38, emblem_y - 3, 'DIGITAL FORENSICS  /  INVESTIGATION REPORT')
        y = bar_y - 26

    def ensure(space: float):
        if y - space < 52:
            page()

    def line(s, size=9.5, bold=False, accent=False, muted=False, indent=0, gap=3):
        nonlocal y
        font = 'Helvetica-Bold' if bold else 'Helvetica'
        txt = _safe_text(s)
        chunks = re.sub(r'\S{66,}', lambda m: ' '.join(m[0][i:i + 64] for i in range(0, len(m[0]), 64)), txt)
        avail = 519 - indent
        for part in simpleSplit(chunks, font, size, avail):
            ensure(size * 1.4)
            if accent:
                c.setFillColorRGB(.02, .42, .35)
            elif muted:
                c.setFillColorRGB(.35, .42, .50)
            else:
                c.setFillColorRGB(.09, .14, .20)
            c.setFont(font, size)
            c.drawString(38 + indent, y, part)
            y -= size * 1.35
        y -= gap

    def heading(text, num=None):
        nonlocal y
        ensure(102)
        y -= 10
        if num is not None:
            c.setFont('Helvetica-Bold', 8)
            c.setFillColorRGB(.02, .48, .40)
            c.drawString(38, y + 1, f'{num:02d}  /')
            c.setFont('Helvetica-Bold', 12.5)
            c.setFillColorRGB(.07, .12, .18)
            c.drawString(62, y, _safe_text(text))
        else:
            c.setFont('Helvetica-Bold', 12.5)
            c.setFillColorRGB(.07, .12, .18)
            c.drawString(38, y, _safe_text(text))
        y -= 6
        c.setStrokeColorRGB(.388, .922, .769)
        c.setLineWidth(1.2)
        c.line(38, y, 86, y)
        c.setStrokeColorRGB(.84, .88, .92)
        c.setLineWidth(0.6)
        c.line(86, y, width - 38, y)
        y -= 14

    def kpi_strip(items):
        nonlocal y
        ensure(58)
        card_w = (width - 76 - (len(items) - 1) * 8) / len(items)
        for i, (label, val, color) in enumerate(items):
            x0 = 38 + i * (card_w + 8)
            c.setFillColorRGB(.955, .968, .982)
            c.setStrokeColorRGB(.83, .87, .91)
            c.roundRect(x0, y - 42, card_w, 42, 4, fill=1, stroke=1)
            c.setFillColorRGB(*color)
            c.rect(x0, y - 42, 3, 42, fill=1, stroke=0)
            c.setFont('Helvetica', 7.5)
            c.setFillColorRGB(.35, .42, .50)
            c.drawString(x0 + 9, y - 14, _safe_text(label))
            c.setFont('Helvetica-Bold', 14)
            c.setFillColorRGB(.08, .13, .19)
            c.drawString(x0 + 9, y - 33, _safe_text(val))
        y -= 54

    def draw_bars(title_txt, rows, max_val=None):
        nonlocal y
        ensure(22 + len(rows) * 18)
        c.setFont('Helvetica-Bold', 9)
        c.setFillColorRGB(.15, .22, .29)
        c.drawString(38, y, _safe_text(title_txt))
        y -= 14
        top = max_val or max((v for _, v, _ in rows), default=1) or 1
        bar_x, bar_max_w = 135, 340
        for label, val, rgb in rows:
            ensure(18)
            c.setFont('Helvetica', 8.5)
            c.setFillColorRGB(.22, .29, .36)
            c.drawString(42, y, _safe_text(label))
            c.setFillColorRGB(.91, .94, .96)
            c.roundRect(bar_x, y - 2, bar_max_w, 9, 2, fill=1, stroke=0)
            w_val = max(2 if val > 0 else 0, bar_max_w * (val / top))
            if w_val:
                c.setFillColorRGB(*rgb)
                c.roundRect(bar_x, y - 2, w_val, 9, 2, fill=1, stroke=0)
            c.setFont('Helvetica-Bold', 8.5)
            c.setFillColorRGB(.09, .14, .20)
            c.drawString(bar_x + bar_max_w + 10, y, str(val))
            y -= 16
        y -= 6

    page()
    s = case['summary']
    an = case.get('analytics', {})
    cat = case.get('catalog', RULES)
    unique_ips = an.get('unique_ips', len({e['ip'] for e in case['events'] if e['ip']}))

    # Cover Metadata Header
    c.setFont('Helvetica-Bold', 20)
    c.setFillColorRGB(.06, .10, .15)
    c.drawString(38, y, _safe_text(case['name'])[:48])
    y -= 20
    dataset_kind = 'Synthetic Demonstration' if case.get('demo') else 'Authorized Imported Evidence'
    line(f"Case ID: {case['id']}   |   Status: {case.get('status', 'Closed' if case.get('closed') else 'Open')}   |   Dataset: {dataset_kind}", 9, muted=True, gap=2)
    line(f"Investigator: {actor}   |   Report Generated: {at}   |   Scope: {case['events'][0]['time']} to {case['events'][-1]['time']} UTC", 8.5, muted=True, gap=10)

    kpi_strip([
        ('TOTAL EVENTS', f"{len(case['events']):,}", (.29, .54, .92)),
        ('UNIQUE IPS', f"{unique_ips:,}", (.08, .66, .54)),
        ('FLAGGED', f"{s['flagged']:,}", (.92, .56, .22)),
        ('ACTIVE QUEUE', f"{s['active']:,}", (.90, .28, .37)),
        ('CRITICAL', f"{s['levels']['Critical']:,}", (.82, .16, .28)),
    ])

    heading('Executive summary', 1)
    line(s['text'], 9.5)
    line(f"Detection breakdown: {s['rules']} events matched rules, {s['ml']} matched the behavioral model, and {s['both']} matched both ({max(0, s['ml'] - s['both'])} model-only).", 9, muted=True)
    if s['leads']:
        line('Top evidence-linked leads (local TF-IDF + MMR ranking):', 9.5, bold=True, gap=2)
        for lead in s['leads']:
            line(f"[{lead['id']}] {lead['text']}", 9, indent=10, gap=2)
    line('Note: Findings are investigation leads, not proof of compromise. Corroborate account ownership and session records independently.', 8.5, muted=True)

    heading('Severity and detection distribution', 2)
    draw_bars('Active findings by severity', [(lvl, s['levels'][lvl], sev_colors[lvl]) for lvl in ['Critical', 'High', 'Medium', 'Low']])
    draw_bars('Raw detector overlap (pre-review)', [
        ('Rule-based', s['rules'], (.29, .54, .92)),
        ('Behavioral ML', s['ml'], (.08, .66, .54)),
        ('Both agree', s['both'], (.95, .58, .25)),
        ('Model only', max(0, s['ml'] - s['both']), (.52, .60, .68)),
    ])

    heading('Investigation scope and detection methodology', 3)
    cfg = case.get('config', {})
    line(f"Naive timestamps use UTC offset {case.get('offset', 0):+d} minutes; yearless SSH timestamps use reference year {case.get('year', 2026)}. Record IDs are 1-based per source file.", 9)
    ext_state = 'Enabled (R1-R12)' if cfg.get('extended_rules') else 'Core baseline (R1-R6)'
    custom_n = len(cfg.get('custom_rules', []))
    line(f"Rule profile: {ext_state}; Custom defensive rules: {custom_n}; Deduplication: {'Active' if cfg.get('deduplicate') else 'Tracked only'}.", 9)
    active_rule_ids = sorted({r for e in case['events'] for r in e['rules']})
    for rid in active_rule_ids[:14]:
        meta = cat.get(rid) or RULES.get(rid)
        if not meta:
            continue
        mitre = MITRE.get(rid)
        m_txt = f"  [MITRE {mitre['id']}]" if mitre else ''
        line(f"{rid} ({meta[1]}): {meta[0]}{m_txt}", 8.5, indent=8, gap=1)

    heading('Evidence inventory and SHA-256 fingerprints', 4)
    line('SHA-256 digests correspond to exact original bytes captured at ingestion. Originals are stored encrypted and unchanged.', 8.5, muted=True)
    for src in case['sources']:
        ensure(40)
        prov = f"  |  Source: {src['provenance']}" if src.get('provenance') else ''
        tags = f"  |  Tags: {', '.join(src['tags'])}" if src.get('tags') else ''
        line(f"{src['id']}  {src['name']}  ({src['format']}, {src['count']:,} accepted, {src['rejected']} rejected, {src['size']:,} bytes){prov}{tags}", 9, bold=True, gap=1)
        line(f"SHA-256: {src['sha256']}  |  Acquired: {src.get('acquired_at', case['created'])}", 8, muted=True, indent=10, gap=4)

    incidents = case.get('incidents', [])
    if incidents:
        heading('Cross-file incident clusters', 5)
        for inc in incidents[:12]:
            scope = 'Cross-file' if inc['cross_file'] else 'Single-file'
            line(f"{inc['id']}  {inc['headline']}  [{inc['severity']} | {inc['max_risk']}/100 | {scope} | {inc['count']} events]", 9, bold=True, gap=1)
            line(f"Span: {inc['start']} to {inc['end']}  |  Files: {', '.join(inc['sources'])}  |  IPs: {', '.join(inc['ips']) or 'n/a'}  |  Accounts: {', '.join(inc['accounts']) or 'n/a'}", 8, muted=True, indent=10, gap=3)

    heading('Key findings and supporting evidence', 6)
    chosen = set(case['bookmarks']) | set(case['reviews']) | {l['id'] for l in s['leads']}
    selected = [e for e in case['events'] if e['id'] in chosen]
    if not selected:
        selected = sorted([e for e in case['events'] if e['risk'] > 0], key=lambda x: (-x['risk'], x['time']))[:15]
        line('No analyst-selected records; displaying up to 15 highest-risk automated findings.', 8.5, muted=True)
    for e in selected[:60]:
        ensure(38)
        disp = case['reviews'].get(e['id'], 'Open')
        bm = '  [Bookmarked]' if e['id'] in case['bookmarks'] else ''
        line(f"{e['id']}  |  {e['time']}  |  {title(e, cat)}  |  {e['severity']} ({e['risk']}/100)  |  Status: {disp}{bm}", 8.8, bold=True, gap=1)
        ctx = ', '.join(e['context'][:8]) or 'none'
        line(f"IP: {e['ip'] or 'n/a'}  |  User: {e['user'] or 'n/a'}  |  Rules: {', '.join(e['rules']) or 'none'}  |  ML: {e['anomaly']}  |  Refs: {ctx}", 8, muted=True, indent=10, gap=1)
        line(f"Detail: {e['message'][:220]}", 8, indent=10, gap=4)

    heading('Machine learning observations', 7)
    m = case['model']
    if m.get('enabled'):
        line(f"Mode: {m.get('mode', 'iforest_v1')}  |  Reference: {m.get('reference', 'within-case')}  |  Trees: {m.get('trees', 96)}  |  Seed: {m.get('seed', 42)}  |  Threshold: {m.get('threshold')}", 9)
        line(f"Features ({len(m.get('features', []))}): {', '.join(m.get('features', []))}", 8.5, muted=True)
        line('Important research caveat: In controlled synthetic evaluation (10,030 events, 330 labeled positives), adding all baseline Isolation Forest alerts increased false positives from 100 to 187 without improving recall (54.5%). Treat model-only alerts as exploratory.', 8.5, muted=True)
    else:
        line('Behavioral model inactive (disabled or fewer than 64 events in case).', 9, muted=True)

    heading('Recommended defensive actions', 8)
    for act in s['actions'] or ['Preserve original files and verify coverage before closing the case.']:
        line(f"- {act}", 9, indent=6, gap=2)

    heading('Investigation notes', 9)
    for n in case['notes'][:60]:
        line(f"{n['time']}  |  {n['actor']}  |  {n['event'] or 'Case-level'}", 8.5, bold=True, gap=1)
        line(n['text'], 8.8, indent=10, gap=3)
    if not case['notes']:
        line('No investigation notes recorded.', 9, muted=True)

    heading('Investigation limitations', 10)
    for lim in [
        '1. Risk scores prioritize review; they are not calibrated probabilities of compromise.',
        '2. Local hash-linked audit history detects isolated row edits, not a full database rollback or external tampering.',
        '3. This report does not assert legal admissibility or replace an independent signed chain of custody.',
        '4. Clock skew, NAT/shared gateways, and legitimate administrative changes can produce false correlations.',
    ]:
        line(lim, 8.6, muted=True, indent=6, gap=2)

    heading('Chain-of-custody summary', 11)
    line(f"Ledger link verification at export: {'VALID' if case['history']['valid'] else 'CHECK FAILED'}   |   Head SHA-256: {case['history']['head']}", 8.0, muted=True, gap=2)
    for row in reversed(case['history']['entries'][:50]):
        line(f"#{row['seq']}  {row['time']}  |  {row['actor']}  |  {row['action']}  |  {row['detail'][:120]}", 7.3, indent=6, gap=0.6)

    c.save()
    return buf.getvalue()
