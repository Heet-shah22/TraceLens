import { useState } from 'react';
import { ArrowRight, Bookmark, ChevronLeft, ChevronRight, Search, Sparkles, X } from 'lucide-react';
import { Case, colors, EventRow, fmt, headline, History, stamp } from './model';
import { active } from './visuals';

export type Filter = Record<string, string>;

export type Mutate = (op: string, event?: string, text?: string) => Promise<boolean>;

export type Open = (id: string) => void;

export function Badge({
  value
}: {
  value: string;
}) {
  const color = colors[value];
  return <span className="badge" style={{
    color,
    backgroundColor: color + '18'
  }}>
    <i className="dot" style={{
      background: color
    }} />
    {value}
  </span>;
}

export function Table({
  c,
  rows,
  open,
  short = false
}: {
  c: Case;
  rows: EventRow[];
  open: Open;
  short?: boolean;
}) {
  return <div className="scroll">
    <table>
      <thead>
        <tr>
          <th>Time (UTC)</th>
          <th>{short ? 'Finding' : 'Activity'}</th>
          <th>Source IP</th>
          <th>Account</th>
          <th>Severity</th>
          {!short && <>
            <th>Risk</th>
            <th>Record</th>
          </>}
          <th />
        </tr>
      </thead>
      <tbody>
        {rows.map(e => <tr key={e.id} tabIndex={0} onKeyDown={ev => {
          if (ev.key === 'Enter') open(e.id);
        }} onClick={() => open(e.id)}>
         <td className="mono">{short ? e.time.slice(11, 19) : stamp(e.time)}</td>
         <td className="activityName">
           {headline(c, e)} {c.bookmarks.includes(e.id) && <Bookmark size={13} fill="#52e4bc" />}
           {c.reviews[e.id] && <small> · {c.reviews[e.id]}</small>}
         </td>
         <td className="mono">{e.ip || '—'}</td>
         <td>{e.user || '—'}</td>
         <td>
           <Badge value={e.severity} />
         </td>
         {!short && <>
           <td>{e.risk}</td>
           <td className="mono">{e.id}</td>
         </>}
         <td>
           <ChevronRight size={15} />
         </td>
       </tr>)}
      </tbody>
    </table>
    {!rows.length && <p className="empty">No matching events.</p>}
  </div>;
}

export function Timeline({
  c,
  initial,
  open
}: {
  c: Case;
  initial: Filter;
  open: Open;
}) {
  const [f, set] = useState(initial),
    [page, to] = useState(0),
    [sort, order] = useState(initial.risk ? 'Risk' : 'Newest');
  function update(key: string, value: string) {
    set({
      ...f,
      [key]: value
    });
    to(0);
  }
  const list = c.events.filter(e => {
    if (f.q && ![e.ip, e.user, e.action, e.message, e.status, e.id, headline(c, e), ...e.rules].join(' ').toLowerCase().includes(f.q.toLowerCase())) return false;
    if (f.level && e.severity !== f.level || f.source && e.source !== f.source || f.account && e.user !== f.account || f.address && e.ip !== f.address || f.ip && !e.ip) return false;
    if (f.from || f.to) {
      const ms = Date.parse(e.time);
      if (f.from && ms < Date.parse(f.from) || f.to && ms > Date.parse(f.to)) return false;
    }
    switch (f.risk) {
      case 'Active':
        return active(c, e);
      case 'Rules':
        return !!e.rules.length;
      case 'Model':
        return e.ml;
      case 'Both':
        return !!e.rules.length && e.ml;
      case 'Model only':
        return e.ml && !e.rules.length;
      case 'Saved':
        return c.bookmarks.includes(e.id);
      case 'Benign':
      case 'Confirmed':
        return c.reviews[e.id] === f.risk;
      default:
        return true;
    }
  });
  if (sort === 'Newest') list.reverse();
  if (sort === 'Risk') list.sort((a, b) => b.risk - a.risk || b.time.localeCompare(a.time));
  const p = Math.min(page, Math.max(0, Math.ceil(list.length / 25) - 1));
  return <section className="panel flush">
    <div className="filters">
      <label className="search">
       <Search size={16} />
       <input aria-label="Search events" placeholder="Search IP, account, text or rule" value={f.q || ''} onChange={e => update('q', e.target.value)} />
     </label>
      <select aria-label="Event subset" value={f.risk || ''} onChange={e => update('risk', e.target.value)}>
       <option value="">All events</option>
       {['Active', 'Rules', 'Model', 'Both', 'Model only', 'Saved', 'Confirmed', 'Benign'].map(k => <option key={k}>{k}</option>)}
     </select>
      <select aria-label="Severity" value={f.level || ''} onChange={e => update('level', e.target.value)}>
       <option value="">All severities</option>
       {Object.keys(colors).map(k => <option key={k}>{k}</option>)}
     </select>
      <select aria-label="Source" value={f.source || ''} onChange={e => update('source', e.target.value)}>
       <option value="">All files</option>
       {c.sources.map(s => <option key={s.id} value={s.id}>{s.name}</option>)}
     </select>
      <select aria-label="Sort" value={sort} onChange={e => {
        order(e.target.value);
        to(0);
      }}>
       {['Newest', 'Oldest', 'Risk'].map(s => <option key={s}>{s}</option>)}
     </select>
      <button className="textBtn" onClick={() => {
        set({});
        to(0);
      }}>Clear filters</button>
      <div className="dates">
       {['from', 'to'].map(k => <label key={k}>
         {k === 'from' ? 'From' : 'To'} UTC
         <input type="datetime-local" step="1" value={(f[k] || '').slice(0, 19)} onChange={e => update(k, e.target.value ? e.target.value + 'Z' : '')} />
       </label>)}
       {[f.address, f.account, f.ip ? 'With IP' : ''].filter(Boolean).map(s => <span className="tag" key={s}>{s}</span>)}
     </div>
    </div>
    <Table c={c} rows={list.slice(p * 25, p * 25 + 25)} open={open} />
    <div className="row pad">
     <span>{fmt(list.length)} matching events</span>
     <div className="flex items-center gap-3">
       <button className="secondary" aria-label="Previous page" disabled={!p} onClick={() => to(p - 1)}>
         <ChevronLeft size={14} />
       </button>
       {p + 1} / {Math.max(1, Math.ceil(list.length / 25))}
       <button className="secondary" aria-label="Next page" disabled={(p + 1) * 25 >= list.length} onClick={() => to(p + 1)}>
         <ChevronRight size={14} />
       </button>
     </div>
   </div>
  </section>;
}

export function Leads({
  c,
  open
}: {
  c: Case;
  open: Open;
}) {
  return <section className="panel">
    <h2 className="flex items-center gap-2">
      <Sparkles size={18} className="teal" />Investigation summary
    </h2>
    <p>{c.summary.text}</p>
    {c.summary.leads.map(l => <button className="lead" key={l.id} onClick={() => open(l.id)}>
     <b>{l.id}</b>
     {l.text}
     <ArrowRight size={15} />
   </button>)}
    <small>Local extractive ranking · Review each lead against the source.</small>
  </section>;
}

export function Ledger({
  history
}: {
  history: History;
}) {
  const [n, more] = useState(12);
  return <section className="panel">
    <div className="row">
      <h2>Activity ledger</h2>
      <span className={history.valid ? 'teal' : 'red'}>{history.valid ? 'Links verified' : 'Check failed'}</span>
    </div>
    {history.entries.slice(0, n).map(a => <div className="entry" key={a.seq}>
     <small>{stamp(a.time)} UTC · {a.actor}</small>
     <b>{a.action}</b>
     <div className="wrap">{a.detail}</div>
   </div>)}
    {history.entries.length > n && <button className="textBtn" onClick={() => more(n + 20)}>Show more</button>}
  </section>;
}

export function Notes({
  c,
  open,
  change,
  write,
  id = ''
}: {
  c: Case;
  open: Open;
  change: Mutate;
  write: boolean;
  id?: string;
}) {
  const [text, set] = useState('');
  const notes = c.notes.filter(n => !id || n.event === id);
  return <section className="panel">
    <h2>Investigation notes</h2>
    {write && <form onSubmit={async e => {
      e.preventDefault();
      if (await change('note', id, text)) set('');
    }}>
     <textarea maxLength={2000} required placeholder={id ? 'Add an observation about this event' : 'Add a case note'} value={text} onChange={e => set(e.target.value)} />
     <button className="primary" disabled={!text.trim()}>Save note</button>
   </form>}
    {!notes.length && <p>No notes recorded yet.</p>}
    {notes.map((n, i) => <div className="entry" key={i}>
     <small>{n.actor} · {stamp(n.time)} UTC</small>
     <div className="wrap">{n.text}</div>
     {n.event && <button className="textBtn" onClick={() => open(n.event)}>{n.event}</button>}
   </div>)}
  </section>;
}

export function Detail({
  c,
  id,
  open,
  write,
  change
}: {
  c: Case;
  id: string;
  open: Open;
  write: boolean;
  change: Mutate;
}) {
  const e = c.events.find(e => e.id === id)!;
  const s = c.sources.find(s => s.id === e.source)!;
  const saved = c.bookmarks.includes(id);
  return <div className="veil" onMouseDown={ev => {
    if (ev.target === ev.currentTarget) open('');
  }}>
    <aside className="detail stack" role="dialog" aria-label="Event details">
      <div className="row">
       <div className="eyebrow">EVENT  /  {id}</div>
       <button className="bare" aria-label="Close details" onClick={() => open('')}>
         <X size={20} />
       </button>
     </div>
      <h1>{headline(c, e)}</h1>
      <div className="row">
       <Badge value={e.severity} />
       <strong>{e.risk} / 100 risk</strong>
     </div>
      <section className="panel wrap">
       <div className="mono">{e.time}</div>
       <p>{e.ip || 'IP unavailable'} · {e.user || 'No account'}</p>
       <div>{e.message}</div>
       <p>{s.name} · Record {e.record}</p>
       <small>SHA-256 {s.sha256}</small>
     </section>
      <section className="panel">
       <h2>Detection rationale</h2>
       {e.rules.map(r => <div key={r} className="entry">
         <b>{r} · {c.catalog[r][0]} ({c.catalog[r][1]})</b>
         {r === 'R1' ? e.failures + ' failures in 5 minutes' : r === 'R2' ? 'At least ' + e.matching + ' earlier failures in 10 minutes' : r === 'R6' ? e.accounts + ' accounts in 5 minutes' : e.action + ' ' + e.status}
         <p>{c.catalog[r][2]}</p>
       </div>)}
       {!e.rules.length && <p>No rule matched.</p>}
       <p>Isolation Forest · {e.anomaly !== null ? e.anomaly + ' / threshold ' + c.model.threshold : 'Requires at least 64 events'}
       </p>
       {e.ml && <p>Unusual features relative to this case — {e.signals.join(', ')}. These are descriptive differences.</p>}
       <small>Highest rule score + 10 per additional rule + 10 for a model match, capped at 100. A model-only finding scores 30.
       </small>
       {!!e.context.length && <div className="flex gap-3 flex-wrap mt-3">
         {e.context.map(k => <button className="textBtn" key={k} onClick={() => open(k)}>{k}</button>)}
       </div>}
     </section>
      <div className="row">
       {write && <button className="secondary" onClick={() => change('bookmark', id)}>
         <Bookmark size={15} fill={saved ? 'currentColor' : 'none'} />
         {saved ? 'Remove bookmark' : 'Bookmark'}
       </button>}
       {!!e.risk && <select aria-label="Disposition" disabled={!write} value={c.reviews[id] || 'Open'} onChange={a => change('review', id, a.target.value)}>
         <option>Open</option>
         <option>Confirmed</option>
         <option>Benign</option>
       </select>}
     </div>
      <Notes key={id} c={c} id={id} write={write} change={change} open={open} />
    </aside>
  </div>;
}
