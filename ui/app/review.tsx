import { useMemo, useState } from 'react';
import { ArrowRight, Bookmark, ChevronLeft, ChevronRight, Code2, GitCommitHorizontal, Search, Sparkles, X } from 'lucide-react';
import { Case, colors, EventRow, fmt, headline, History, stamp } from './model';
import { active } from './visuals';

export type Filter = Record<string, string>;
export type Mutate = (op: string, event?: string, text?: string) => Promise<boolean>;
export type Open = (id: string) => void;

export function Badge({ value }: { value: string }) {
  const color = colors[value] || '#8393A7';
  return (
    <span className="badge" style={{ color, backgroundColor: color + '1E', border: `1px solid ${color}33` }}>
      <i className="dot" style={{ background: color }} />
      {value}
    </span>
  );
}

export function Table({
  c,
  rows,
  open,
  short = false,
}: {
  c: Case;
  rows: EventRow[];
  open: Open;
  short?: boolean;
}) {
  return (
    <div className="scroll">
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
              <th>Rules</th>
              <th>Record</th>
            </>}
            <th />
          </tr>
        </thead>
        <tbody>
          {rows.map(e => (
            <tr
              key={e.id}
              tabIndex={0}
              onKeyDown={ev => { if (ev.key === 'Enter' || ev.key === ' ') { ev.preventDefault(); open(e.id); } }}
              onClick={() => open(e.id)}
            >
              <td className="mono">{short ? e.time.slice(11, 19) : stamp(e.time)}</td>
              <td className="activityName">
                {headline(c, e)}{' '}
                {c.bookmarks.includes(e.id) && <Bookmark size={13} fill="#63EBC4" aria-label="Bookmarked" />}
                {c.reviews[e.id] && <small> · {c.reviews[e.id]}</small>}
              </td>
              <td className="mono">{e.ip || '—'}</td>
              <td>{e.user || '—'}</td>
              <td><Badge value={e.severity} /></td>
              {!short && <>
                <td>{e.risk}</td>
                <td className="mono">{[...e.rules, ...(e.ml ? ['ML'] : [])].join(', ') || '—'}</td>
                <td className="mono">{e.id}</td>
              </>}
              <td><ChevronRight size={15} aria-hidden="true" /></td>
            </tr>
          ))}
        </tbody>
      </table>
      {!rows.length && <p className="empty">No matching events.</p>}
    </div>
  );
}

export function useFilteredEvents(c: Case, f: Filter, sort: string) {
  return useMemo(() => {
    const q = (f.q || '').toLowerCase();
    const minRisk = f.minRisk ? Number(f.minRisk) : 0;
    const fromMs = f.from ? Date.parse(f.from) : NaN;
    const toMs = f.to ? Date.parse(f.to) : NaN;

    const list = c.events.filter(e => {
      if (q && ![e.ip, e.user, e.action, e.message, e.status, e.id, headline(c, e), ...e.rules].join(' ').toLowerCase().includes(q)) return false;
      if (f.level && e.severity !== f.level) return false;
      if (f.source && e.source !== f.source) return false;
      if (f.kind && e.kind !== f.kind) return false;
      if (f.rule && !(f.rule === 'ML' ? e.ml : e.rules.includes(f.rule))) return false;
      if (f.account && e.user !== f.account) return false;
      if (f.address && e.ip !== f.address) return false;
      if (f.ip && !e.ip) return false;
      if (minRisk > 0 && e.risk < minRisk) return false;
      if (f.saved === 'yes' && !c.bookmarks.includes(e.id)) return false;
      if (f.review) {
        const cur = c.reviews[e.id] || 'Open';
        if (cur !== f.review) return false;
      }
      if (!Number.isNaN(fromMs) || !Number.isNaN(toMs)) {
        const ms = Date.parse(e.time);
        if (!Number.isNaN(fromMs) && ms < fromMs) return false;
        if (!Number.isNaN(toMs) && ms > toMs) return false;
      }
      switch (f.risk) {
        case 'Active': return active(c, e);
        case 'Rules': return !!e.rules.length;
        case 'Model': return e.ml;
        case 'Both': return !!e.rules.length && e.ml;
        case 'Model only': return e.ml && !e.rules.length;
        case 'Saved': return c.bookmarks.includes(e.id);
        case 'Benign':
        case 'Confirmed': return c.reviews[e.id] === f.risk;
        default: return true;
      }
    });

    if (sort === 'Newest') list.reverse();
    if (sort === 'Risk') list.sort((a, b) => b.risk - a.risk || b.time.localeCompare(a.time));
    return list;
  }, [c, f, sort]);
}

export function Timeline({
  c,
  initial,
  open,
  mode = 'table',
  onBulkReview,
}: {
  c: Case;
  initial: Filter;
  open: Open;
  mode?: 'table' | 'visual';
  onBulkReview?: (ids: string[], disposition: 'Open' | 'Benign' | 'Confirmed') => void;
}) {
  const [f, set] = useState(initial);
  const [page, to] = useState(0);
  const [sort, order] = useState(initial.risk ? 'Risk' : mode === 'visual' ? 'Oldest' : 'Newest');
  const [showJson, setShowJson] = useState(false);

  const pageSize = 25;
  const list = useFilteredEvents(c, f, sort);
  const p = Math.min(page, Math.max(0, Math.ceil(list.length / pageSize) - 1));
  const slice = list.slice(p * pageSize, p * pageSize + pageSize);

  const ruleOptions = useMemo(() => {
    const s = new Set<string>();
    for (const e of c.events) {
      e.rules.forEach(r => s.add(r));
      if (e.ml) s.add('ML');
    }
    return [...s].sort();
  }, [c.events]);

  function update(key: string, value: string) {
    set({ ...f, [key]: value });
    to(0);
  }

  return (
    <section className="panel flush">
      <div className="filters">
        <label className="search">
          <Search size={15} aria-hidden="true" />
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
          {c.sources.map(s => <option key={s.id} value={s.id}>{s.id} · {s.name}</option>)}
        </select>
        <select aria-label="Event type" value={f.kind || ''} onChange={e => update('kind', e.target.value)}>
          <option value="">All types</option>
          {['failure', 'success', 'denied', 'account', 'privilege', 'other'].map(k => <option key={k} value={k}>{k}</option>)}
        </select>
        <select aria-label="Detection rule" value={f.rule || ''} onChange={e => update('rule', e.target.value)}>
          <option value="">All rules</option>
          {ruleOptions.map(r => <option key={r} value={r}>{r}</option>)}
        </select>
        <select aria-label="Review status" value={f.review || ''} onChange={e => update('review', e.target.value)}>
          <option value="">Any status</option>
          {['Open', 'Confirmed', 'Benign'].map(k => <option key={k}>{k}</option>)}
        </select>
        <select aria-label="Minimum risk" value={f.minRisk || ''} onChange={e => update('minRisk', e.target.value)}>
          <option value="">Any risk</option>
          <option value="20">Risk &ge; 20</option>
          <option value="40">Risk &ge; 40</option>
          <option value="65">Risk &ge; 65</option>
          <option value="85">Risk &ge; 85</option>
        </select>
        <select aria-label="Sort" value={sort} onChange={e => { order(e.target.value); to(0); }}>
          {['Newest', 'Oldest', 'Risk'].map(s => <option key={s}>{s}</option>)}
        </select>
        <button className="textBtn" onClick={() => { set({}); to(0); }}>Clear filters</button>
        <div className="dates">
          {['from', 'to'].map(k => (
            <label key={k}>
              {k === 'from' ? 'From' : 'To'} UTC
              <input type="datetime-local" step="1" value={(f[k] || '').slice(0, 19)} onChange={e => update(k, e.target.value ? e.target.value + 'Z' : '')} />
            </label>
          ))}
          <label className="check" style={{ fontSize: 12 }}>
            <input type="checkbox" checked={f.saved === 'yes'} onChange={e => update('saved', e.target.checked ? 'yes' : '')} />
            Bookmarked only
          </label>
          {mode === 'table' && (
            <button className="secondary" style={{ marginLeft: 'auto', minHeight: 30, padding: '4px 10px', fontSize: 12 }} onClick={() => setShowJson(!showJson)}>
              <Code2 size={13} />{showJson ? 'Table view' : 'JSON preview'}
            </button>
          )}
          {[f.address, f.account, f.ip ? 'With IP' : ''].filter(Boolean).map(s => <span className="tag mintTag" key={s}>{s}</span>)}
        </div>
      </div>

      {showJson ? (
        <div className="pad">
          <pre className="jsonBox">{JSON.stringify(slice, null, 2)}</pre>
        </div>
      ) : mode === 'visual' ? (
        <div className="pad">
          {!slice.length ? <p className="empty">No matching events.</p> : (
            <div className="rail">
              {slice.map(e => {
                const src = c.sources.find(s => s.id === e.source);
                const cls = e.severity === 'Critical' ? 'crit' : e.severity === 'High' ? 'high' : e.severity === 'Medium' ? 'med' : '';
                return (
                  <button key={e.id} className={`railItem ${cls}`} onClick={() => open(e.id)}>
                    <div className="row" style={{ gap: 8 }}>
                      <div className="meta" style={{ marginTop: 0 }}>
                        <span className="mono teal">{e.time}</span>
                        <span className="tag">{e.source} · {src?.name}</span>
                        {e.context.length > 0 && (
                          <span className="tag orangeTag">
                            <GitCommitHorizontal size={11} />{e.context.length} linked
                          </span>
                        )}
                      </div>
                      <Badge value={e.severity} />
                    </div>
                    <div className="row" style={{ marginTop: 6 }}>
                      <strong>{headline(c, e)}</strong>
                      <span className="mono">{e.ip || 'no IP'} · {e.user || 'no account'}</span>
                    </div>
                    <div className="faint wrap" style={{ marginTop: 4 }}>{e.message}</div>
                  </button>
                );
              })}
            </div>
          )}
        </div>
      ) : (
        <Table c={c} rows={slice} open={open} />
      )}

      <div className="row pad" style={{ borderTop: '1px solid #1C2632', gap: 10 }}>
        <div className="actions">
          <span className="faint">{fmt(list.length)} matching events</span>
          {onBulkReview && slice.some(e => e.risk > 0) && (
            <>
              <button
                className="secondary"
                style={{ minHeight: 28, padding: '3px 9px', fontSize: 11.5 }}
                onClick={() => onBulkReview(slice.filter(e => e.risk > 0).map(e => e.id), 'Confirmed')}
              >
                Confirm page
              </button>
              <button
                className="secondary"
                style={{ minHeight: 28, padding: '3px 9px', fontSize: 11.5 }}
                onClick={() => onBulkReview(slice.filter(e => e.risk > 0).map(e => e.id), 'Benign')}
              >
                Mark page benign
              </button>
            </>
          )}
        </div>
        <div className="flex items-center gap-3">
          <button className="secondary" aria-label="Previous page" disabled={!p} onClick={() => to(p - 1)}>
            <ChevronLeft size={14} />
          </button>
          <span className="mono">{p + 1} / {Math.max(1, Math.ceil(list.length / pageSize))}</span>
          <button className="secondary" aria-label="Next page" disabled={(p + 1) * pageSize >= list.length} onClick={() => to(p + 1)}>
            <ChevronRight size={14} />
          </button>
        </div>
      </div>
    </section>
  );
}

export function Leads({ c, open }: { c: Case; open: Open }) {
  return (
    <section className="panel">
      <div className="row">
        <h2 className="flex items-center gap-2">
          <Sparkles size={17} className="teal" />Investigation summary
        </h2>
        <span className="tag">Offline TF-IDF + MMR</span>
      </div>
      <p>{c.summary.text}</p>
      {c.summary.leads.map(l => (
        <button className="lead" key={l.id} onClick={() => open(l.id)}>
          <b>{l.id}</b>
          <span>{l.text}</span>
          <ArrowRight size={15} aria-hidden="true" />
        </button>
      ))}
      <small>Local extractive ranking · No external AI receives evidence · Verify every lead against original sources.</small>
    </section>
  );
}

export function Ledger({ history, title = 'Activity ledger' }: { history: History; title?: string }) {
  const [n, more] = useState(20);
  const [q, setQ] = useState('');
  const [actionFilter, setActionFilter] = useState('');

  const actions = useMemo(() => [...new Set(history.entries.map(e => e.action))].sort(), [history.entries]);
  const filtered = useMemo(() => history.entries.filter(e => {
    if (actionFilter && e.action !== actionFilter) return false;
    if (q && ![e.actor, e.action, e.detail, e.digest, e.time].join(' ').toLowerCase().includes(q.toLowerCase())) return false;
    return true;
  }), [history.entries, q, actionFilter]);

  return (
    <section className="panel stack">
      <div className="row">
        <h2>{title}</h2>
        <span className={history.valid ? 'tag mintTag' : 'tag redTag'}>
          {history.valid ? 'Hash links verified' : 'Integrity check failed'}
        </span>
      </div>
      <div className="mono wrap" style={{ fontSize: 11 }}>Head SHA-256: {history.head}</div>
      <div className="row" style={{ gap: 8 }}>
        <label className="search">
          <Search size={14} aria-hidden="true" />
          <input aria-label="Search ledger" placeholder="Search actor, action, digest or detail" value={q} onChange={e => setQ(e.target.value)} />
        </label>
        <select aria-label="Filter action" value={actionFilter} onChange={e => setActionFilter(e.target.value)}>
          <option value="">All actions</option>
          {actions.map(a => <option key={a} value={a}>{a}</option>)}
        </select>
      </div>
      <div>
        {filtered.slice(0, n).map(a => (
          <div className="entry" key={a.seq}>
            <div className="row">
              <b>#{a.seq} · {a.action}</b>
              <small>{stamp(a.time)} UTC · {a.actor}</small>
            </div>
            <div className="wrap">{a.detail || '—'}</div>
            <div className="mono wrap" style={{ fontSize: 10.5, marginTop: 4, color: '#70849A' }}>
              sha256: {a.digest}
            </div>
          </div>
        ))}
        {!filtered.length && <p className="empty">No matching audit records.</p>}
      </div>
      {filtered.length > n && (
        <button className="textBtn" onClick={() => more(n + 25)}>Show more ({filtered.length - n} remaining)</button>
      )}
      <small>Limitation: Local hash-linked history detects isolated row edits, not a full database rollback or external tampering. No external timestamp authority is attached.</small>
    </section>
  );
}

export function Notes({
  c,
  open,
  change,
  write,
  id = '',
}: {
  c: Case;
  open: Open;
  change: Mutate;
  write: boolean;
  id?: string;
}) {
  const [text, set] = useState('');
  const [q, setQ] = useState('');
  const notes = c.notes.filter(n => (!id || n.event === id) && (!q || `${n.text} ${n.actor} ${n.event}`.toLowerCase().includes(q.toLowerCase())));

  return (
    <section className="panel">
      <div className="row">
        <h2>Investigation notes</h2>
        {!id && (
          <label className="search" style={{ maxWidth: 260 }}>
            <Search size={14} aria-hidden="true" />
            <input aria-label="Search notes" placeholder="Search notes" value={q} onChange={e => setQ(e.target.value)} />
          </label>
        )}
      </div>
      {write && (
        <form onSubmit={async e => {
          e.preventDefault();
          if (await change('note', id, text)) set('');
        }}>
          <textarea maxLength={2000} required placeholder={id ? 'Add an observation about this event' : 'Add a case note'} value={text} onChange={e => set(e.target.value)} />
          <button className="primary" disabled={!text.trim()}>Save note</button>
        </form>
      )}
      {!notes.length && <p>No notes recorded yet.</p>}
      {notes.map((n, i) => (
        <div className="entry" key={i}>
          <small>{n.actor} · {stamp(n.time)} UTC</small>
          <div className="wrap">{n.text}</div>
          {n.event && <button className="textBtn" onClick={() => open(n.event)}>{n.event}</button>}
        </div>
      ))}
    </section>
  );
}

export function Detail({
  c,
  id,
  open,
  write,
  change,
}: {
  c: Case;
  id: string;
  open: Open;
  write: boolean;
  change: Mutate;
}) {
  const e = c.events.find(ev => ev.id === id);
  if (!e) return null;
  const s = c.sources.find(src => src.id === e.source);
  const saved = c.bookmarks.includes(id);
  const inc = (c.incidents || []).find(cl => cl.events.includes(id));

  return (
    <div className="veil" onMouseDown={ev => { if (ev.target === ev.currentTarget) open(''); }}>
      <aside className="detail stack" role="dialog" aria-label="Event details">
        <div className="detailHead">
          <div className="row">
            <div className="eyebrow">FINDING  /  FND-{c.id.slice(0, 6)}-{id}</div>
            <button className="bare" aria-label="Close details" onClick={() => open('')}>
              <X size={20} />
            </button>
          </div>
          <h1>{headline(c, e)}</h1>
          <div className="row" style={{ marginTop: 10 }}>
            <Badge value={e.severity} />
            <strong>{e.risk} / 100 risk</strong>
            {inc && <span className="tag orangeTag">{inc.id}</span>}
          </div>
        </div>

        <section className="subcard wrap stack" style={{ gap: 6 }}>
          <div className="mono teal">{e.time}</div>
          <div>{e.ip || 'IP unavailable'} · {e.user || 'No account'} · <span className="tag">{e.kind}</span></div>
          <div>{e.message}</div>
          {e.duplicate_of && <small className="orange">Duplicate normalized record of {e.duplicate_of}</small>}
          <small>{s?.name || e.source} · Record {e.record}</small>
          <div className="mono wrap" style={{ fontSize: 10.5 }}>SHA-256 {s?.sha256}</div>
        </section>

        <section className="subcard stack" style={{ gap: 8 }}>
          <h2>Detection rationale</h2>
          {e.rules.map(r => {
            const meta = c.catalog[r];
            const mitre = c.mitre?.[r];
            return (
              <div key={r} className="entry" style={{ marginTop: 0 }}>
                <div className="row">
                  <b>{r} · {meta?.[0] || r} ({meta?.[1] || 0})</b>
                  {mitre && <span className="tag">{mitre.id}</span>}
                </div>
                <small>
                  {r === 'R1' ? `${e.failures} failures in window` :
                    r === 'R2' ? `At least ${e.matching} earlier failures in window` :
                      r === 'R6' ? `${e.accounts} distinct accounts in window` :
                        `${e.action} ${e.status}`}
                </small>
                <p style={{ margin: '4px 0' }}>{meta?.[2]}</p>
                {mitre && <small className="faint">{mitre.tactic}: {mitre.name} — {mitre.note}</small>}
              </div>
            );
          })}
          {!e.rules.length && <p style={{ margin: 0 }}>No rule matched.</p>}
          <div className="entry">
            <b>Behavioral model ({c.model.mode || 'iforest_v1'})</b>
            <small>
              {e.anomaly !== null ? `Score ${e.anomaly} / threshold ${c.model.threshold}` : 'Inactive (below 64 events or disabled)'}
            </small>
            {e.ml && <p style={{ margin: '4px 0' }}>Unusual relative to reference: {e.signals.join(', ')}</p>}
            {e.feature_deltas && e.feature_deltas.length > 0 && (
              <div className="barList">
                {e.feature_deltas.map(d => (
                  <div key={d.feature}>
                    <div className="barHead"><span className="barLabel">{d.feature} = {d.value}</span><span className="mono">z={d.z}</span></div>
                    <div className="barTrack"><div className="barFill warn" style={{ width: `${Math.min(100, d.z * 16)}%` }} /></div>
                  </div>
                ))}
              </div>
            )}
          </div>
          <small>Highest rule score + 10 per additional rule + 10 for a model match (cap 100). Model-only scores 30. Review priority only — not probability of compromise.</small>
          {!!e.context.length && (
            <div style={{ marginTop: 4 }}>
              <small style={{ display: 'block', marginBottom: 6 }}>Supporting cross-file evidence references:</small>
              <div className="flex gap-2 flex-wrap">
                {e.context.map(k => (
                  <button className="tag mintTag" key={k} onClick={() => open(k)}>{k}</button>
                ))}
              </div>
            </div>
          )}
        </section>

        <div className="row">
          {write && (
            <button className="secondary" onClick={() => change('bookmark', id)}>
              <Bookmark size={15} fill={saved ? 'currentColor' : 'none'} />
              {saved ? 'Remove bookmark' : 'Bookmark'}
            </button>
          )}
          {!!e.risk && (
            <select aria-label="Disposition" disabled={!write} value={c.reviews[id] || 'Open'} onChange={a => change('review', id, a.target.value)}>
              <option>Open</option>
              <option>Confirmed</option>
              <option>Benign</option>
            </select>
          )}
        </div>

        <Notes key={id} c={c} id={id} write={write} change={change} open={open} />
      </aside>
    </div>
  );
}
