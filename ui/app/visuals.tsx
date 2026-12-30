import { useMemo, useState } from 'react';
import { Area, AreaChart, CartesianGrid, Cell, ComposedChart, Line, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, ArrowUpRight, CheckCircle2, Globe2, LockKeyhole, ShieldAlert, ShieldCheck, TriangleAlert, UserX } from 'lucide-react';
import { Case, colors, EventRow, fmt, pct } from './model';

type Jump = (filters: Record<string, string>) => void;

export const active = (c: Case, e: EventRow) => e.risk > 0 && c.reviews[e.id] !== 'Benign';

export function bins(c: Case, n: number) {
  if (!c.events.length) return [];
  const first = Date.parse(c.events[0].time);
  const last = Date.parse(c.events.at(-1)!.time);
  const width = Math.max(1, Math.ceil((last - first + 1) / n));
  const long = last - first >= 86400000;
  const data = Array.from({ length: n }, (_, i) => {
    const from = first + i * width;
    const iso = new Date(from).toISOString();
    return {
      time: long ? iso.slice(5, 16).replace('T', ' ') : iso.slice(11, last - first < 3600000 ? 19 : 16),
      from: new Date(from).toISOString(),
      to: new Date(from + width - 1).toISOString(),
      Events: 0,
      Flagged: 0,
      Critical: 0,
      Failures: 0,
      IPs: new Set<string>(),
    };
  });
  for (const e of c.events) {
    const idx = Math.min(n - 1, Math.max(0, Math.floor((Date.parse(e.time) - first) / width)));
    const b = data[idx];
    b.Events++;
    if (e.ip) b.IPs.add(e.ip);
    if (e.kind === 'failure') b.Failures++;
    if (active(c, e)) {
      b.Flagged++;
      if (e.severity === 'Critical') b.Critical++;
    }
  }
  return data.map(b => ({ ...b, Addresses: b.IPs.size }));
}

export const tipStyle = {
  backgroundColor: '#131D27',
  border: '1px solid #304152',
  borderRadius: 9,
  color: '#F2F5F8',
  fontSize: 12,
};

export function Stats({ c, jump }: { c: Case; jump: Jump }) {
  const data = useMemo(() => bins(c, 24), [c]);
  const uniqueIps = c.analytics?.unique_ips ?? new Set(c.events.map(e => e.ip).filter(Boolean)).size;
  const failedLogins = c.analytics?.failed_logins ?? c.events.filter(e => e.kind === 'failure').length;
  const reviewedCount = c.analytics?.reviewed_count ?? 0;
  const reviewPct = c.analytics?.review_progress ?? (c.summary.flagged ? 0 : 1);

  const cards = [
    { name: 'Total events', icon: Activity, n: fmt(c.count), key: 'Events', color: '#5999FF', sub: `${c.sources.length} files`, filter: {} },
    { name: 'Unique IPs', icon: Globe2, n: fmt(uniqueIps), key: 'Addresses', color: '#63EBC4', sub: 'Normalized v4/v6', filter: { ip: 'yes' } },
    { name: 'Flagged events', icon: ShieldAlert, n: fmt(c.summary.active), key: 'Flagged', color: '#FFAE57', sub: `${fmt(c.summary.flagged)} pre-review`, filter: { risk: 'Active' } },
    { name: 'Critical events', icon: TriangleAlert, n: fmt(c.summary.levels.Critical), key: 'Critical', color: '#FF5263', sub: 'Risk >= 85', filter: { level: 'Critical', risk: 'Active' } },
    { name: 'Failed logins', icon: UserX, n: fmt(failedLogins), key: 'Failures', color: '#FF8566', sub: 'Auth failures', filter: { kind: 'failure' } },
    { name: 'Review progress', icon: CheckCircle2, n: pct(reviewPct), key: '', color: '#63EBC4', sub: `${reviewedCount}/${c.summary.flagged} triaged`, filter: { risk: 'Active' } },
  ];

  return <div className="stats6">
    {cards.map(({ name, icon: Icon, n, key, color, sub, filter }) => (
      <button key={name} className="stat panel" onClick={() => jump(filter as Record<string, string>)}>
        <span>
          <Icon color={color} size={15} aria-hidden="true" />
          {name}
        </span>
        <b>{n}</b>
        <small className="subNote">{sub}</small>
        {key ? (
          <div className="spark" aria-hidden="true">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data}>
                <defs>
                  <linearGradient id={'sp-' + key} x1="0" y1="0" x2="0" y2="1">
                    <stop offset="0%" stopColor={color} stopOpacity={0.32} />
                    <stop offset="100%" stopColor={color} stopOpacity={0} />
                  </linearGradient>
                </defs>
                <Area dataKey={key} type="monotone" fill={`url(#sp-${key})`} stroke={color} strokeWidth={1.6} isAnimationActive={false} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        ) : (
          <div className="progressBar" aria-hidden="true">
            <span style={{ width: `${Math.round(reviewPct * 100)}%` }} />
          </div>
        )}
      </button>
    ))}
  </div>;
}

export function Charts({ c, jump }: { c: Case; jump: Jump }) {
  const [n, count] = useState(24);
  const data = useMemo(() => bins(c, n), [c, n]);
  const levels = Object.entries(c.summary.levels).map(([name, value]) => ({ name, value }));

  return <div className="split">
    <section className="panel chart">
      <div className="row">
        <h2>Event activity</h2>
        <select aria-label="Time resolution" value={n} onChange={e => count(+e.target.value)}>
          {[12, 24, 48].map(k => <option key={k} value={k}>{k} intervals</option>)}
        </select>
      </div>
      <div className="legend">
        <i className="dot blue" />All events
        <i className="dot mint" />Flagged
        <span className="faint">Click interval to filter · UTC</span>
      </div>
      <div className="plot">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart
            data={data}
            margin={{ right: 10, top: 8, bottom: 2, left: -17 }}
            onClick={s => {
              const b = data[Number(s?.activeTooltipIndex)];
              if (b) jump({ from: b.from, to: b.to });
            }}
          >
            <defs>
              <linearGradient id="volume" x1="0" y1="0" x2="0" y2="1">
                <stop offset="0%" stopColor="#5999FF" stopOpacity={0.38} />
                <stop offset="100%" stopColor="#5999FF" stopOpacity={0.02} />
              </linearGradient>
            </defs>
            <CartesianGrid vertical={false} stroke="#23303E" strokeDasharray="4 5" />
            <XAxis dataKey="time" minTickGap={28} tickMargin={10} axisLine={false} tickLine={false} fontSize={10} stroke="#8A9AB0" />
            <YAxis axisLine={false} tickLine={false} allowDecimals={false} fontSize={11} stroke="#8A9AB0" />
            <Tooltip contentStyle={tipStyle} cursor={{ stroke: '#63EBC4', strokeOpacity: 0.4 }} />
            <Area type="monotone" dataKey="Events" fill="url(#volume)" stroke="#5999FF" strokeWidth={2.2} animationDuration={450} />
            <Line type="monotone" dataKey="Flagged" dot={false} stroke="#63EBC4" strokeWidth={2.2} animationDuration={450} />
          </ComposedChart>
        </ResponsiveContainer>
      </div>
    </section>
    <section className="panel">
      <div className="row">
        <h2>Threat severity</h2>
        <button className="bare" aria-label="View active findings" title="View active findings" onClick={() => jump({ risk: 'Active' })}>
          <ArrowUpRight size={17} />
        </button>
      </div>
      <div className="severityGrid">
        <div className="donut">
          <ResponsiveContainer width="100%" height="100%">
            <PieChart>
              <Pie
                data={levels}
                dataKey="value"
                nameKey="name"
                innerRadius="72%"
                outerRadius="94%"
                paddingAngle={3}
                cornerRadius={3}
                startAngle={90}
                endAngle={-270}
                stroke="none"
                animationDuration={450}
                onClick={a => jump({ level: String(a.name), risk: 'Active' })}
              >
                {levels.map(l => <Cell key={l.name} fill={colors[l.name]} />)}
              </Pie>
            </PieChart>
          </ResponsiveContainer>
          <div>
            <strong>{fmt(c.summary.active)}</strong>
            <span>Flagged</span>
          </div>
        </div>
        <div className="levelList">
          {levels.map(l => (
            <button key={l.name} onClick={() => jump({ level: l.name, risk: 'Active' })}>
              <i className="dot" style={{ background: colors[l.name] }} />
              {l.name}
              <b>{fmt(l.value)}</b>
            </button>
          ))}
        </div>
      </div>
    </section>
  </div>;
}

export function OverviewWidgets({
  c,
  jump,
  openTab,
}: {
  c: Case;
  jump: Jump;
  openTab: (tabKey: string) => void;
}) {
  const topIps = c.analytics?.top_ips || [];
  const topUsers = c.analytics?.top_accounts || [];
  const maxIp = Math.max(1, ...topIps.map(x => x.count));
  const maxUser = Math.max(1, ...topUsers.map(x => x.count));
  const s = c.summary;
  const maxDet = Math.max(1, s.rules, s.ml, s.both, s.ml - s.both);
  const crossCount = (c.incidents || []).filter(i => i.cross_file).length;
  const anyFail = c.sources.some(src => src.verifications?.some(v => v.action === 'Integrity failure'));

  return <div className="triGrid">
    <section className="panel">
      <div className="row">
        <h2>Top suspicious IPs</h2>
        <button className="textBtn" onClick={() => openTab('relationships')}>Graph <ArrowUpRight size={13} /></button>
      </div>
      {!topIps.length ? <p className="faint">No flagged source IPs.</p> : (
        <div className="barList">
          {topIps.slice(0, 5).map(row => (
            <button key={row.ip} className="barItem" onClick={() => jump({ address: row.ip, risk: 'Active' })}>
              <div className="barHead">
                <span className="barLabel mono">{row.ip}</span>
                <b>{fmt(row.count)}</b>
              </div>
              <div className="barTrack"><div className="barFill warn" style={{ width: `${(row.count / maxIp) * 100}%` }} /></div>
            </button>
          ))}
        </div>
      )}
    </section>
    <section className="panel">
      <div className="row">
        <h2>Most targeted accounts</h2>
        <button className="textBtn" onClick={() => openTab('explorer')}>Explore <ArrowUpRight size={13} /></button>
      </div>
      {!topUsers.length ? <p className="faint">No flagged accounts.</p> : (
        <div className="barList">
          {topUsers.slice(0, 5).map(row => (
            <button key={row.user} className="barItem" onClick={() => jump({ account: row.user, risk: 'Active' })}>
              <div className="barHead">
                <span className="barLabel">{row.user}</span>
                <b>{fmt(row.count)}</b>
              </div>
              <div className="barTrack"><div className="barFill" style={{ width: `${(row.count / maxUser) * 100}%` }} /></div>
            </button>
          ))}
        </div>
      )}
    </section>
    <section className="panel stack" style={{ gap: 12 }}>
      <div className="row">
        <h2>Rule vs ML & integrity</h2>
        <button className="textBtn" onClick={() => openTab('ml')}>ML Lab <ArrowUpRight size={13} /></button>
      </div>
      <div className="barList" style={{ marginTop: 0 }}>
        {[
          { label: 'Rules', val: s.rules, filter: 'Rules', color: '#5999FF' },
          { label: 'ML outliers', val: s.ml, filter: 'Model', color: '#63EBC4' },
          { label: 'Overlap', val: s.both, filter: 'Both', color: '#FFAE57' },
          { label: 'Model only', val: Math.max(0, s.ml - s.both), filter: 'Model only', color: '#94A3B8' },
        ].map(item => (
          <button key={item.label} className="barItem" onClick={() => jump({ risk: item.filter })}>
            <div className="barHead">
              <span className="barLabel">{item.label}</span>
              <b>{fmt(item.val)}</b>
            </div>
            <div className="barTrack">
              <div style={{ height: '100%', borderRadius: 99, width: `${(item.val / maxDet) * 100}%`, background: item.color }} />
            </div>
          </button>
        ))}
      </div>
      <div className="row" style={{ borderTop: '1px solid var(--border)', paddingTop: 10 }}>
        <button className="textBtn" onClick={() => openTab('evidence')}>
          {anyFail ? <TriangleAlert size={14} className="red" /> : <ShieldCheck size={14} className="teal" />}
          <span className={anyFail ? 'red' : 'teal'}>
            {anyFail ? 'Integrity alert' : c.history.valid ? 'Ledger valid · ' + c.sources.length + ' files' : 'Ledger check failed'}
          </span>
        </button>
        <span className="tag">
          <LockKeyhole size={11} />
          {crossCount} cross-file {crossCount === 1 ? 'cluster' : 'clusters'}
        </span>
      </div>
    </section>
  </div>;
}

export function Network({ c, jump }: { c: Case; jump: Jump }) {
  const [all, set] = useState(false);
  const [focus, highlight] = useState('');
  const [minEvents, setMinEvents] = useState(1);

  const edges = new Map<string, { ip: string; user: string; n: number; flags: number }>();
  const ipToUsers = new Map<string, Set<string>>();
  const userToIps = new Map<string, Set<string>>();

  for (const e of c.events) {
    if (!e.ip || !e.user || (!all && !active(c, e))) continue;
    const k = e.ip + ' ' + e.user;
    const a = edges.get(k) || { ip: e.ip, user: e.user, n: 0, flags: 0 };
    a.n++;
    a.flags += Number(active(c, e));
    edges.set(k, a);
    if (!ipToUsers.has(e.ip)) ipToUsers.set(e.ip, new Set());
    ipToUsers.get(e.ip)!.add(e.user);
    if (!userToIps.has(e.user)) userToIps.set(e.user, new Set());
    userToIps.get(e.user)!.add(e.ip);
  }

  const pairs = [...edges.values()].filter(p => p.n >= minEvents).sort((a, b) => b.n - a.n).slice(0, 28);
  const ips = [...new Set(pairs.map(p => p.ip))];
  const users = [...new Set(pairs.map(p => p.user))];
  const h = Math.max(240, Math.max(ips.length, users.length) * 40);
  const y = (list: string[], s: string) => (h * (list.indexOf(s) + 0.5)) / list.length;

  const topMultiIp = [...ipToUsers.entries()].sort((a, b) => b[1].size - a[1].size).slice(0, 5);
  const topMultiUser = [...userToIps.entries()].sort((a, b) => b[1].size - a[1].size).slice(0, 5);

  return <div className="stack">
    <section className="panel">
      <div className="row">
        <h2>Source IP to account graph</h2>
        <div className="actions">
          <select aria-label="Minimum pair events" value={minEvents} onChange={e => setMinEvents(Number(e.target.value))}>
            <option value={1}>Min 1 event</option>
            <option value={2}>Min 2 events</option>
            <option value={5}>Min 5 events</option>
          </select>
          <button className="secondary" onClick={() => { set(!all); highlight(''); }}>
            {all ? 'Show flagged only' : 'Show all activity'}
          </button>
        </div>
      </div>
      <p>Showing {pairs.length} of {edges.size} pairs by event volume. Hover to highlight; click any node or edge to filter events.</p>
      {!pairs.length ? <p className="empty">No matching IP and account pairs.</p> : (
        <div className="scroll">
          <svg className="network" viewBox={`0 0 800 ${h}`}>
            {pairs.map(a => {
              const l = y(ips, a.ip);
              const r = y(users, a.user);
              return (
                <path
                  key={a.ip + a.user}
                  d={`M 208 ${l} C 390 ${l} 410 ${r} 591 ${r}`}
                  fill="none"
                  stroke={a.flags ? '#63EBC4' : '#5999FF'}
                  strokeWidth={Math.min(13, 1.8 + Math.sqrt(a.n))}
                  opacity={!focus || [a.ip, a.user].includes(focus) ? 0.68 : 0.08}
                  onClick={() => jump({ address: a.ip, account: a.user, risk: all ? '' : 'Active' })}
                >
                  <title>{`${a.ip} → ${a.user} · ${a.n} events (${a.flags} flagged)`}</title>
                </path>
              );
            })}
            {[ips, users].map((list, i) => list.map(item => (
              <g
                key={i + item}
                transform={`translate(${i ? 591 : 208} ${y(list, item)})`}
                role="button"
                tabIndex={0}
                onMouseEnter={() => highlight(item)}
                onMouseLeave={() => highlight('')}
                onKeyDown={e => {
                  if (e.key === 'Enter') jump({ [i ? 'account' : 'address']: item, risk: all ? '' : 'Active' });
                }}
                onClick={() => jump({ [i ? 'account' : 'address']: item, risk: all ? '' : 'Active' })}
              >
                <circle r={6.5} fill={i ? '#5999FF' : '#63EBC4'} />
                <text x={i ? 16 : -16} textAnchor={i ? 'start' : 'end'} dy="5" fill="#E2EBF4" fontSize={14}>
                  {item.length > 20 ? item.slice(0, 18) + '…' : item}
                </text>
                <title>{item}</title>
              </g>
            )))}
          </svg>
        </div>
      )}
    </section>
    <div className="splitEven">
      <section className="panel">
        <h3>IPs touching most accounts</h3>
        <div className="barList">
          {topMultiIp.map(([ip, setUsers]) => (
            <button key={ip} className="barItem" onClick={() => jump({ address: ip, risk: all ? '' : 'Active' })}>
              <div className="barHead"><span className="mono">{ip}</span><b>{setUsers.size} accounts</b></div>
              <div className="barTrack"><div className="barFill warn" style={{ width: `${(setUsers.size / Math.max(1, topMultiIp[0]?.[1].size || 1)) * 100}%` }} /></div>
            </button>
          ))}
          {!topMultiIp.length && <p className="faint">No data.</p>}
        </div>
      </section>
      <section className="panel">
        <h3>Accounts seen from most IPs</h3>
        <div className="barList">
          {topMultiUser.map(([u, setIps]) => (
            <button key={u} className="barItem" onClick={() => jump({ account: u, risk: all ? '' : 'Active' })}>
              <div className="barHead"><span>{u}</span><b>{setIps.size} IPs</b></div>
              <div className="barTrack"><div className="barFill" style={{ width: `${(setIps.size / Math.max(1, topMultiUser[0]?.[1].size || 1)) * 100}%` }} /></div>
            </button>
          ))}
          {!topMultiUser.length && <p className="faint">No data.</p>}
        </div>
      </section>
    </div>
  </div>;
}
