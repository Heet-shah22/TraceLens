import { useMemo, useState } from 'react';
import { Area, AreaChart, CartesianGrid, Cell, ComposedChart, Line, Pie, PieChart, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { Activity, ArrowUpRight, Globe2, ShieldAlert, TriangleAlert } from 'lucide-react';
import { Case, colors, fmt, EventRow } from './model';
type Jump = (filters: Record<string, string>) => void;

export const active = (c: Case, e: EventRow) => e.risk > 0 && c.reviews[e.id] !== 'Benign';

export function bins(c: Case, n: number) {
  const first = Date.parse(c.events[0].time),
    last = Date.parse(c.events.at(-1)!.time);
  const width = Math.max(1, Math.ceil((last - first + 1) / n));
  const start = first;
  const long = last - first >= 86400000;
  const data = Array.from({
    length: n
  }, (_, i) => {
    const from = start + i * width;
    const iso = new Date(from).toISOString();
    return {
      time: long ? iso.slice(5, 16).replace('T', ' ') : iso.slice(11, last - first < 3600000 ? 19 : 16),
      from: new Date(from).toISOString(),
      to: new Date(from + width - 1).toISOString(),
      Events: 0,
      Flagged: 0,
      Critical: 0,
      IPs: new Set<string>()
    };
  });
  for (const e of c.events) {
    const b = data[Math.floor((Date.parse(e.time) - first) / width)];
    b.Events++;
    if (e.ip) b.IPs.add(e.ip);
    if (active(c, e)) {
      b.Flagged++;
      if (e.severity === 'Critical') b.Critical++;
    }
  }
  return data.map(b => ({
    ...b,
    Addresses: b.IPs.size
  }));
}
const tip = {
  backgroundColor: '#141f2a',
  border: '1px solid #334350',
  borderRadius: 9,
  color: 'white',
  fontSize: 12
};

export function Stats({
  c,
  jump
}: {
  c: Case;
  jump: Jump;
}) {
  const data = useMemo(() => bins(c, 24), [c]);
  const cards = [{
    name: 'Total events',
    icon: Activity,
    n: c.count,
    key: 'Events',
    color: '#5b9aff',
    filter: {}
  }, {
    name: 'Unique IPs',
    icon: Globe2,
    n: new Set(c.events.map(e => e.ip).filter(Boolean)).size,
    key: 'Addresses',
    color: '#53dbc5',
    filter: {
      ip: 'yes'
    }
  }, {
    name: 'Flagged events',
    icon: ShieldAlert,
    n: c.summary.active,
    key: 'Flagged',
    color: '#ffb45d',
    filter: {
      risk: 'Active'
    }
  }, {
    name: 'Critical events',
    icon: TriangleAlert,
    n: c.summary.levels.Critical,
    key: 'Critical',
    color: '#ff7185',
    filter: {
      level: 'Critical',
      risk: 'Active'
    }
  }];
  return <div className="stats">
    {cards.map(({
      name,
      icon: Icon,
      n,
      key,
      color,
      filter
    }) => <button key={key} className="stat panel" onClick={() => jump(filter as Record<string, string>)}>
        <span className="flex items-center gap-2">
        <Icon color={color} size={17} />
        {name}
      </span>
        <b>{fmt(n)}</b>
        <div className="spark">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart data={data}>
            <defs>
               <linearGradient id={key} x1="0" y1="0" x2="0" y2="1">
                 <stop offset="0%" stopColor={color} stopOpacity={.3} />
                 <stop offset="100%" stopColor={color} stopOpacity={0} />
               </linearGradient>
             </defs>
            <Area dataKey={key} type="monotone" fill={'url(#' + key + ')'} stroke={color} strokeWidth={1.6} isAnimationActive={false} />
          </AreaChart>
        </ResponsiveContainer>
      </div>
      </button>)}
  </div>;
}

export function Charts({
  c,
  jump
}: {
  c: Case;
  jump: Jump;
}) {
  const [n, count] = useState(24);
  const data = useMemo(() => bins(c, n), [c, n]);
  const levels = Object.entries(c.summary.levels).map(([name, value]) => ({
    name,
    value
  }));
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
        <i className="dot mint" />Flagged <span className="faint">UTC</span>
      </div>
      <div className="plot">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart data={data} margin={{
            right: 12,
            top: 8,
            bottom: 2,
            left: -17
          }} onClick={s => {
            const b = data[Number(s?.activeTooltipIndex)];
            if (b) jump({
              from: b.from,
              to: b.to
            });
          }}>
              <defs>
                <linearGradient id="volume" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor="#488ffc" stopOpacity={.39} />
                  <stop offset="100%" stopColor="#488ffc" stopOpacity={.02} />
                </linearGradient>
              </defs>
              <CartesianGrid vertical={false} stroke="#25303b" strokeDasharray="4 5" />
              <XAxis dataKey="time" minTickGap={28} tickMargin={11} axisLine={false} tickLine={false} fontSize={10} stroke="#8a99a9" />
              <YAxis axisLine={false} tickLine={false} allowDecimals={false} fontSize={11} stroke="#8a99a9" />
              <Tooltip contentStyle={tip} cursor={{
              stroke: '#677987'
            }} />
              <Area type="monotone" dataKey="Events" fill="url(#volume)" stroke="#559aff" strokeWidth={2.4} animationDuration={550} />
              <Line type="monotone" dataKey="Flagged" dot={false} stroke="#54e7c1" strokeWidth={2.3} animationDuration={550} />
            </ComposedChart>
        </ResponsiveContainer>
      </div>
    </section>
    <section className="panel">
     <div className="row">
       <h2>Threat severity</h2>
       <button className="bare" title="View active findings" onClick={() => jump({
          risk: 'Active'
        })}>
         <ArrowUpRight size={17} />
       </button>
     </div>
     <div className="severityGrid">
       <div className="donut">
         <ResponsiveContainer width="100%" height="100%">
           <PieChart>
             <Pie data={levels} dataKey="value" nameKey="name" innerRadius="72%" outerRadius="94%" paddingAngle={3} cornerRadius={3} startAngle={90} endAngle={-270} stroke="none" animationDuration={540} onClick={a => jump({
                level: String(a.name),
                risk: 'Active'
              })}>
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
         {levels.map(l => <button key={l.name} onClick={() => jump({
            level: l.name,
            risk: 'Active'
          })}>
           <i className="dot" style={{
              background: colors[l.name]
            }} />
           {l.name}
           <b>{fmt(l.value)}</b>
         </button>)}
       </div>
     </div>
   </section>
  </div>;
}

export function Network({
  c,
  jump
}: {
  c: Case;
  jump: Jump;
}) {
  const [all, set] = useState(false);
  const [focus, highlight] = useState('');
  const edges = new Map<string, {
    ip: string;
    user: string;
    n: number;
    flags: number;
  }>();
  for (const e of c.events) {
    if (!e.ip || !e.user || !all && !active(c, e)) continue;
    const k = e.ip + ' ' + e.user,
      a = edges.get(k) || {
        ip: e.ip,
        user: e.user,
        n: 0,
        flags: 0
      };
    a.n++;
    a.flags += Number(active(c, e));
    edges.set(k, a);
  }
  const pairs = [...edges.values()].sort((a, b) => b.n - a.n).slice(0, 24);
  const ips = [...new Set(pairs.map(p => p.ip))],
    users = [...new Set(pairs.map(p => p.user))];
  const h = Math.max(220, Math.max(ips.length, users.length) * 42);
  const y = (list: string[], s: string) => h * (list.indexOf(s) + .5) / list.length;
  return <section className="panel">
    <div className="row">
      <h2>Source IP to account</h2>
      <button className="secondary" onClick={() => {
        set(!all);
        highlight('');
      }}>
        {all ? 'Show flagged only' : 'Show all activity'}
      </button>
    </div>
    <p>Showing {pairs.length} of {edges.size} pairs by event volume. Select a node or link to inspect its events.
   </p>
    {!pairs.length ? <p className="empty">No matching IP and account pairs.</p> : <div className="scroll">
     <svg className="network" viewBox={'0 0 800 ' + h}>
       {pairs.map(a => {
          const l = y(ips, a.ip),
            r = y(users, a.user);
          return <path key={a.ip + a.user} d={'M 202 ' + l + ' C 390 ' + l + ' 410 ' + r + ' 591 ' + r} fill="none" stroke={a.flags ? '#50dfbc' : '#629bfe'} strokeWidth={Math.min(14, 2 + Math.sqrt(a.n))} opacity={!focus || [a.ip, a.user].includes(focus) ? .68 : .09} onClick={() => jump({
            address: a.ip,
            account: a.user,
            risk: all ? '' : 'Active'
          })}>
                  <title>{a.ip + ' to ' + a.user + ' · ' + a.n + ' events'}</title>
                </path>;
        })}
       {[ips, users].map((list, i) => list.map(item => <g key={i + item} transform={'translate(' + (i ? 591 : 202) + ' ' + y(list, item) + ')'} role="button" tabIndex={0} onMouseEnter={() => highlight(item)} onMouseLeave={() => highlight('')} onKeyDown={e => {
          if (e.key === 'Enter') jump({
            [i ? 'account' : 'address']: item,
            risk: all ? '' : 'Active'
          });
        }} onClick={() => jump({
          [i ? 'account' : 'address']: item,
          risk: all ? '' : 'Active'
        })}>
         <circle r={7} fill={i ? '#5c98ff' : '#58e8c5'} />
         <text x={i ? 19 : -19} textAnchor={i ? 'start' : 'end'} dy="5" fill="#d7e3ef" fontSize={15}>
                  {item.length > 20 ? item.slice(0, 18) + '…' : item}
                </text>
         <title>{item}</title>
       </g>))}
     </svg>
   </div>}
  </section>;
}
