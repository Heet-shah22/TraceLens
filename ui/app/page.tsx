'use client';
import { FormEvent, useEffect, useState } from 'react';
import { motion } from 'motion/react';
import { ArrowRight, ArrowUpRight, BookOpen, CalendarDays, CheckCircle2, ChevronDown, ChevronRight, Clock3, Database, Download, FileText, FolderOpen, LayoutDashboard, LockKeyhole, LogOut, Menu, Network as Graph, Plus, ScanEye, ShieldAlert, ShieldCheck, Upload, Users, X } from 'lucide-react';
import { api, Case, day, download, encode, fmt, Header, History, User } from './model';
import { active, Charts, Network, Stats } from './visuals';
import { Detail, Filter, Leads, Ledger, Notes, Table, Timeline } from './review';
const tabs = ['Overview', 'Timeline', 'Findings', 'Relationships', 'Evidence', 'Notes', 'Reports', 'Team'];
const icons = [LayoutDashboard, Clock3, ShieldAlert, Graph, Database, BookOpen, FileText, Users];
const brand = <div className="brand">
  <ScanEye size={30} strokeWidth={2.2} />TraceLens
</div>;
const initial: Filter = {};
type Team = {
  users: (User & {
    enabled: number;
  })[];
  ledger: History;
};

function Credentials({
  setup = false
}: {
  setup?: boolean;
}) {
  return <>
    <label>Username
      <input required name="name" autoComplete="username" pattern="[A-Za-z0-9_.\-]{3,40}" placeholder="Analyst username" minLength={3} maxLength={40} />
    </label>
    <label>Password
     <input required name="password" type="password" autoComplete={setup ? 'new-password' : 'current-password'} minLength={12} maxLength={200} placeholder="At least 12 characters" />
   </label>
  </>;
}

export default function Page() {
  const [user, setUser] = useState<User | null>(null),
    [ready, setReady] = useState(false),
    [setup, initialize] = useState(false);
  const [all, setAll] = useState<Header[]>([]),
    [c, show] = useState<Case | null>(null),
    [team, setTeam] = useState<Team>();
  const [tab, go] = useState(0),
    [filter, filterBy] = useState(initial),
    [id, open] = useState(''),
    [menu, toggle] = useState(false);
  const [modal, dialog] = useState(false),
    [busy, wait] = useState(false),
    [error, fail] = useState(''),
    [message, notify] = useState('');
  const [files, choose] = useState<File[]>([]),
    [results, verify] = useState<Record<string, string>>({});
  const writer = user?.role !== 'viewer',
    write = writer && !c?.closed;
  const path = 'cases/' + c?.id;
  async function run(task: () => Promise<unknown>) {
    wait(true);
    fail('');
    notify('');
    try {
      await task();
      return true;
    } catch (e) {
      fail(e instanceof Error ? e.message : 'Unable to complete action');
      return false;
    } finally {
      wait(false);
    }
  }
  async function load(cid?: string) {
    const cases: Header[] = await api('cases');
    setAll(cases);
    const selected = cid || cases[0]?.id;
    show(selected ? await api('cases/' + selected) : null);
  }
  function reset() {
    setUser(null);
    show(null);
    setAll([]);
    setTeam(undefined);
    dialog(false);
    open('');
    toggle(false);
    go(0);
    choose([]);
    verify({});
    filterBy(initial);
  }
  useEffect(() => {
    const expire = () => {
      reset();
      fail('Session expired. Sign in again.');
    };
    const escape = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        open('');
        dialog(false);
        toggle(false);
      }
    };
    window.addEventListener('expired', expire);
    window.addEventListener('keydown', escape);
    run(async () => {
      const m = await api('me');
      initialize(m.setup);
      setUser(m.user);
      if (m.user) await load();
    }).finally(() => setReady(true));
    return () => {
      window.removeEventListener('expired', expire);
      window.removeEventListener('keydown', escape);
    };
  }, []);
  useEffect(() => {
    if (message) {
      const t = setTimeout(() => notify(''), 4200);
      return () => clearTimeout(t);
    }
  }, [message]);
  function nav(i: number, f: Filter = i === 2 ? {
    risk: 'Active'
  } : {}) {
    filterBy(f);
    go(i);
    toggle(false);
    open('');
    window.scrollTo(0, 0);
    if (i === 7) run(async () => setTeam(await api('admin')));
  }
  const jump = (f: Filter) => nav(1, f);
  const change = (op: string, event = '', text = '') => run(async () => {
    await api(path, {
      op,
      event,
      text
    });
    await load(c?.id);
  });
  async function submit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const data = Object.fromEntries(new FormData(e.currentTarget));
    await run(async () => {
      const who = await api('auth/' + (setup ? 'setup' : 'login'), data);
      setUser(who);
      initialize(false);
      await load();
    });
  }
  function create(demo: boolean, form?: FormData) {
    run(async () => {
      if (files.reduce((sum, f) => sum + f.size, 0) > 16 * 1024 * 1024 && !demo) throw new Error('Batch exceeds 16 MiB');
      const data = demo ? {
        demo: true
      } : {
        name: form?.get('name'),
        offset: Number(form?.get('offset')),
        year: Number(form?.get('year')),
        files: await Promise.all(files.map(encode)),
        authorized: true
      };
      const out = await api('cases', data);
      await load(out.id);
      dialog(false);
      choose([]);
      verify({});
      nav(0);
    });
  }
  const exportFile = (fmt: string) => run(async () => {
    await download(path + '/report/' + fmt, 'TraceLens-' + c?.id + '.' + fmt);
    await load(c?.id);
    notify('Report downloaded');
  });
  const alerts = <>
    {busy && <div className="progress" role="status">
      <span />Processing locally…
    </div>}
    {(error || message) && <button role="alert" className={'toast ' + (error ? 'bad' : '')} onClick={() => {
      fail('');
      notify('');
    }}>
      {error || message}
      <X size={16} />
    </button>}
  </>;
  if (!ready) return <main className="center">{brand}{alerts}</main>;
  if (!user) return <main className="center">
    <div className="auth panel">
      {brand}
      <div className="eyebrow">LOCAL INVESTIGATION WORKSPACE</div>
      <h1>{setup ? 'Create your workspace' : 'Welcome back'}</h1>
      <p>
       {setup ? 'Set up the first administrator. Keep this password safe. There is no online recovery.' : 'Sign in to unlock your encrypted case files.'}
     </p>
      <form className="stack" onSubmit={submit}>
       <Credentials setup={setup} />
       <button className="primary" disabled={busy}>
         {setup ? 'Create workspace' : 'Sign in'}
         <ArrowRight size={17} />
       </button>
     </form>
      <small>
       <LockKeyhole size={13} /> Files and analysis stay on this computer.
     </small>
    </div>
    {alerts}
  </main>;
  const summary = c?.summary;
  const start = c && day(c.events[0].time),
    end = c && day(c.events.at(-1)!.time);
  const demoButton = <button disabled={busy} className="secondary" onClick={() => create(true)}>
    <Database size={16} />Load demo case
  </button>;
  return <div className="shell">
    {alerts}
    {menu && <div className="shade" onClick={() => toggle(false)} />}
    <aside className={'side ' + (menu ? 'shown' : '')}>
     {brand}
     <div className="caseBox">
       <small>WORKSPACE</small>
       <label className="caseName">
         <FolderOpen size={17} />
         <span>{c?.name || 'Select case'}</span>
         <ChevronDown size={15} />
         <select aria-label="Select case" value={c?.id || ''} onChange={e => {
            const cid = e.target.value;
            run(async () => {
              await load(cid);
              verify({});
              nav(0);
            });
          }}>
           {all.map(a => <option key={a.id} value={a.id}>{a.name} · {a.id.slice(-4)}{a.closed ? ' (closed)' : ''}</option>)}
         </select>
       </label>
       {writer && <button className="newCase" onClick={() => dialog(true)}>
         <Plus size={14} />New case
       </button>}
     </div>
     <nav>
       {tabs.map((s, i) => {
          const Icon = icons[i];
          if (i === 7 && user.role !== 'admin') return null;
          return <div key={s}>
                  {[0, 4].includes(i) && <small>{i ? 'CASE FILES' : 'INVESTIGATION'}</small>}
                  <button disabled={!c && i !== 7} onClick={() => nav(i)} className={tab === i ? 'selected' : ''}>
                    <Icon size={17} />
                    {s}
                    {i === 2 && summary && <em>{summary.active}</em>}
                  </button>
                </div>;
        })}
     </nav>
     <div className="profile">
       <div className="avatar">{user.name.slice(0, 2).toUpperCase()}</div>
       <div>
         <b>{user.name}</b>
         <small>{user.role}</small>
       </div>
       <button className="bare" aria-label="Sign out" title="Sign out" onClick={() => run(async () => {
          await api('logout', {});
          reset();
        })}>
         <LogOut size={16} />
       </button>
     </div>
   </aside>
    <div className="workspace">
     <header>
       <button className="hamb" title="Menu" onClick={() => toggle(true)}>
         <Menu size={21} />
       </button>
       <span className="crumb">Investigations <ChevronRight size={14} />
       </span>
       <b>{tabs[tab]}</b>
       <div className="right">
         <i className="dot mint" />Local workspace
       </div>
       <div className="avatar">{user.name.slice(0, 2).toUpperCase()}</div>
     </header>
     <main className="content">
       {tab === 7 ? <div className="stack">
         <h1>Workspace access</h1>
         {team && <>
           <div className="split">
             <section className="panel">
               <h2>Team members</h2>
               <p>All enabled accounts can view every case in this workspace.</p>
               {team.users.map(a => <div key={a.name} className="entry row">
                 <div>{a.name} · {a.role}</div>
                 {a.name !== user.name && <button className="secondary" onClick={() => run(async () => {
                    await api('admin/' + a.name + '/toggle', {});
                    setTeam(await api('admin'));
                  })}>
                   {a.enabled ? 'Disable' : 'Enable'}
                 </button>}
               </div>)}
             </section>
             <form className="panel stack" onSubmit={e => {
                e.preventDefault();
                const form = e.currentTarget;
                run(async () => {
                  await api('admin', Object.fromEntries(new FormData(form)));
                  setTeam(await api('admin'));
                  form.reset();
                });
              }}>
               <h2>Add member</h2>
               <Credentials setup />
               <select aria-label="Role" name="role">
                              <option>viewer</option>
                              <option>analyst</option>
                              <option>admin</option>
                            </select>
               <button className="primary">Add account</button>
             </form>
           </div>
           <Ledger history={team.ledger} />
         </>}
       </div> : !c || !summary ? <section className="welcome panel">
         <ScanEye size={46} className="teal" />
         <h1>Start an investigation</h1>
         <p>
           {writer ? 'Import authorized logs or explore a synthetic case with 2,319 events across five files.' : 'Ask an analyst to open an investigation.'}
         </p>
         {writer && <div className="flex gap-3 flex-wrap justify-center">
           <button className="primary" onClick={() => dialog(true)}>
             <Upload size={16} />Import logs
           </button>
           {demoButton}
         </div>}
       </section> : <motion.div key={tab + '-' + c.id} className="stack" initial={{
          opacity: .2,
          y: 6
        }} animate={{
          opacity: 1,
          y: 0
        }} transition={{
          duration: .22
        }}>
         <div className="row title">
           <div>
             <h1>
               {['Investigation overview', 'Event timeline', 'Threat findings', 'Network relationships', 'Evidence register', 'Case notebook', 'Investigation reports'][tab]}
             </h1>
             <div className="meta">
               <span>{c.name}</span>
               {c.demo && <span className="tag">Synthetic</span>}
               {c.closed && <span className="tag">Closed</span>}
             </div>
           </div>
           <div className="actions">
             <span className="date">
               <CalendarDays size={15} />
               {start}
               {start !== end ? ' – ' + end : ''}
             </span>
             {writer && <button className="primary" onClick={() => tab === 6 ? exportFile('pdf') : nav(6)}>
               <Download size={16} />
               {tab === 6 ? 'Download PDF' : 'Export report'}
             </button>}
           </div>
         </div>
         {tab === 0 && <>
           <Stats c={c} jump={jump} />
           <Charts c={c} jump={jump} />
           <section className="panel flush">
             <div className="row pad">
               <h2>Priority findings</h2>
               <button className="textBtn" onClick={() => nav(2)}>View all
                 <ArrowUpRight size={15} />
               </button>
             </div>
             <Table short c={c} rows={c.events.filter(e => active(c, e)).reverse().sort((a, b) => b.risk - a.risk).slice(0, 6)} open={open} />
           </section>
           <Leads c={c} open={open} />
         </>}
         {tab === 2 && <section className="panel">
           <div className="row">
             <h2>Detection comparison</h2>
             <small>
               {c.model.enabled ? 'Isolation Forest · score > ' + c.model.threshold : 'Model inactive below 64 events'}
             </small>
           </div>
           <div className="compare">
             {[['Rules', summary.rules], ['Model', summary.ml], ['Both', summary.both], ['Model only', summary.ml - summary.both]].map(([k, n]) => <button key={k} onClick={() => jump({
                risk: String(k)
              })}>
               {k}
               <strong>{n}</strong>
             </button>)}
           </div>
           <small>Raw flags before review. Active findings exclude events marked benign.</small>
         </section>}
         {(tab === 1 || tab === 2) && <Timeline key={JSON.stringify(filter)} c={c} initial={filter} open={open} />}
         {tab === 3 && <Network c={c} jump={jump} />}
         {tab === 4 && <>
           <section className="panel">
             <div className="row">
               <h2>Original files</h2>
               <button className="textBtn" onClick={() => jump({
                  risk: 'Saved'
                })}>Bookmarks (
                 {c.bookmarks.length})
               </button>
             </div>
             {c.sources.map(s => <div className="source entry" key={s.id}>
               <div className="row">
                 <button className="textBtn" onClick={() => jump({
                    source: s.id
                  })}>
                   {s.id} · {s.name}
                 </button>
                 <small>{s.format} · {fmt(s.count)} events · {fmt(s.size)} bytes</small>
               </div>
               <div className="mono wrap">SHA-256 · {s.sha256}</div>
               {!!s.rejected && <p className="red">{s.rejected} rejected. First rejected records {s.errors.join(', ')}</p>}
               <div className="actions">
                 <button className="secondary" onClick={() => run(async () => {
                    const r = await api(path + '/source/' + s.id + '/verify');
                    verify({
                      ...results,
                      [s.id]: r.ok ? 'Verified' : 'Integrity failure'
                    });
                    await load(c.id);
                  })}>
                   <ShieldCheck size={16} />Verify
                 </button>
                 {writer && <button className="secondary" onClick={() => run(async () => {
                    await download(path + '/source/' + s.id + '/download', s.name + '.bin');
                    await load(c.id);
                  })}>
                   <Download size={16} />Original
                 </button>}
                 <strong className={results[s.id] === 'Verified' ? 'teal' : 'red'}>{results[s.id]}</strong>
               </div>
             </div>)}
           </section>
           <Ledger history={c.history} />
         </>}
         {tab === 5 && <>
           <Notes c={c} change={change} open={open} write={write} />
           <section className="panel flush">
             <div className="row pad">
               <h2>Bookmarks</h2>
             </div>
             <Table c={c} rows={c.events.filter(e => c.bookmarks.includes(e.id))} open={open} />
           </section>
           {writer && <button className="secondary self-start" onClick={() => change(c.closed ? 'reopen' : 'close')}>
             {c.closed ? 'Reopen case' : 'Close case'}
           </button>}
         </>}
         {tab === 6 && <>
           <Leads c={c} open={open} />
           <section className="panel">
             <h2>Recommended defensive actions</h2>
             {summary.actions.map(a => <div className="entry" key={a}>{a}</div>)}
             {!summary.actions.length && <p>Verify source coverage before closing the investigation.</p>}
           </section>
           <section className="panel">
             <h2>Export case data</h2>
             <p>
               {writer ? 'Downloads contain plaintext evidence. Store them in an approved location.' : 'Exports require analyst access.'}
             </p>
             {writer && <div className="actions">
               {['PDF', 'JSON', 'CSV'].map(f => <button className="secondary" key={f} onClick={() => exportFile(f.toLowerCase())}>
                 <Download size={15} />
                 {f}
               </button>)}
             </div>}
           </section>
         </>}
         {id && <Detail key={id} c={c} id={id} open={open} write={write} change={change} />}
       </motion.div>}
     </main>
   </div>
    {modal && <div className="veil">
     <div className="modal panel stack" role="dialog" aria-label="New case">
       <div className="row">
         <h2>New investigation</h2>
         <button className="bare" aria-label="Close import" onClick={() => dialog(false)}>
           <X size={17} />
         </button>
       </div>
       <form className="stack" onSubmit={e => {
          e.preventDefault();
          create(false, new FormData(e.currentTarget));
        }}>
         <label>Case name
           <input name="name" placeholder="e.g. August access review" maxLength={90} required />
         </label>
         <label className="drop">
           <Upload size={22} />Choose one or more logs
           <input type="file" multiple required onChange={e => choose(Array.from(e.target.files || []))} />
           <small>CSV, JSON, JSONL, Apache or SSH · 16 files · 16 MiB total · 50,000 events</small>
         </label>
         <div className="actions">
           <label>Default UTC offset (minutes)
             <input type="number" name="offset" defaultValue={0} min={-720} max={840} required />
           </label>
           <label>Year for SSH logs
             <input name="year" type="number" min={1970} max={2100} required defaultValue={new Date().getFullYear()} />
           </label>
         </div>
         <label className="check">
           <input required type="checkbox" />I am authorized to analyze these files.
         </label>
         <button className="primary" disabled={busy || !files.length}>Analyze files
           <ArrowRight size={16} />
         </button>
       </form>
       {demoButton}
     </div>
   </div>}
  </div>;
}
