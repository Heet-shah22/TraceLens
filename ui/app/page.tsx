'use client';
import { FormEvent, useEffect, useState } from 'react';
import { motion } from 'motion/react';
import {
  ArrowRight, ArrowUpRight, BookOpen, BrainCircuit, Briefcase, CalendarDays,
  ChevronDown, ChevronRight, Clock3, Database, Download, FileText, FolderOpen,
  History as HistoryIcon, LayoutDashboard, LockKeyhole, LogOut, Menu,
  Network as Graph, PanelLeftClose, PanelLeftOpen, Plus, ScanEye, Search,
  Settings, ShieldAlert, Upload, Users, X,
} from 'lucide-react';
import { api, Case, day, download, encode, Header, History, statusColors, User } from './model';
import { active, Charts, Network, OverviewWidgets, Stats } from './visuals';
import { Detail, Filter, Leads, Ledger, Notes, Table, Timeline } from './review';
import { BackupsPanel, CasesView, EvidenceLocker, FindingsExtras, MLAnalyticsView, ReportsCenter, SettingsView } from './modules';

type TabDef = {
  key: string;
  label: string;
  title: string;
  group: 'INVESTIGATION' | 'CASE FILES' | 'WORKSPACE';
  icon: typeof LayoutDashboard;
  adminOnly?: boolean;
  needsCase?: boolean;
};

const TABS: TabDef[] = [
  { key: 'overview', label: 'Overview', title: 'Investigation overview', group: 'INVESTIGATION', icon: LayoutDashboard, needsCase: true },
  { key: 'cases', label: 'Cases', title: 'Case management', group: 'INVESTIGATION', icon: Briefcase },
  { key: 'explorer', label: 'Log Explorer', title: 'Log explorer', group: 'INVESTIGATION', icon: Search, needsCase: true },
  { key: 'findings', label: 'Findings', title: 'Threat findings', group: 'INVESTIGATION', icon: ShieldAlert, needsCase: true },
  { key: 'timeline', label: 'Timeline', title: 'Incident timeline', group: 'INVESTIGATION', icon: Clock3, needsCase: true },
  { key: 'relationships', label: 'Relationships', title: 'Network relationships', group: 'INVESTIGATION', icon: Graph, needsCase: true },
  { key: 'ml', label: 'ML Analytics', title: 'Machine learning analytics', group: 'INVESTIGATION', icon: BrainCircuit, needsCase: true },
  { key: 'evidence', label: 'Evidence', title: 'Evidence locker', group: 'CASE FILES', icon: Database, needsCase: true },
  { key: 'notes', label: 'Notes', title: 'Investigation notes', group: 'CASE FILES', icon: BookOpen, needsCase: true },
  { key: 'reports', label: 'Reports', title: 'Report center', group: 'CASE FILES', icon: FileText, needsCase: true },
  { key: 'audit', label: 'Audit History', title: 'Chain-of-custody audit', group: 'WORKSPACE', icon: HistoryIcon, needsCase: true },
  { key: 'team', label: 'Team', title: 'Workspace access', group: 'WORKSPACE', icon: Users, adminOnly: true },
  { key: 'settings', label: 'Settings', title: 'Settings & detection rules', group: 'WORKSPACE', icon: Settings },
];

const brand = (
  <div className="brand">
    <ScanEye size={28} strokeWidth={2.2} aria-hidden="true" />
    <span className="brandText">TraceLens</span>
  </div>
);

const initial: Filter = {};

type Team = {
  users: (User & { enabled: number })[];
  ledger: History;
  active_sessions?: number;
};

function Credentials({ setup = false }: { setup?: boolean }) {
  return (
    <>
      <label>
        Username
        <input required name="name" autoComplete="username" pattern="[A-Za-z0-9_.\-]{3,40}" placeholder="Analyst username" minLength={3} maxLength={40} />
      </label>
      <label>
        Password
        <input required name="password" type="password" autoComplete={setup ? 'new-password' : 'current-password'} minLength={12} maxLength={200} placeholder="At least 12 characters" />
      </label>
    </>
  );
}

export default function Page() {
  const [user, setUser] = useState<User | null>(null);
  const [ready, setReady] = useState(false);
  const [setup, initialize] = useState(false);
  const [all, setAll] = useState<Header[]>([]);
  const [c, show] = useState<Case | null>(null);
  const [team, setTeam] = useState<Team>();
  const [tabKey, setTabKey] = useState('overview');
  const [filter, filterBy] = useState<Filter>(initial);
  const [id, open] = useState('');
  const [menu, toggle] = useState(false);
  const [collapsed, setCollapsed] = useState(false);
  const [modal, dialog] = useState(false);
  const [busy, wait] = useState(false);
  const [error, fail] = useState('');
  const [message, notify] = useState('');
  const [files, choose] = useState<File[]>([]);

  const writer = user?.role !== 'viewer';
  const write = writer && !c?.closed;
  const path = 'cases/' + c?.id;
  const currentTab = TABS.find(t => t.key === tabKey) || TABS[0];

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
    setTabKey('overview');
    choose([]);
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

  function nav(key: string, f: Filter = key === 'findings' ? { risk: 'Active' } : {}) {
    filterBy(f);
    setTabKey(key);
    toggle(false);
    open('');
    window.scrollTo(0, 0);
    if (key === 'team' || (key === 'audit' && user?.role === 'admin')) {
      if (key === 'team') run(async () => setTeam(await api('admin')));
    }
  }

  const jump = (f: Filter) => nav('explorer', f);

  const change = (op: string, event = '', text = '') =>
    run(async () => {
      await api(path, { op, event, text });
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
      const prov = String(form?.get('provenance') || '').trim();
      const data = demo
        ? { demo: true }
        : {
            name: form?.get('name'),
            offset: Number(form?.get('offset')),
            year: Number(form?.get('year')),
            files: (await Promise.all(files.map(encode))).map(f => ({ ...f, provenance: prov })),
            authorized: true,
          };
      const out = await api('cases', data);
      await load(out.id);
      dialog(false);
      choose([]);
      nav('overview');
    });
  }

  const exportFile = (fmt: string) =>
    run(async () => {
      await download(path + '/report/' + fmt, 'TraceLens-' + c?.id + '.' + fmt);
      await load(c?.id);
      notify('Report downloaded');
    });

  const openManifest = () =>
    run(async () => {
      await download(path + '/manifest', 'TraceLens-' + c?.id + '-manifest.json');
      await load(c?.id);
      notify('Integrity manifest exported');
    });

  const alerts = (
    <>
      {busy && (
        <div className="progress" role="status">
          <span />Processing locally…
        </div>
      )}
      {(error || message) && (
        <button role="alert" className={'toast ' + (error ? 'bad' : '')} onClick={() => { fail(''); notify(''); }}>
          {error || message}
          <X size={16} />
        </button>
      )}
    </>
  );

  if (!ready) {
    return (
      <main className="center">
        <div className="stack" style={{ alignItems: 'center', width: 260 }}>
          {brand}
          <div className="skeleton" style={{ height: 10, width: '100%' }} />
        </div>
        {alerts}
      </main>
    );
  }

  if (!user) {
    return (
      <main className="center">
        <div className="auth panel">
          {brand}
          <div className="eyebrow">LOCAL INVESTIGATION WORKSPACE</div>
          <h1>{setup ? 'Create your workspace' : 'Welcome back'}</h1>
          <p>
            {setup
              ? 'Set up the first administrator. Keep this passphrase safe — there is no default login or online recovery.'
              : 'Sign in to unlock your AES-GCM encrypted case files.'}
          </p>
          <form className="stack" onSubmit={submit}>
            <Credentials setup={setup} />
            <button className="primary" disabled={busy}>
              {setup ? 'Create workspace' : 'Sign in'}
              <ArrowRight size={17} />
            </button>
          </form>
          <small>
            <LockKeyhole size={13} aria-hidden="true" />
            Localhost only · Evidence and ML stay on this workstation.
          </small>
        </div>
        {alerts}
      </main>
    );
  }

  const summary = c?.summary;
  const start = c && c.events.length ? day(c.events[0].time) : '';
  const end = c && c.events.length ? day(c.events.at(-1)!.time) : '';
  const demoButton = (
    <button disabled={busy} className="secondary" onClick={() => create(true)}>
      <Database size={16} />Load demo case
    </button>
  );

  const curStatus = c?.status || (c?.closed ? 'Closed' : 'Open');
  const stColor = statusColors[curStatus] || '#5999FF';

  let lastGroup = '';

  return (
    <div className={'shell ' + (collapsed ? 'collapsed' : '')}>
      {alerts}
      {menu && <div className="shade" onClick={() => toggle(false)} />}
      <aside className={'side ' + (menu ? 'shown' : '')} aria-label="Sidebar navigation">
        <div className="sideHead">
          {brand}
          <button
            className="bare collapseBtn"
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            onClick={() => setCollapsed(!collapsed)}
          >
            {collapsed ? <PanelLeftOpen size={17} /> : <PanelLeftClose size={17} />}
          </button>
        </div>

        <div className="caseBox">
          <small>WORKSPACE</small>
          <label className="caseName">
            <FolderOpen size={16} aria-hidden="true" />
            <span>{c?.name || 'Select case'}</span>
            <ChevronDown size={14} aria-hidden="true" />
            <select
              aria-label="Select case"
              value={c?.id || ''}
              onChange={e => {
                const cid = e.target.value;
                run(async () => {
                  await load(cid);
                  nav('overview');
                });
              }}
            >
              {all.map(a => (
                <option key={a.id} value={a.id}>
                  {a.name} · {a.id.slice(-4)}{a.closed ? ' (closed)' : ''}
                </option>
              ))}
            </select>
          </label>
          {writer && (
            <button className="newCase" onClick={() => dialog(true)}>
              <Plus size={14} />New case
            </button>
          )}
        </div>

        <nav>
          {TABS.map(t => {
            if (t.adminOnly && user.role !== 'admin') return null;
            const showGroup = t.group !== lastGroup;
            lastGroup = t.group;
            const Icon = t.icon;
            return (
              <div key={t.key}>
                {showGroup && <small>{t.group}</small>}
                <button
                  disabled={!!t.needsCase && !c}
                  aria-current={tabKey === t.key ? 'page' : undefined}
                  title={collapsed ? t.label : undefined}
                  onClick={() => nav(t.key)}
                  className={tabKey === t.key ? 'selected' : ''}
                >
                  <Icon size={16} aria-hidden="true" />
                  <span className="navLabel">{t.label}</span>
                  {t.key === 'findings' && summary && <em>{summary.active}</em>}
                </button>
              </div>
            );
          })}
        </nav>

        <div className="profile">
          <div className="avatar" aria-hidden="true">{user.name.slice(0, 2).toUpperCase()}</div>
          <div className="profileMeta">
            <b>{user.name}</b>
            <small>{user.role}</small>
          </div>
          <button
            className="bare"
            aria-label="Sign out"
            title="Sign out"
            onClick={() => run(async () => { await api('logout', {}); reset(); })}
          >
            <LogOut size={16} />
          </button>
        </div>
      </aside>

      <div className="workspace">
        <header>
          <button className="hamb" aria-label="Open menu" title="Menu" onClick={() => toggle(true)}>
            <Menu size={20} />
          </button>
          <span className="crumb">Investigations <ChevronRight size={14} aria-hidden="true" /></span>
          <b>{currentTab.label}</b>
          <div className="right">
            <i className="dot mint" aria-hidden="true" />Local workspace
          </div>
          <div className="avatar" aria-hidden="true">{user.name.slice(0, 2).toUpperCase()}</div>
        </header>

        <main className="content">
          {tabKey === 'cases' ? (
            <div className="stack">
              <div className="row title">
                <div>
                  <h1>Case management</h1>
                  <div className="meta"><span>{all.length} encrypted {all.length === 1 ? 'case' : 'cases'} in this workspace</span></div>
                </div>
              </div>
              <CasesView
                all={all}
                activeId={c?.id}
                writer={writer}
                isAdmin={user.role === 'admin'}
                run={run}
                reload={load}
                onSelect={cid => run(async () => { await load(cid); nav('overview'); })}
                onNew={() => dialog(true)}
                onDemo={() => create(true)}
                onStatus={(cid, status) => run(async () => {
                  await api('cases/' + cid, { op: 'status', text: status });
                  await load(cid === c?.id ? cid : c?.id);
                })}
              />
            </div>
          ) : tabKey === 'settings' ? (
            <div className="stack">
              <div className="row title">
                <div>
                  <h1>Settings &amp; detection rules</h1>
                  <div className="meta"><span>Configure rules, thresholds, ML mode, and inspect security posture</span></div>
                </div>
              </div>
              <SettingsView c={c} isAdmin={user.role === 'admin'} writer={writer} run={run} reload={load} />
            </div>
          ) : tabKey === 'team' ? (
            <div className="stack">
              <h1>Workspace access</h1>
              {team && (
                <>
                  <div className="split">
                    <section className="panel">
                      <div className="row">
                        <h2>Team members</h2>
                        <span className="tag">{team.active_sessions ?? 1} active session</span>
                      </div>
                      <p>All enabled accounts can read workspace cases. Roles enforce write, export, and admin boundaries.</p>
                      {team.users.map(a => (
                        <div key={a.name} className="entry row">
                          <div><b>{a.name}</b> <span className="tag">{a.role}</span> {!a.enabled && <span className="tag redTag">Disabled</span>}</div>
                          {a.name !== user.name && (
                            <button className="secondary" onClick={() => run(async () => {
                              await api('admin/' + a.name + '/toggle', {});
                              setTeam(await api('admin'));
                            })}>
                              {a.enabled ? 'Disable' : 'Enable'}
                            </button>
                          )}
                        </div>
                      ))}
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
                      <label>Role
                        <select aria-label="Role" name="role">
                          <option>viewer</option>
                          <option>analyst</option>
                          <option>admin</option>
                        </select>
                      </label>
                      <button className="primary">Add account</button>
                    </form>
                  </div>
                  <section className="panel flush">
                    <div className="pad"><h2>Role permissions</h2></div>
                    <div className="scroll">
                      <table>
                        <thead><tr><th>Capability</th><th>Viewer</th><th>Analyst</th><th>Admin</th></tr></thead>
                        <tbody>
                          {[
                            ['View cases, findings & timelines', 'Yes', 'Yes', 'Yes'],
                            ['Verify evidence SHA-256 digests', 'Yes', 'Yes', 'Yes'],
                            ['Import cases, add notes & triage', 'No', 'Yes', 'Yes'],
                            ['Download originals & export PDF/JSON/CSV', 'No', 'Yes', 'Yes'],
                            ['Manage team & workspace defaults', 'No', 'No', 'Yes'],
                          ].map(r => (
                            <tr key={r[0]} style={{ cursor: 'default' }}>
                              <td>{r[0]}</td><td>{r[1]}</td><td>{r[2]}</td><td>{r[3]}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </section>
                  <BackupsPanel run={run} />
                  <Ledger history={team.ledger} title="Workspace audit ledger" />
                </>
              )}
            </div>
          ) : !c || !summary ? (
            <section className="welcome panel">
              <ScanEye size={46} className="teal" aria-hidden="true" />
              <h1>Start an investigation</h1>
              <p>
                {writer
                  ? 'Import authorized CSV, JSON, JSONL, Apache, or SSH logs — or explore the synthetic five-file Northstar case.'
                  : 'Ask an analyst or administrator to open an investigation.'}
              </p>
              {writer && (
                <div className="flex gap-3 flex-wrap justify-center">
                  <button className="primary" onClick={() => dialog(true)}>
                    <Upload size={16} />Import logs
                  </button>
                  {demoButton}
                </div>
              )}
            </section>
          ) : (
            <motion.div
              key={tabKey + '-' + c.id}
              className="stack"
              initial={{ opacity: 0.25, y: 5 }}
              animate={{ opacity: 1, y: 0 }}
              transition={{ duration: 0.2 }}
            >
              <div className="row title">
                <div>
                  <h1>{currentTab.title}</h1>
                  <div className="meta">
                    <span>{c.name}</span>
                    {c.demo && <span className="tag">Synthetic</span>}
                    <span className="badge" style={{ color: stColor, backgroundColor: stColor + '1E', border: `1px solid ${stColor}33` }}>
                      <i className="dot" style={{ background: stColor }} />{curStatus}
                    </span>
                    {c.config?.extended_rules && <span className="tag orangeTag">R1–R12</span>}
                  </div>
                </div>
                <div className="actions">
                  <span className="date">
                    <CalendarDays size={14} aria-hidden="true" />
                    {start}{start !== end ? ' – ' + end : ''}
                  </span>
                  {writer && (
                    <button className="primary" onClick={() => (tabKey === 'reports' ? exportFile('pdf') : nav('reports'))}>
                      <Download size={15} />
                      {tabKey === 'reports' ? 'Download PDF' : 'Export report'}
                    </button>
                  )}
                </div>
              </div>

              {tabKey === 'overview' && (
                <>
                  <Stats c={c} jump={jump} />
                  <Charts c={c} jump={jump} />
                  <OverviewWidgets c={c} jump={jump} openTab={k => nav(k)} />
                  <section className="panel flush">
                    <div className="row pad">
                      <h2>Priority findings</h2>
                      <button className="textBtn" onClick={() => nav('findings')}>
                        View all <ArrowUpRight size={15} />
                      </button>
                    </div>
                    <Table
                      short
                      c={c}
                      rows={c.events.filter(e => active(c, e)).reverse().sort((a, b) => b.risk - a.risk).slice(0, 6)}
                      open={open}
                    />
                  </section>
                  <Leads c={c} open={open} />
                </>
              )}

              {tabKey === 'explorer' && (
                <Timeline
                  key={JSON.stringify(filter)}
                  c={c}
                  initial={filter}
                  open={open}
                  mode="table"
                  onBulkReview={write ? (ids, disp) => run(async () => {
                    await api(`cases/${c.id}/bulk-review`, { events: ids, disposition: disp });
                    await load(c.id);
                    notify(`Updated ${ids.length} findings to ${disp}`);
                  }) : undefined}
                />
              )}

              {tabKey === 'findings' && (
                <>
                  <FindingsExtras
                    c={c}
                    jump={jump}
                    open={open}
                    writer={writer}
                    onToggleExtended={() => run(async () => {
                      const next = { ...(c.config || {}), extended_rules: !c.config?.extended_rules };
                      await api(`cases/${c.id}/reanalyze`, { config: next });
                      await load(c.id);
                    })}
                  />
                  <Timeline
                    key={JSON.stringify(filter)}
                    c={c}
                    initial={filter}
                    open={open}
                    mode="table"
                    onBulkReview={write ? (ids, disp) => run(async () => {
                      await api(`cases/${c.id}/bulk-review`, { events: ids, disposition: disp });
                      await load(c.id);
                      notify(`Updated ${ids.length} findings to ${disp}`);
                    }) : undefined}
                  />
                </>
              )}

              {tabKey === 'timeline' && <Timeline key={'tl-' + JSON.stringify(filter)} c={c} initial={filter} open={open} mode="visual" />}

              {tabKey === 'relationships' && <Network c={c} jump={jump} />}

              {tabKey === 'ml' && (
                <MLAnalyticsView
                  c={c}
                  writer={writer}
                  run={run}
                  onReanalyze={patch => run(async () => {
                    await api(`cases/${c.id}/reanalyze`, { config: { ...(c.config || {}), ...patch } });
                    await load(c.id);
                  })}
                />
              )}

              {tabKey === 'evidence' && (
                <>
                  <EvidenceLocker c={c} writer={writer} run={run} reload={load} jump={jump} />
                  <Ledger history={c.history} title="Evidence custody ledger" />
                </>
              )}

              {tabKey === 'notes' && (
                <>
                  <Notes c={c} change={change} open={open} write={write} />
                  <section className="panel flush">
                    <div className="row pad"><h2>Bookmarks ({c.bookmarks.length})</h2></div>
                    <Table c={c} rows={c.events.filter(e => c.bookmarks.includes(e.id))} open={open} />
                  </section>
                  {writer && (
                    <div className="actions">
                      <button className="secondary" onClick={() => change(c.closed ? 'reopen' : 'close')}>
                        {c.closed ? 'Reopen case' : 'Close case'}
                      </button>
                      <select aria-label="Case status" value={curStatus} onChange={e => change('status', '', e.target.value)}>
                        {['Open', 'In Review', 'Escalated', 'Closed'].map(k => <option key={k} value={k}>{k}</option>)}
                      </select>
                    </div>
                  )}
                </>
              )}

              {tabKey === 'reports' && (
                <>
                  <Leads c={c} open={open} />
                  <ReportsCenter c={c} writer={writer} exportFile={exportFile} openManifest={openManifest} />
                </>
              )}

              {tabKey === 'audit' && <Ledger history={c.history} title="Case chain-of-custody ledger" />}

              {id && <Detail key={id} c={c} id={id} open={open} write={write} change={change} />}
            </motion.div>
          )}
        </main>
      </div>

      {modal && (
        <div className="veil" onMouseDown={ev => { if (ev.target === ev.currentTarget) dialog(false); }}>
          <div className="modal panel stack" role="dialog" aria-label="New case">
            <div className="row">
              <h2>New investigation</h2>
              <button className="bare" aria-label="Close import" onClick={() => dialog(false)}>
                <X size={17} />
              </button>
            </div>
            <form className="stack" onSubmit={e => { e.preventDefault(); create(false, new FormData(e.currentTarget)); }}>
              <label>
                Case name
                <input name="name" placeholder="e.g. August access review" maxLength={90} required />
              </label>
              <label className="drop">
                <Upload size={22} aria-hidden="true" />
                Choose one or more logs
                <input type="file" multiple required onChange={e => choose(Array.from(e.target.files || []))} />
                <small>CSV, JSON, JSONL, Apache or SSH · 16 files · 16 MiB total · 50,000 events</small>
              </label>
              <label>
                Evidence source / provenance (optional)
                <input name="provenance" placeholder="e.g. Authorized lab export" maxLength={140} />
              </label>
              <div className="actions">
                <label>
                  Default UTC offset (minutes)
                  <input type="number" name="offset" defaultValue={0} min={-720} max={840} required />
                </label>
                <label>
                  Year for SSH logs
                  <input name="year" type="number" min={1970} max={2100} required defaultValue={new Date().getFullYear()} />
                </label>
              </div>
              <label className="check">
                <input required type="checkbox" />I am authorized to analyze these files.
              </label>
              <button className="primary" disabled={busy || !files.length}>
                Analyze files <ArrowRight size={16} />
              </button>
            </form>
            {demoButton}
          </div>
        </div>
      )}
    </div>
  );
}
