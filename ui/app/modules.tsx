import { FormEvent, useEffect, useState } from 'react';
import { Bar, BarChart, CartesianGrid, ReferenceLine, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts';
import { ArrowRight, CheckCircle2, Copy, Cpu, Download, FileCheck2, FolderOpen, GitCompare, HardDrive, LockKeyhole, Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2, Upload } from 'lucide-react';
import { api, BenchmarkPayload, bytesFmt, Case, CompareResult, CustomRule, DetectionConfig, download, fmt, Header, pct, SettingsPayload, stamp, statusColors } from './model';
import { Badge, Filter, Open } from './review';
import { tipStyle } from './visuals';

type Jump = (f: Filter) => void;
type RunFn = (task: () => Promise<unknown>) => Promise<boolean>;

export function CasesView({
  all,
  activeId,
  writer,
  isAdmin,
  run,
  reload,
  onSelect,
  onNew,
  onDemo,
  onStatus,
}: {
  all: Header[];
  activeId?: string;
  writer: boolean;
  isAdmin: boolean;
  run: RunFn;
  reload: (cid?: string) => Promise<void>;
  onSelect: (cid: string) => void;
  onNew: () => void;
  onDemo: () => void;
  onStatus: (cid: string, status: string) => void;
}) {
  const [q, setQ] = useState('');
  const [st, setSt] = useState('');
  const [aclCase, setAclCase] = useState<string>('');
  const [aclData, setAclData] = useState<{ restricted: boolean; entries: { username: string; access: 'read' | 'write' }[]; users: { name: string; role: string; enabled: number }[] } | null>(null);
  const rows = all.filter(a => {
    const s = a.status || (a.closed ? 'Closed' : 'Open');
    if (st && s !== st) return false;
    if (q && !`${a.name} ${a.id}`.toLowerCase().includes(q.toLowerCase())) return false;
    return true;
  });

  function openAcl(cid: string) {
    if (aclCase === cid) { setAclCase(''); setAclData(null); return; }
    run(async () => {
      const data = await api(`cases/${cid}/access`);
      setAclCase(cid);
      setAclData(data);
    });
  }

  return (
    <div className="stack">
      <div className="panel row" style={{ gap: 10 }}>
        <input aria-label="Search cases" placeholder="Search cases by name or ID" value={q} onChange={e => setQ(e.target.value)} style={{ flex: 1, minWidth: 180 }} />
        <select aria-label="Filter case status" value={st} onChange={e => setSt(e.target.value)}>
          <option value="">All statuses</option>
          {['Open', 'In Review', 'Escalated', 'Closed'].map(k => <option key={k} value={k}>{k}</option>)}
        </select>
        {writer && (
          <>
            <button className="secondary" onClick={onDemo}><Plus size={15} />Demo case</button>
            <button className="primary" onClick={onNew}><Upload size={15} />Import logs</button>
          </>
        )}
      </div>
      {!rows.length ? (
        <div className="panel empty">No cases match your filter.</div>
      ) : (
        <div className="casesGrid">
          {rows.map(a => {
            const cur = a.status || (a.closed ? 'Closed' : 'Open');
            const color = statusColors[cur] || '#5999FF';
            return (
              <div key={a.id} className="panel stack" style={{ gap: 10, borderColor: a.id === activeId ? 'var(--mint)' : undefined }}>
                <div className="row">
                  <span className="mono faint">CASE {a.id}</span>
                  <span className="badge" style={{ color, backgroundColor: color + '1E', border: `1px solid ${color}33` }}>
                    <i className="dot" style={{ background: color }} />{cur}
                  </span>
                </div>
                <div>
                  <h2 style={{ marginBottom: 4 }}>{a.name}</h2>
                  <small>{fmt(a.count)} events · Created {stamp(a.created)} UTC</small>
                </div>
                <div className="meta" style={{ marginTop: 0 }}>
                  {a.demo && <span className="tag">Synthetic</span>}
                  {a.restricted && <span className="tag redTag"><LockKeyhole size={11} />Restricted</span>}
                  {a.id === activeId && <span className="tag mintTag">Active</span>}
                </div>
                <div className="row" style={{ marginTop: 'auto', gap: 8 }}>
                  <button className="secondary" onClick={() => onSelect(a.id)}>
                    <FolderOpen size={14} />Open case
                  </button>
                  {isAdmin && (
                    <button className="secondary" onClick={() => openAcl(a.id)}>
                      <LockKeyhole size={13} />Access
                    </button>
                  )}
                  {writer && (
                    <select aria-label={`Status for ${a.name}`} value={cur} onChange={e => onStatus(a.id, e.target.value)}>
                      {['Open', 'In Review', 'Escalated', 'Closed'].map(k => <option key={k} value={k}>{k}</option>)}
                    </select>
                  )}
                </div>
                {isAdmin && aclCase === a.id && aclData && (
                  <div className="subcard stack" style={{ gap: 8 }}>
                    <label className="check">
                      <input type="checkbox" checked={aclData.restricted} onChange={e => setAclData({ ...aclData, restricted: e.target.checked })} />
                      Restrict case to listed users (+ admins)
                    </label>
                    {aclData.restricted && aclData.users.filter(u => u.role !== 'admin').map(u => {
                      const entry = aclData.entries.find(e => e.username === u.name);
                      const curVal = entry?.access || 'none';
                      return (
                        <div key={u.name} className="row">
                          <small><b>{u.name}</b> ({u.role})</small>
                          <select aria-label={`Access for ${u.name}`} value={curVal} onChange={e => {
                            const next = aclData.entries.filter(x => x.username !== u.name);
                            if (e.target.value === 'read' || e.target.value === 'write') next.push({ username: u.name, access: e.target.value });
                            setAclData({ ...aclData, entries: next });
                          }}>
                            <option value="none">No access</option>
                            <option value="read">Read</option>
                            <option value="write">Read &amp; Write</option>
                          </select>
                        </div>
                      );
                    })}
                    <div className="actions">
                      <button className="primary" style={{ minHeight: 30, padding: '4px 10px', fontSize: 12 }} onClick={() => run(async () => {
                        await api(`cases/${a.id}/access`, { restricted: aclData.restricted, entries: aclData.entries });
                        setAclCase('');
                        setAclData(null);
                        await reload(activeId);
                      })}>Save ACL</button>
                      <button className="secondary" style={{ minHeight: 30, padding: '4px 10px', fontSize: 12 }} onClick={() => { setAclCase(''); setAclData(null); }}>Cancel</button>
                    </div>
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}

export function FindingsExtras({
  c,
  jump,
  open,
  writer,
  onToggleExtended,
}: {
  c: Case;
  jump: Jump;
  open: Open;
  writer: boolean;
  onToggleExtended: () => void;
}) {
  const s = c.summary;
  const incidents = c.incidents || [];
  const mitreHits = c.analytics?.mitre_hits || [];
  const extOn = !!c.config?.extended_rules;

  return (
    <div className="stack">
      <section className="panel">
        <div className="row">
          <h2>Detection comparison</h2>
          <div className="actions">
            <span className="tag">{extOn ? 'Extended (R1–R12)' : 'Core baseline (R1–R6)'}</span>
            {writer && !c.closed && (
              <button className="secondary" style={{ minHeight: 32, padding: '4px 10px', fontSize: 12 }} onClick={onToggleExtended}>
                <RefreshCw size={13} />{extOn ? 'Switch to R1–R6' : 'Run R7–R12 rules'}
              </button>
            )}
          </div>
        </div>
        <div className="compare">
          {[['Rules', s.rules], ['Model', s.ml], ['Both', s.both], ['Model only', Math.max(0, s.ml - s.both)]].map(([k, n]) => (
            <button key={k} onClick={() => jump({ risk: String(k) })}>
              {k}
              <strong>{n}</strong>
            </button>
          ))}
        </div>
        <small>
          {c.model.enabled ? `Isolation/anomaly mode: ${c.model.mode || 'iforest_v1'} · threshold ${c.model.threshold}` : 'Behavioral model inactive below 64 events or disabled'} · Raw flags before review.
        </small>
      </section>

      {incidents.length > 0 && (
        <section className="panel">
          <div className="row">
            <h2>Correlated incident clusters ({incidents.length})</h2>
            <small>Grouped by IP / cross-file account window</small>
          </div>
          <div className="casesGrid" style={{ marginTop: 12 }}>
            {incidents.slice(0, 6).map(inc => (
              <button key={inc.id} className="subcard" style={{ textAlign: 'left', cursor: 'pointer' }} onClick={() => open(inc.events[0])}>
                <div className="row">
                  <span className="mono teal">{inc.id}</span>
                  <Badge value={inc.severity} />
                </div>
                <div style={{ fontWeight: 600, margin: '6px 0 4px' }}>{inc.headline}</div>
                <div className="meta" style={{ marginTop: 0 }}>
                  {inc.cross_file && <span className="tag orangeTag">Cross-file</span>}
                  <span className="tag">{inc.count} {inc.count === 1 ? 'event' : 'events'}</span>
                  <span className="tag">{inc.sources.join(', ')}</span>
                </div>
                <small style={{ display: 'block', marginTop: 6 }}>{inc.ips.slice(0, 2).join(', ') || 'n/a'} · {inc.accounts.slice(0, 2).join(', ') || 'n/a'}</small>
              </button>
            ))}
          </div>
        </section>
      )}

      {mitreHits.length > 0 && (
        <section className="panel">
          <div className="row">
            <h2>Contextual MITRE ATT&amp;CK mapping</h2>
            <small>Contextual reference only — not attribution</small>
          </div>
          <div className="meta" style={{ marginTop: 10 }}>
            {mitreHits.map(m => <span key={m.technique} className="tag">{m.technique} ({m.count})</span>)}
          </div>
        </section>
      )}
    </div>
  );
}

export function MLAnalyticsView({
  c,
  writer,
  run,
  onReanalyze,
}: {
  c: Case;
  writer: boolean;
  run: RunFn;
  onReanalyze: (patch: Partial<DetectionConfig>) => void;
}) {
  const [bench, setBench] = useState<BenchmarkPayload | null>(null);
  const [ollama, setOllama] = useState<{ available: boolean; models: string[]; note: string } | null>(null);

  useEffect(() => {
    api('ml/benchmark').then(setBench).catch(() => {});
    api('settings/ollama').then(setOllama).catch(() => {});
  }, []);

  const m = c.model;
  const fb = c.feedback;
  const indep = bench?.ml_evaluation?.independent_study;
  const base = bench?.ml_evaluation?.baseline_study || bench?.benchmark?.study;
  const perf = bench?.ml_evaluation?.performance || [];

  return (
    <div className="stack">
      <div className="splitEven">
        <section className="panel stack" style={{ gap: 10 }}>
          <div className="row">
            <h2>Active model configuration</h2>
            <span className="tag mintTag">{m.enabled ? (m.mode || 'iforest_v1') : 'Inactive'}</span>
          </div>
          <div className="subcard">
            <div className="row"><small>Reference mode</small><b>{m.reference || 'within-case'}</b></div>
            <div className="row"><small>Threshold</small><b className="mono">{m.threshold ?? 'n/a'}</b></div>
            <div className="row"><small>Features</small><b>{m.features.length}</b></div>
            <div className="row"><small>Trees / Seed</small><b className="mono">{m.trees || 0} / {m.seed ?? 42}</b></div>
            <div className="row"><small>Duplicate records detected</small><b>{m.duplicate_count ?? 0}</b></div>
          </div>
          {writer && !c.closed && (
            <div className="actions">
              {([
                ['iforest_v1', 'IForest v1 (baseline)'],
                ['iforest_v2', 'IForest v2 (14 features)'],
                ['robust_zscore', 'Robust Z-Score'],
              ] as const).map(([mode, label]) => (
                <button
                  key={mode}
                  className={c.config?.ml_mode === mode ? 'primary' : 'secondary'}
                  style={{ minHeight: 32, padding: '5px 10px', fontSize: 12 }}
                  onClick={() => onReanalyze({ ml_mode: mode })}
                >
                  {label}
                </button>
              ))}
            </div>
          )}
          <small>Original evidence bytes are never modified when switching models or re-running analysis.</small>
        </section>

        <section className="panel stack" style={{ gap: 10 }}>
          <div className="row">
            <h2>Anomaly score distribution</h2>
            <small>{m.enabled ? 'Threshold line shown' : 'Requires >= 64 events'}</small>
          </div>
          {m.enabled && m.distribution && m.distribution.length > 0 ? (
            <div className="plotSm">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={m.distribution} margin={{ left: -16, right: 6, top: 8, bottom: 2 }}>
                  <CartesianGrid vertical={false} stroke="#23303E" strokeDasharray="3 4" />
                  <XAxis dataKey="label" fontSize={10} stroke="#8A9AB0" minTickGap={18} />
                  <YAxis fontSize={10} stroke="#8A9AB0" allowDecimals={false} />
                  <Tooltip contentStyle={tipStyle} />
                  <Bar dataKey="total" name="All events" fill="#5999FF" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="flagged" name="Flagged" fill="#FF5263" radius={[3, 3, 0, 0]} />
                  {m.threshold !== null && <ReferenceLine x={m.distribution.find(d => d.hi >= (m.threshold || 0))?.label} stroke="#63EBC4" strokeDasharray="4 4" />}
                </BarChart>
              </ResponsiveContainer>
            </div>
          ) : (
            <p className="empty">Score distribution unavailable for this case.</p>
          )}
        </section>
      </div>

      {fb && (
        <section className="panel flush">
          <div className="row pad">
            <h2>Analyst feedback (live case triage)</h2>
            <span className="tag">{fb.confirmed} Confirmed · {fb.benign} Benign · {fb.open} Open</span>
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Detector</th><th>Confirmed (TP)</th><th>Benign (FP)</th><th>Open</th><th>Reviewed precision</th><th>FPR (reviewed)</th>
                </tr>
              </thead>
              <tbody>
                {fb.detectors.map(d => (
                  <tr key={d.detector} style={{ cursor: 'default' }}>
                    <td className="mono">{d.detector}</td>
                    <td>{d.confirmed}</td>
                    <td>{d.benign}</td>
                    <td>{d.open}</td>
                    <td>{pct(d.reviewed_precision)}</td>
                    <td>{pct(d.false_positive_rate)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
            {!fb.detectors.length && <p className="empty">No flagged detections in this case.</p>}
          </div>
          {fb.noisy_detectors && fb.noisy_detectors.length > 0 && (
            <div className="pad" style={{ borderTop: '1px solid var(--border)' }}>
              <small className="orange">
                High false-positive rate detected: {fb.noisy_detectors.map(n => `${n.detector} (${pct(n.false_positive_rate)}, ${n.benign}/${n.reviewed} benign)`).join(', ')}. Consider raising thresholds or keeping this rule opt-in.
              </small>
            </div>
          )}
          {fb.benign_patterns && fb.benign_patterns.length > 0 && (
            <div className="pad" style={{ borderTop: '1px solid var(--border)' }}>
              <small style={{ display: 'block', marginBottom: 6 }}>Recurring benign signatures (analyst feedback):</small>
              <div className="meta" style={{ marginTop: 0 }}>
                {fb.benign_patterns.slice(0, 6).map((p, i) => (
                  <span key={i} className="tag">{p.detector} · {p.ip || 'no IP'} · {p.user || 'no user'} ({p.count})</span>
                ))}
              </div>
            </div>
          )}
        </section>
      )}

      {base && (
        <section className="panel flush">
          <div className="row pad">
            <div>
              <h2>Baseline controlled experiment (preserved: 10,030 events / 330 positives)</h2>
              <small>Seeds 31–35 · Within-case Isolation Forest added 87 false positives with zero recall gain — kept strictly honest as exploratory baseline.</small>
            </div>
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr><th>Method</th><th>TP</th><th>FP</th><th>FN</th><th>TN</th><th>Precision</th><th>Recall</th><th>F1</th></tr>
              </thead>
              <tbody>
                {Object.entries(base).map(([name, r]) => (
                  <tr key={name} style={{ cursor: 'default' }}>
                    <td><b>{name}</b></td>
                    <td>{fmt(r.tp)}</td><td>{fmt(r.fp)}</td><td>{fmt(r.fn)}</td><td>{fmt(r.tn)}</td>
                    <td>{pct(r.precision)}</td><td>{pct(r.recall)}</td><td>{r.f1.toFixed(3)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {indep && (
        <section className="panel flush">
          <div className="row pad">
            <div>
              <h2>Independent held-out evaluation (time-separated)</h2>
              <small>{indep.protocol} ({fmt(indep.total_events)} events, {fmt(indep.total_positives)} labeled positives, {indep.total_incidents} incidents)</small>
              {indep.overlap_audit && (
                <div className="meta" style={{ marginTop: 6 }}>
                  <span className="tag mintTag">Exact record overlap: {indep.overlap_audit.exact_record_overlap}</span>
                  <span className="tag mintTag">Timestamp overlap: {indep.overlap_audit.timestamp_overlap}</span>
                  <span className="tag">Train events: {fmt(indep.overlap_audit.train_events)}</span>
                </div>
              )}
            </div>
          </div>
          <div className="scroll">
            <table>
              <thead>
                <tr>
                  <th>Method</th><th>TP</th><th>FP</th><th>Precision</th><th>Event Recall</th><th>Incident Recall</th><th>F1</th><th>FPR</th><th>Latency</th>
                </tr>
              </thead>
              <tbody>
                {Object.entries(indep.methods).map(([name, r]) => (
                  <tr key={name} style={{ cursor: 'default' }}>
                    <td><b>{name}</b></td>
                    <td>{fmt(r.tp)}</td><td>{fmt(r.fp)}</td>
                    <td>{pct(r.precision)}</td><td>{pct(r.recall)}</td>
                    <td className="teal">{pct(r.incident_recall)} ({r.incident_hits}/{r.incident_total})</td>
                    <td>{r.f1.toFixed(3)}</td><td>{pct(r.fpr)}</td>
                    <td className="mono">{r.latency_ms.toFixed(1)} ms</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      <div className="splitEven">
        {perf.length > 0 && (
          <section className="panel flush">
            <div className="row pad"><h2>Pipeline throughput &amp; memory</h2><small>tracemalloc peak</small></div>
            <div className="scroll">
              <table>
                <thead><tr><th>Events</th><th>Median (s)</th><th>Events/s</th><th>Peak Py RAM</th></tr></thead>
                <tbody>
                  {perf.map(p => (
                    <tr key={p.events} style={{ cursor: 'default' }}>
                      <td>{fmt(p.events)}</td><td className="mono">{p.median_s.toFixed(4)}</td>
                      <td>{fmt(p.events_per_second)}</td><td className="mono">{p.peak_python_mib.toFixed(1)} MiB</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </section>
        )}

        <section className="panel stack" style={{ gap: 8 }}>
          <div className="row">
            <h2 className="flex items-center gap-2"><Cpu size={16} className="teal" />Local summarization engine</h2>
            <button className="secondary" style={{ minHeight: 30, padding: '4px 10px', fontSize: 12 }} onClick={() => run(async () => setOllama(await api('settings/ollama')))}>
              Check Ollama
            </button>
          </div>
          <p style={{ margin: 0 }}>Primary: <b>Offline TF-IDF + MMR evidence ranking</b> (zero external APIs, zero data leaves laptop).</p>
          <div className="subcard">
            <div className="row">
              <small>Optional localhost Ollama</small>
              <span className={ollama?.available ? 'tag mintTag' : 'tag'}>{ollama?.available ? 'Detected' : 'Not running'}</span>
            </div>
            <small style={{ display: 'block', marginTop: 4 }}>{ollama?.note || 'Checking local endpoint…'}</small>
            {!!ollama?.models?.length && <small className="mono" style={{ display: 'block', marginTop: 4 }}>Models: {ollama.models.join(', ')}</small>}
          </div>
        </section>
      </div>
    </div>
  );
}

export function EvidenceLocker({
  c,
  writer,
  run,
  reload,
  jump,
}: {
  c: Case;
  writer: boolean;
  run: RunFn;
  reload: (cid?: string) => Promise<void>;
  jump: Jump;
}) {
  const path = 'cases/' + c.id;
  const [results, verify] = useState<Record<string, string>>({});
  const [editing, setEditing] = useState<string>('');
  const [prov, setProv] = useState('');
  const [tagsText, setTagsText] = useState('');
  const [left, setLeft] = useState(c.sources[0]?.id || '');
  const [right, setRight] = useState(c.sources[1]?.id || c.sources[0]?.id || '');
  const [cmp, setCmp] = useState<CompareResult | null>(null);

  return (
    <div className="stack">
      <section className="panel">
        <div className="row">
          <h2>Evidence locker ({c.sources.length} files)</h2>
          <div className="actions">
            <button className="secondary" onClick={() => run(async () => {
              const r = await api(path + '/source/verify-all');
              const map: Record<string, string> = {};
              for (const [k, v] of Object.entries(r.results as Record<string, { ok: boolean }>)) {
                map[k] = v.ok ? 'Verified' : 'Integrity failure';
              }
              verify(map);
              await reload(c.id);
            })}>
              <ShieldCheck size={15} />Verify all
            </button>
            {writer && (
              <button className="secondary" onClick={() => run(async () => {
                await download(path + '/manifest', `TraceLens-${c.id}-manifest.json`);
                await reload(c.id);
              })}>
                <FileCheck2 size={15} />Export manifest
              </button>
            )}
            <button className="textBtn" onClick={() => jump({ saved: 'yes' })}>Bookmarks ({c.bookmarks.length})</button>
          </div>
        </div>

        {c.sources.map(s => (
          <div className="source entry" key={s.id}>
            <div className="row">
              <button className="textBtn" onClick={() => jump({ source: s.id })}>
                {s.id} · {s.name}
              </button>
              <small>{s.format} · {fmt(s.count)} accepted · {bytesFmt(s.size)}</small>
            </div>
            <div className="meta" style={{ marginTop: 6 }}>
              <span className="tag">Acquired {stamp(s.acquired_at || c.created)} UTC</span>
              {s.provenance && <span className="tag mintTag">{s.provenance}</span>}
              {(s.tags || []).map(t => <span key={t} className="tag orangeTag">#{t}</span>)}
            </div>
            <div className="mono wrap">SHA-256 · {s.sha256}</div>
            {!!s.rejected && <p className="red">{s.rejected} rejected. First rejected records: {s.errors.join(', ')}</p>}
            <div className="actions">
              <button className="secondary" onClick={() => run(async () => {
                await navigator.clipboard?.writeText(s.sha256);
              })}>
                <Copy size={14} />Copy hash
              </button>
              <button className="secondary" onClick={() => run(async () => {
                const r = await api(path + '/source/' + s.id + '/verify');
                verify({ ...results, [s.id]: r.ok ? 'Verified' : 'Integrity failure' });
                await reload(c.id);
              })}>
                <ShieldCheck size={15} />Verify
              </button>
              {writer && (
                <>
                  <button className="secondary" onClick={() => run(async () => {
                    await download(path + '/source/' + s.id + '/download', s.name + '.bin');
                    await reload(c.id);
                  })}>
                    <Download size={15} />Original
                  </button>
                  {!c.closed && (
                    <button className="secondary" onClick={() => {
                      if (editing === s.id) { setEditing(''); return; }
                      setEditing(s.id);
                      setProv(s.provenance || '');
                      setTagsText((s.tags || []).join(', '));
                    }}>
                      Tags / source
                    </button>
                  )}
                </>
              )}
              {results[s.id] && <strong className={results[s.id] === 'Verified' ? 'teal' : 'red'}>{results[s.id]}</strong>}
            </div>

            {editing === s.id && (
              <form className="subcard stack" style={{ marginTop: 10, gap: 8 }} onSubmit={e => {
                e.preventDefault();
                run(async () => {
                  const tags = tagsText.split(',').map(x => x.trim()).filter(Boolean);
                  await api(path + '/source/' + s.id + '/meta', { provenance: prov, tags });
                  setEditing('');
                  await reload(c.id);
                });
              }}>
                <label>Evidence source / provenance
                  <input value={prov} onChange={e => setProv(e.target.value)} maxLength={140} placeholder="e.g. Lab gateway export" />
                </label>
                <label>Tags (comma-separated)
                  <input value={tagsText} onChange={e => setTagsText(e.target.value)} placeholder="edge, primary, auth" />
                </label>
                <div className="actions">
                  <button className="primary" type="submit">Save metadata</button>
                  <button className="secondary" type="button" onClick={() => setEditing('')}>Cancel</button>
                </div>
              </form>
            )}

            {s.verifications && s.verifications.length > 0 && (
              <details style={{ marginTop: 8 }}>
                <summary className="faint" style={{ cursor: 'pointer' }}>Verification history ({s.verifications.length})</summary>
                <div style={{ marginTop: 6 }}>
                  {s.verifications.slice(0, 5).map((vr, idx) => (
                    <div key={idx} className="mono" style={{ fontSize: 11, color: vr.action === 'Integrity failure' ? '#FF7885' : '#8AA3B8' }}>
                      {stamp(vr.time)} UTC · {vr.actor} · {vr.action}
                    </div>
                  ))}
                </div>
              </details>
            )}
          </div>
        ))}
      </section>

      {c.sources.length >= 2 && (
        <section className="panel stack" style={{ gap: 12 }}>
          <div className="row">
            <h2 className="flex items-center gap-2"><GitCompare size={17} className="teal" />Side-by-side evidence comparison</h2>
          </div>
          <div className="actions">
            <select aria-label="Left evidence file" value={left} onChange={e => setLeft(e.target.value)}>
              {c.sources.map(s => <option key={s.id} value={s.id}>{s.id} · {s.name}</option>)}
            </select>
            <select aria-label="Right evidence file" value={right} onChange={e => setRight(e.target.value)}>
              {c.sources.map(s => <option key={s.id} value={s.id}>{s.id} · {s.name}</option>)}
            </select>
            <button className="secondary" onClick={() => run(async () => setCmp(await api(`${path}/compare?left=${left}&right=${right}`)))}>
              Compare files
            </button>
          </div>
          {cmp && (
            <div className="splitEven">
              {[cmp.left, cmp.right].map(side => (
                <div key={side.id} className="subcard stack" style={{ gap: 4 }}>
                  <b>{side.id} · {side.name}</b>
                  <small>{side.format} · {fmt(side.events)} events · {side.flagged} flagged</small>
                  <small>{side.unique_ips} unique IPs · {side.unique_users} unique accounts</small>
                  <div className="mono" style={{ fontSize: 10.5 }}>{side.sha256.slice(0, 24)}…</div>
                </div>
              ))}
              <div className="subcard" style={{ gridColumn: '1 / -1' }}>
                <div className="meta" style={{ marginTop: 0 }}>
                  <span className="tag mintTag">{cmp.shared_ip_count} shared IPs</span>
                  <span className="tag">{cmp.shared_user_count} shared accounts</span>
                  <span className="tag orangeTag">{cmp.time_overlap ? `Overlap: ${stamp(cmp.time_overlap[0])} – ${stamp(cmp.time_overlap[1])} UTC` : 'No time overlap'}</span>
                </div>
                {cmp.shared_ips.length > 0 && <p className="mono wrap" style={{ marginBottom: 4 }}>IPs: {cmp.shared_ips.join(', ')}</p>}
                {cmp.shared_users.length > 0 && <p className="mono wrap" style={{ marginBottom: 0 }}>Accounts: {cmp.shared_users.join(', ')}</p>}
              </div>
            </div>
          )}
        </section>
      )}
    </div>
  );
}

export function ReportsCenter({
  c,
  writer,
  exportFile,
  openManifest,
}: {
  c: Case;
  writer: boolean;
  exportFile: (fmt: string) => void;
  openManifest: () => void;
}) {
  return (
    <div className="stack">
      <div className="splitEven">
        <section className="panel stack" style={{ gap: 10 }}>
          <h2>Report readiness</h2>
          <div className="subcard stack" style={{ gap: 6 }}>
            <div className="row"><small>Case ID</small><b className="mono">{c.id}</b></div>
            <div className="row"><small>Case status</small><span className="tag">{c.status || (c.closed ? 'Closed' : 'Open')}</span></div>
            <div className="row"><small>Evidence files</small><b>{c.sources.length} (SHA-256 recorded)</b></div>
            <div className="row"><small>Selected/bookmarked records</small><b>{c.bookmarks.length} bookmarked · {Object.keys(c.reviews).length} reviewed</b></div>
            <div className="row"><small>Notes included</small><b>{c.notes.length}</b></div>
            <div className="row"><small>Ledger chain</small><span className={c.history.valid ? 'tag mintTag' : 'tag redTag'}>{c.history.valid ? 'Valid' : 'Failed'}</span></div>
          </div>
          <small>PDF reports include cover branding, KPI strip, vector severity &amp; detector charts, evidence inventory with SHA-256 digests, incident clusters, ML caveats, limitations, custody log, and Page X of Y numbering.</small>
        </section>
        <section className="panel stack" style={{ gap: 10 }}>
          <h2>Export case data</h2>
          <p style={{ margin: 0 }}>
            {writer ? 'Exports leave encrypted storage in plaintext. Store downloaded files in an approved local location.' : 'Exports require analyst or administrator access.'}
          </p>
          {writer && (
            <div className="actions">
              {['PDF', 'JSON', 'CSV'].map(f => (
                <button className={f === 'PDF' ? 'primary' : 'secondary'} key={f} onClick={() => exportFile(f.toLowerCase())}>
                  <Download size={15} />{f}
                </button>
              ))}
              <button className="secondary" onClick={openManifest}>
                <FileCheck2 size={15} />Manifest JSON
              </button>
            </div>
          )}
          <small>CSV neutralizes leading formula characters (`=`, `+`, `-`, `@`). Use JSON for lossless normalized records and schema v2 manifest.</small>
        </section>
      </div>
      <section className="panel">
        <h2>Recommended defensive actions</h2>
        {c.summary.actions.map(a => <div className="entry" key={a}>{a}</div>)}
        {!c.summary.actions.length && <p>Verify source coverage before closing the investigation.</p>}
      </section>
    </div>
  );
}

export function SettingsView({
  c,
  isAdmin,
  writer,
  run,
  reload,
}: {
  c: Case | null;
  isAdmin: boolean;
  writer: boolean;
  run: RunFn;
  reload: (cid?: string) => Promise<void>;
}) {
  const [meta, setMeta] = useState<SettingsPayload | null>(null);
  const [draft, setDraft] = useState<DetectionConfig | null>(null);
  const [newRule, setNewRule] = useState<Omit<CustomRule, 'id' | 'enabled'>>({
    name: '', field: 'action', operator: 'contains', value: '', risk: 55, recommendation: 'Verify against change approval.',
  });

  useEffect(() => {
    api('settings').then((s: SettingsPayload) => {
      setMeta(s);
      setDraft(c?.config ? { ...c.config } : { ...s.config });
    }).catch(() => {});
  }, [c?.id]);

  if (!draft) return <div className="panel skeleton" style={{ height: 180 }} />;

  function num(key: keyof DetectionConfig, value: string) {
    setDraft(d => (d ? { ...d, [key]: Number(value) } : d));
  }

  function addRule(e: FormEvent) {
    e.preventDefault();
    if (!newRule.name.trim() || !newRule.value.trim()) return;
    const id = `C${(draft!.custom_rules.length + 1)}`;
    setDraft({
      ...draft!,
      custom_rules: [...draft!.custom_rules, { ...newRule, id, enabled: true }],
    });
    setNewRule({ name: '', field: 'action', operator: 'contains', value: '', risk: 55, recommendation: 'Verify against change approval.' });
  }

  return (
    <div className="stack">
      <div className="splitEven">
        <section className="panel stack" style={{ gap: 12 }}>
          <h2>Detection engine profile</h2>
          <label className="check">
            <input type="checkbox" checked={draft.extended_rules} onChange={e => setDraft({ ...draft, extended_rules: e.target.checked })} />
            Enable extended defensive rules (R7–R12)
          </label>
          <label className="check">
            <input type="checkbox" checked={draft.deduplicate} onChange={e => setDraft({ ...draft, deduplicate: e.target.checked })} />
            Exclude exact duplicate normalized events from scoring
          </label>
          <div className="actions">
            <label>R1 failures<input type="number" min={2} max={100} value={draft.r1_count} onChange={e => num('r1_count', e.target.value)} /></label>
            <label>R1 window (s)<input type="number" min={30} max={3600} value={draft.r1_window} onChange={e => num('r1_window', e.target.value)} /></label>
            <label>R2 prior fails<input type="number" min={1} max={50} value={draft.r2_count} onChange={e => num('r2_count', e.target.value)} /></label>
          </div>
          <div className="actions">
            <label>R6 accounts<input type="number" min={2} max={100} value={draft.r6_accounts} onChange={e => num('r6_accounts', e.target.value)} /></label>
            <label>R7 start (local)<input type="number" min={0} max={23} value={draft.r7_start_hour} onChange={e => num('r7_start_hour', e.target.value)} /></label>
            <label>R7 end (local)<input type="number" min={0} max={23} value={draft.r7_end_hour} onChange={e => num('r7_end_hour', e.target.value)} /></label>
            <label>R7 tz offset (min)<input type="number" min={-720} max={840} value={draft.r7_tz_offset ?? 0} onChange={e => num('r7_tz_offset', e.target.value)} /></label>
          </div>
          <label className="check">
            <input type="checkbox" checked={!!draft.r7_workdays_only} onChange={e => setDraft({ ...draft, r7_workdays_only: e.target.checked })} />
            R7 shift rule: also flag weekend authentication (local shift timezone)
          </label>
          <div className="actions">
            <label>R8 multi-IP<input type="number" min={2} max={50} value={draft.r8_ips} onChange={e => num('r8_ips', e.target.value)} /></label>
            <label>R9 denied<input type="number" min={2} max={100} value={draft.r9_count} onChange={e => num('r9_count', e.target.value)} /></label>
            <label>R10 burst/60s<input type="number" min={5} max={500} value={draft.r10_count} onChange={e => num('r10_count', e.target.value)} /></label>
          </div>
          <div className="actions">
            <label>ML mode
              <select value={draft.ml_mode} onChange={e => setDraft({ ...draft, ml_mode: e.target.value as DetectionConfig['ml_mode'] })}>
                <option value="iforest_v1">Isolation Forest v1 (9-feature baseline)</option>
                <option value="iforest_v2">Isolation Forest v2 (14-feature extended)</option>
                <option value="robust_zscore">Robust Z-Score (MAD baseline)</option>
                <option value="off">Disabled</option>
              </select>
            </label>
            <label>ML score floor<input type="number" step="0.01" min={0} max={1} value={draft.ml_floor} onChange={e => num('ml_floor', e.target.value)} /></label>
            <label>Quantile<input type="number" step="0.001" min={0.5} max={0.999} value={draft.ml_quantile} onChange={e => num('ml_quantile', e.target.value)} /></label>
          </div>
          <div className="actions">
            {writer && c && !c.closed && (
              <button className="primary" onClick={() => run(async () => {
                await api(`cases/${c.id}/reanalyze`, { config: draft });
                await reload(c.id);
              })}>
                <RefreshCw size={14} />Reanalyze current case
              </button>
            )}
            {isAdmin && (
              <button className="secondary" onClick={() => run(async () => {
                await api('settings', { config: draft });
              })}>
                <CheckCircle2 size={14} />Save workspace default
              </button>
            )}
          </div>
        </section>

        <section className="panel stack" style={{ gap: 12 }}>
          <h2>Security &amp; privacy posture</h2>
          <div className="subcard stack" style={{ gap: 7 }}>
            <div className="row"><small>Network binding</small><span className="tag mintTag">127.0.0.1 only</span></div>
            <div className="row"><small>Vault outside Git repo</small><span className={meta?.vault_inside_repo ? 'tag redTag' : 'tag mintTag'}>{meta?.vault_inside_repo ? 'Warning: inside repo' : 'Verified'}</span></div>
            <div className="row"><small>Encryption at rest</small><span className="tag mintTag">AES-256-GCM + scrypt</span></div>
            <div className="row"><small>Session expiry</small><b>{meta?.session_ttl_hours ?? 8} hours</b></div>
            <div className="row"><small>External telemetry / AI</small><span className="tag mintTag">None (offline)</span></div>
          </div>
          <small>Run <code className="mono">Backup-TraceLens.cmd</code> to store a verified SQLite online backup outside OneDrive and this repository. Keep your passphrase in a separate password manager.</small>
          <div className="subcard">
            <div className="row" style={{ marginBottom: 4 }}>
              <b className="flex items-center gap-2"><ShieldAlert size={14} className="orange" />Scope &amp; safety</b>
            </div>
            <small>Authorized, synthetic, or local logs only. No active scanning, exploitation, malware execution, or external uploads are implemented.</small>
          </div>
        </section>
      </div>

      <section className="panel stack" style={{ gap: 12 }}>
        <h2>User-defined defensive rules ({draft.custom_rules.length}/16)</h2>
        {draft.custom_rules.map((r, i) => (
          <div key={r.id + i} className="subcard row">
            <div>
              <b>{r.id} · {r.name}</b> <span className="tag">Risk {r.risk}</span>
              <div className="mono faint">{r.field} {r.operator} &quot;{r.value}&quot;</div>
            </div>
            <button className="danger" aria-label={`Remove ${r.name}`} onClick={() => setDraft({ ...draft, custom_rules: draft.custom_rules.filter((_, idx) => idx !== i) })}>
              <Trash2 size={14} />
            </button>
          </div>
        ))}
        <form className="actions" onSubmit={addRule}>
          <input placeholder="Rule name" value={newRule.name} onChange={e => setNewRule({ ...newRule, name: e.target.value })} maxLength={64} style={{ flex: 1, minWidth: 130 }} />
          <select aria-label="Rule field" value={newRule.field} onChange={e => setNewRule({ ...newRule, field: e.target.value as CustomRule['field'] })}>
            {['action', 'status', 'kind', 'message', 'user', 'ip'].map(f => <option key={f}>{f}</option>)}
          </select>
          <select aria-label="Rule operator" value={newRule.operator} onChange={e => setNewRule({ ...newRule, operator: e.target.value as CustomRule['operator'] })}>
            {['contains', 'equals', 'starts_with', 'ends_with'].map(o => <option key={o}>{o}</option>)}
          </select>
          <input placeholder="Match value" value={newRule.value} onChange={e => setNewRule({ ...newRule, value: e.target.value })} maxLength={120} style={{ flex: 1, minWidth: 130 }} />
          <input aria-label="Rule risk" type="number" min={1} max={100} value={newRule.risk} onChange={e => setNewRule({ ...newRule, risk: Number(e.target.value) })} style={{ width: 82 }} />
          <button className="secondary" type="submit"><Plus size={14} />Add rule</button>
        </form>
        <small>Safe literal matchers only (no catastrophic-backtracking regex). Click &ldquo;Reanalyze current case&rdquo; or &ldquo;Save workspace default&rdquo; to apply.</small>
      </section>
    </div>
  );
}

export function BackupsPanel({ run }: { run: RunFn }) {
  const [items, setItems] = useState<{ id: string; size: number; created: string; recorded_sha256: string }[]>([]);
  const [status, setStatus] = useState<string>('');

  const refresh = () => api('admin/backups').then(d => setItems(d.backups || [])).catch(() => {});

  useEffect(() => {
    refresh();
  }, []);

  return (
    <section className="panel stack" style={{ gap: 10 }}>
      <div className="row">
        <h2 className="flex items-center gap-2"><HardDrive size={16} className="teal" />Vault backups &amp; isolated restore check</h2>
        <button className="primary" style={{ minHeight: 32, padding: '5px 12px', fontSize: 12.5 }} onClick={() => run(async () => {
          const r = await api('admin/backups', {});
          setStatus(`Created ${r.id} (integrity=${r.integrity_check_ok}, sha256=${r.sha256.slice(0, 12)}…)`);
          await refresh();
        })}>
          Create backup
        </button>
      </div>
      {status && <small className="teal wrap">{status}</small>}
      {!items.length ? <p className="faint" style={{ margin: 0 }}>No verified backups recorded yet.</p> : (
        <div>
          {items.map(b => (
            <div key={b.id} className="entry row">
              <div>
                <b className="mono">{b.id}</b>
                <small>{bytesFmt(b.size)} · {stamp(b.created)} UTC</small>
              </div>
              <div className="actions">
                <button className="secondary" style={{ minHeight: 30, padding: '4px 10px', fontSize: 12 }} onClick={() => run(async () => {
                  const r = await api(`admin/backups/${b.id}/verify`, {});
                  setStatus(`Verified ${b.id}: ok=${r.ok}, cases=${r.cases}, sources=${r.sources}`);
                })}>Verify</button>
                <button className="secondary" style={{ minHeight: 30, padding: '4px 10px', fontSize: 12 }} onClick={() => run(async () => {
                  const r = await api(`admin/backups/${b.id}/restore-isolated`, {});
                  setStatus(`Isolated restore ${b.id}: ok=${r.ok}, verified_sources=${r.verified_sources}, failed=${r.failed_sources}, ledger_valid=${r.ledger_valid}`);
                })}>Test restore</button>
              </div>
            </div>
          ))}
        </div>
      )}
      <small>Backups are saved outside OneDrive and outside the Git repository using SQLite online backup. Isolated restore tests decryptability without overwriting the live vault.</small>
    </section>
  );
}
