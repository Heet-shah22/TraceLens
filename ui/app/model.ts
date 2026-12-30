export type User = {
  name: string;
  role: 'viewer' | 'admin' | 'analyst';
};

export type MitreRef = {
  id: string;
  tactic: string;
  name: string;
  note: string;
};

export type FeatureDelta = {
  feature: string;
  value: number;
  z: number;
};

export type EventRow = {
  id: string;
  source: string;
  record: number;
  time: string;
  ip: string;
  user: string;
  kind: string;
  action: string;
  message: string;
  status: string;
  rules: string[];
  severity: string;
  risk: number;
  ml: boolean;
  anomaly: number | null;
  context: string[];
  failures: number;
  accounts: number;
  matching: number;
  signals: string[];
  feature_deltas?: FeatureDelta[];
  duplicate_of?: string;
};

export type Entry = {
  actor: string;
  time: string;
  action: string;
  detail: string;
  digest: string;
  previous?: string;
  case?: string | null;
  seq: number;
};

export type History = {
  valid: boolean;
  entries: Entry[];
  head: string;
};

export type SourceVerification = {
  time: string;
  actor: string;
  action: string;
  detail: string;
};

export type Source = {
  id: string;
  name: string;
  format: string;
  count: number;
  rejected: number;
  errors: number[];
  size: number;
  sha256: string;
  acquired_at?: string;
  provenance?: string;
  tags?: string[];
  verifications?: SourceVerification[];
};

export type CustomRule = {
  id: string;
  name: string;
  field: 'action' | 'status' | 'kind' | 'message' | 'user' | 'ip';
  operator: 'equals' | 'contains' | 'starts_with' | 'ends_with';
  value: string;
  risk: number;
  recommendation: string;
  enabled: boolean;
};

export type DetectionConfig = {
  extended_rules: boolean;
  deduplicate: boolean;
  r1_count: number;
  r1_window: number;
  r2_count: number;
  r2_window: number;
  r6_accounts: number;
  r6_window: number;
  r7_start_hour: number;
  r7_end_hour: number;
  r7_tz_offset: number;
  r7_workdays_only: boolean;
  r8_ips: number;
  r8_window: number;
  r9_count: number;
  r9_window: number;
  r10_count: number;
  r10_window: number;
  r11_count: number;
  r11_window: number;
  ml_mode: 'iforest_v1' | 'iforest_v2' | 'robust_zscore' | 'off';
  ml_floor: number;
  ml_quantile: number;
  iforest_trees: number;
  iforest_seed: number;
  custom_rules: CustomRule[];
};

export type IncidentCluster = {
  id: string;
  start: string;
  end: string;
  count: number;
  sources: string[];
  cross_file: boolean;
  ips: string[];
  accounts: string[];
  rules: string[];
  max_risk: number;
  severity: string;
  events: string[];
  headline: string;
};

export type Analytics = {
  unique_ips: number;
  failed_logins: number;
  denied_events: number;
  reviewed_count: number;
  review_progress: number;
  bookmarked_count: number;
  top_ips: { ip: string; count: number }[];
  top_accounts: { user: string; count: number }[];
  rule_counts: { rule: string; label: string; count: number }[];
  kind_counts: Record<string, number>;
  mitre_hits: { technique: string; count: number }[];
};

export type FeedbackRow = {
  detector: string;
  confirmed: number;
  benign: number;
  open: number;
  reviewed: number;
  reviewed_precision: number | null;
  false_positive_rate: number | null;
};

export type Feedback = {
  confirmed: number;
  benign: number;
  open: number;
  reviewed: number;
  detectors: FeedbackRow[];
  noisy_detectors?: { detector: string; benign: number; reviewed: number; false_positive_rate: number }[];
  benign_patterns?: { detector: string; ip: string; user: string; count: number }[];
};

export type ModelInfo = {
  enabled: boolean;
  mode?: string;
  minimum?: number;
  threshold: number | null;
  floor?: number;
  quantile?: number;
  features: string[];
  trees?: number;
  seed?: number;
  reference?: string;
  duplicate_count?: number;
  deduplicated?: boolean;
  extended_rules?: boolean;
  distribution?: { lo: number; hi: number; label: string; total: number; flagged: number }[];
  feature_stats?: { name: string; mean: number; max: number; flagged_mean: number }[];
};

export type Header = {
  id: string;
  name: string;
  closed: boolean;
  status?: string;
  restricted?: boolean;
  access?: 'admin' | 'write' | 'read';
  demo: boolean;
  count: number;
  created: string;
};

export type Case = Header & {
  sources: Source[];
  events: EventRow[];
  history: History;
  notes: {
    time: string;
    actor: string;
    event: string;
    text: string;
  }[];
  reviews: Record<string, string>;
  bookmarks: string[];
  catalog: Record<string, [string, number, string]>;
  mitre?: Record<string, MitreRef | null>;
  config?: DetectionConfig;
  model: ModelInfo;
  incidents?: IncidentCluster[];
  analytics?: Analytics;
  feedback?: Feedback;
  year?: number;
  offset?: number;
  summary: {
    text: string;
    leads: {
      id: string;
      text: string;
    }[];
    actions: string[];
    rules: number;
    ml: number;
    both: number;
    flagged: number;
    active: number;
    levels: Record<string, number>;
  };
};

export type CompareResult = {
  left: { id: string; name: string; format: string; events: number; flagged: number; unique_ips: number; unique_users: number; sha256: string; span: string[] | null };
  right: { id: string; name: string; format: string; events: number; flagged: number; unique_ips: number; unique_users: number; sha256: string; span: string[] | null };
  shared_ips: string[];
  shared_ip_count: number;
  shared_users: string[];
  shared_user_count: number;
  time_overlap: string[] | null;
};

export type BenchmarkPayload = {
  benchmark: {
    os: string;
    python: string;
    sklearn: string;
    timing: { events: number; median: number; per_second: number; bytes: number; threshold: number }[];
    study: Record<string, { tp: number; fp: number; fn: number; tn: number; precision: number; recall: number; f1: number }>;
  } | null;
  ml_evaluation: {
    os: string;
    python: string;
    sklearn: string;
    baseline_study: Record<string, { tp: number; fp: number; fn: number; tn: number; precision: number; recall: number; f1: number }>;
    independent_study: {
      protocol: string;
      train_events?: number;
      overlap_audit?: {
        train_events: number;
        test_events: number;
        exact_record_overlap: number;
        timestamp_overlap: number;
        shared_org_ips: number;
        train_time_span: string[];
        test_time_span: string[];
        note: string;
      };
      total_events: number;
      total_positives: number;
      total_incidents: number;
      methods: Record<string, {
        tp: number; fp: number; fn: number; tn: number;
        accuracy: number; precision: number; recall: number; f1: number;
        fpr: number; fnr: number; incident_hits: number; incident_total: number;
        incident_recall: number; latency_ms: number; events_per_sec: number;
      }>;
    };
    performance: {
      events: number; bytes: number; median_s: number; events_per_second: number; peak_python_mib: number;
    }[];
  } | null;
};

export type SettingsPayload = {
  config: DetectionConfig;
  defaults: DetectionConfig;
  vault_path_name: string;
  vault_inside_repo: boolean;
  session_ttl_hours: number;
};

export const colors: Record<string, string> = {
  Critical: '#FF5263',
  High: '#FFAE57',
  Medium: '#F3D56A',
  Low: '#5999FF',
  Normal: '#8393A7',
};

export const statusColors: Record<string, string> = {
  Open: '#5999FF',
  'In Review': '#FFAE57',
  Escalated: '#FF5263',
  Closed: '#63EBC4',
};

export const fmt = (n: number) => n.toLocaleString('en-US');
export const pct = (n: number | null | undefined) => (n === null || n === undefined ? '—' : (n * 100).toFixed(1) + '%');
export const stamp = (s: string) => s.slice(0, 19).replace('T', ' ');
export const bytesFmt = (b: number) => (b < 1024 ? b + ' B' : b < 1048576 ? (b / 1024).toFixed(1) + ' KB' : (b / 1048576).toFixed(2) + ' MB');

export const day = (s: string) => new Date(s).toLocaleDateString('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  timeZone: 'UTC',
});

export function headline(c: Case, e: EventRow) {
  const r = e.rules.slice().sort((a, b) => (c.catalog[b]?.[1] || 0) - (c.catalog[a]?.[1] || 0))[0];
  return r && c.catalog[r] ? c.catalog[r][0] : e.ml ? 'Behavioral outlier' : e.action.replaceAll('_', ' ') || e.kind;
}

export async function request(path: string, body?: unknown) {
  const r = await fetch('/api/' + path, {
    headers: {
      'X-TraceLens': 'local',
      'Content-Type': 'application/json',
    },
    method: body === undefined ? 'GET' : 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
    cache: 'no-store',
  });
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith('auth/')) window.dispatchEvent(new Event('expired'));
    const data = await r.json().catch(() => ({
      detail: 'Request failed',
    }));
    throw new Error(typeof data.detail === 'string' ? data.detail : data.detail?.[0]?.msg || 'Check your input');
  }
  return r;
}

export const api = async (path: string, body?: unknown) => (await request(path, body)).json();

export async function download(path: string, name: string) {
  const r = await request(path);
  const href = URL.createObjectURL(await r.blob());
  const a = document.createElement('a');
  a.href = href;
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(href), 30000);
}

export function encode(file: File) {
  return new Promise<{
    name: string;
    data: string;
  }>((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve({
      name: file.name,
      data: String(reader.result).split(',')[1],
    });
    reader.onerror = () => reject(new Error('Cannot read ' + file.name));
    reader.readAsDataURL(file);
  });
}
