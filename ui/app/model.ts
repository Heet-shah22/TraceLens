export type User = {
  name: string;
  role: 'viewer' | 'admin' | 'analyst';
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
};

export type Entry = {
  actor: string;
  time: string;
  action: string;
  detail: string;
  digest: string;
  seq: number;
};

export type History = {
  valid: boolean;
  entries: Entry[];
  head: string;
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
};

export type Header = {
  id: string;
  name: string;
  closed: boolean;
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
  model: {
    enabled: boolean;
    threshold: number;
    features: string[];
  };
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

export const colors: Record<string, string> = {
  Critical: '#ff647c',
  High: '#ffad62',
  Medium: '#f3d56a',
  Low: '#619bff',
  Normal: '#8393a7'
};

export const fmt = (n: number) => n.toLocaleString('en-US');

export const stamp = (s: string) => s.slice(0, 19).replace('T', ' ');

export const day = (s: string) => new Date(s).toLocaleDateString('en-GB', {
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  timeZone: 'UTC'
});

export function headline(c: Case, e: EventRow) {
  const r = e.rules.slice().sort((a, b) => c.catalog[b][1] - c.catalog[a][1])[0];
  return r ? c.catalog[r][0] : e.ml ? 'Behavioral outlier' : e.action.replaceAll('_', ' ') || e.kind;
}

export async function request(path: string, body?: unknown) {
  const r = await fetch('/api/' + path, {
    headers: {
      'X-TraceLens': 'local',
      'Content-Type': 'application/json'
    },
    method: body === undefined ? 'GET' : 'POST',
    body: JSON.stringify(body),
    cache: 'no-store'
  });
  if (!r.ok) {
    if (r.status === 401 && !path.startsWith('auth/')) window.dispatchEvent(new Event('expired'));
    const data = await r.json().catch(() => ({
      detail: 'Request failed'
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
      data: String(reader.result).split(',')[1]
    });
    reader.onerror = () => reject(new Error('Cannot read ' + file.name));
    reader.readAsDataURL(file);
  });
}
