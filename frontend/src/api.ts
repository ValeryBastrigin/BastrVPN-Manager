const jsonHeaders = { "Content-Type": "application/json" };

async function request<T = any>(path: string, options: RequestInit = {}): Promise<T> {
  const response = await fetch(path, {
    credentials: "include",
    ...options,
    headers: { ...jsonHeaders, ...(options.headers || {}) },
  });
  const text = await response.text();
  let data: any = {};
  try {
    data = text ? JSON.parse(text) : {};
  } catch {
    data = { detail: text };
  }
  if (!response.ok) {
    const error = new Error(data?.detail || `HTTP ${response.status}`) as
      Error & { status?: number };
    // Статус нужен вызывающему коду: 401 (сессия истекла) и 404 (журнал
    // задачи пропал после рестарта) лечатся по-разному, а текст у них общий.
    error.status = response.status;
    throw error;
  }
  return data as T;
}

export type SettingsField = {
  key: string;
  group: string;
  type: string;
  label: string;
  help: string;
  options: string[];
  value: string;
  is_set: boolean;
};

export const api = {
  me: () => request<{ username: string }>("/api/auth/me"),
  login: (username: string, password: string) =>
    request("/api/auth/login", { method: "POST", body: JSON.stringify({ username, password }) }),
  logout: () => request("/api/auth/logout", { method: "POST" }),

  settings: () => request<{ fields: SettingsField[]; groups: string[] }>("/api/settings"),
  saveSettings: (values: Record<string, string>) =>
    request("/api/settings", { method: "PUT", body: JSON.stringify({ values }) }),
  testMarzban: () => request("/api/settings/test/marzban", { method: "POST" }),
  testTelegram: () => request("/api/settings/test/telegram", { method: "POST" }),

  deploy: (payload: Record<string, unknown>) =>
    request<{ job: any }>("/api/deploy", { method: "POST", body: JSON.stringify(payload) }),
  deployJob: (id: string) => request<{ job: any; log: string[] }>(`/api/deploy/${id}`),
  servers: () => request<{ servers: any[] }>("/api/servers"),
  deleteServer: (id: number) => request(`/api/servers/${id}`, { method: "DELETE" }),
  marzbanNodes: () => request<{ nodes: any[] }>("/api/marzban/nodes"),
  marzbanCertificate: () => request<{ certificate: string }>("/api/marzban/certificate"),

  runChecks: () => request<{ batch_id: string; mode: string; results: any[] }>(
    "/api/checks/run", { method: "POST" }
  ),
  refreshSubscription: (url?: string, save = false) =>
    request<{
      count: number;
      configs: number;
      endpoints: {
        address: string; port: number; protocol: string;
        remark: string; security: string; network: string;
      }[];
      link: string;
      fetched_at: string;
      from_settings: boolean;
    }>("/api/checks/subscription/refresh", {
      method: "POST",
      body: JSON.stringify({ url: url ?? "", save }),
    }),
  checkResults: () => request<{ batch_id: string; mode: string; results: any[] }>(
    "/api/checks/results"
  ),
  // Детекция РФ: замеры с чужих узлов в Москве/СПб (Globalping + check-host).
  probeResults: () => request<ProbeLatest>("/api/checks/probe"),
  runProbe: (address = "") =>
    request<ProbeRun>("/api/checks/probe/run", {
      method: "POST",
      body: JSON.stringify({ address }),
    }),
  mark: (address: string, verdict: string, comment = "") =>
    request("/api/checks/mark", {
      method: "POST",
      body: JSON.stringify({ address, verdict, comment }),
    }),

  // Лента событий панели: замены IP с причиной, блокировки, ошибки.
  notifications: (params: {
    limit?: number; kind?: string; severity?: string;
    unread?: boolean; q?: string; before_id?: number;
  } = {}) => {
    const search = new URLSearchParams();
    search.set("limit", String(params.limit ?? 60));
    if (params.kind) search.set("kind", params.kind);
    if (params.severity) search.set("severity", params.severity);
    if (params.unread) search.set("unread", "true");
    if (params.q) search.set("q", params.q);
    if (params.before_id) search.set("before_id", String(params.before_id));
    return request<NotificationsPage>(`/api/notifications?${search.toString()}`);
  },
  notificationsUnread: () => request<{ unread: number }>("/api/notifications/unread"),
  notificationsRead: (ids: number[] = []) =>
    request<{ updated: number }>("/api/notifications/read", {
      method: "POST",
      body: JSON.stringify({ ids }),
    }),
  notificationRead: (id: number) =>
    request<{ updated: number }>(`/api/notifications/${id}/read`, { method: "POST" }),
  notificationDelete: (id: number) =>
    request<{ deleted: number }>(`/api/notifications/${id}`, { method: "DELETE" }),
  notificationsClear: () =>
    request<{ deleted: number }>("/api/notifications", { method: "DELETE" }),

  providers: () => request<{ providers: any[]; strategy: string; auto: boolean }>(
    "/api/rotation/providers"
  ),
  providerServers: (key: string) => request<{ servers: any[] }>(`/api/rotation/providers/${key}/servers`),
  rotationPlan: (provider: string, server_id: string) =>
    request("/api/rotation/plan", { method: "POST", body: JSON.stringify({ provider, server_id }) }),
  rotate: (provider: string, server_id: string, strategy: string, confirm = true) =>
    request("/api/rotation/execute", {
      method: "POST",
      body: JSON.stringify({ provider, server_id, strategy, confirm }),
    }),
  rotationLogs: () => request<{ logs: any[] }>("/api/rotation/logs"),
  // Предполётная проверка «Заменить»: дневной лимит и cooldown по серверам.
  // Считается по журналу ротаций, к провайдерам не ходит.
  rotationLimits: () => request<RotationLimits>("/api/rotation/limits"),
  // Свитч «нода на авторотации»: состояние живёт на сервере, а не в браузере —
  // иначе движок не знал бы, что ноду сняли с ротации.
  rotationPolicy: () =>
    request<{ policy: RotationPolicy; targets: Record<string, RotationTarget> }>(
      "/api/rotation/policy"
    ),
  rotationTargets: () =>
    request<{ targets: Record<string, RotationTarget> }>("/api/rotation/targets"),
  setRotationTarget: (address: string, auto_rotation: boolean, strategy = "") =>
    request<{ target: RotationTarget; policy: RotationPolicy }>("/api/rotation/targets", {
      method: "POST",
      body: JSON.stringify({ address, auto_rotation, strategy }),
    }),
  rotationStats: (days = 30) =>
    request<RotationStatsPayload>(`/api/rotation/stats?days=${days}`),
  // Контрольный замер: жив ли эталон глазами узлов РФ (белые списки или нет).
  rotationCanary: () =>
    request<{ canary: CanaryState }>("/api/rotation/canary", { method: "POST" }),

  blockedIps: () =>
    request<{
      threshold: number;
      auto: boolean;
      hosts_sync: boolean;
      items: {
        address: string; fails: number; detail: string; remark: string;
        node_name: string; provider: string; provider_server_id: string;
        rotatable: boolean;
      }[];
    }>("/api/rotation/blocked"),
  repairHosts: () => request<{ updated: string[]; pairs: Record<string, string> }>(
    "/api/rotation/hosts/repair", { method: "POST" }
  ),
  bindNode: (address = "") =>
    request<{ bound: any[]; missing: string[] }>("/api/rotation/bind", {
      method: "POST",
      body: JSON.stringify({ address }),
    }),
  // Сопоставить записи «Автоноды» с нодами Marzban по IP (для обновления адреса).
  bindMarzban: () =>
    request<{
      linked: { ip: string; marzban_node_id: number; marzban_name: string }[];
      unmatched: string[];
      nodes: number;
      error?: string;
    }>("/api/rotation/bind/marzban", { method: "POST" }),
  // Кнопка «Заменить»: у каждого хостинга свой сценарий (change_ip / recreate).
  replaceIp: (address: string, dryRun = false, strategy = "") =>
    request<{ job: ReplaceJob }>("/api/rotation/replace", {
      method: "POST",
      body: JSON.stringify({ address, dry_run: dryRun, ...(strategy ? { strategy } : {}) }),
    }),
  replaceJob: (jobId: string) =>
    request<{ job: ReplaceJob; log: string[] }>(`/api/rotation/replace/${jobId}`),
  replaceJobs: () => request<{ jobs: ReplaceJob[] }>("/api/rotation/replace/jobs"),
  // «Снять»: идущую задачу — отменить, завершённую — убрать из журнала
  // (иначе карточка возвращается после перезагрузки страницы).
  replaceDrop: (jobId: string) =>
    request<{ removed?: boolean; cancelled?: boolean; job?: ReplaceJob }>(
      `/api/rotation/replace/${jobId}`, { method: "DELETE" }
    ),
};

// Детекция РФ: один замер (тип × источник). 406 от Reality-fallback — это
// «TLS прошёл», поэтому ok/total важнее самого кода ответа.
export type ProbeAnswer = {
  source: string;
  status: "ok" | "fail" | "unknown";
  ok: number;
  total: number;
  latency_ms: number | null;
  locations: string;
  detail: string;
};

export type ProbeItem = {
  address: string;
  port: number;
  verdict: "available" | "suspected_block" | "down" | "unknown" | string;
  reason?: string;
  batch_id?: string;
  checked_at?: string;
  tcp: ProbeAnswer | null;
  http: ProbeAnswer | null;
};

export type ProbeLatest = {
  batch_id: string;
  created_at: string;
  items: ProbeItem[];
};

export type ProbeRun = ProbeLatest & { count?: number; skipped?: string };

export type ReplaceStep = {
  name: string;
  status: "ok" | "warn" | "skip" | "error";
  detail: string;
  at: string;
};

// Ответ GET /api/rotation/limits — состояние cooldown'а **авто**-ротации.
// Ручную кнопку «Заменить» он не блокирует (backend: rotation.execute(manual=True)).
// servers ключуется как "<provider>:<provider_server_id>".
export type RotationLimits = {
  now: string;
  // true — ручная замена разрешена при любом cooldown.
  manual_allowed?: boolean;
  cooldown_hours: number;
  servers: Record<string, {
    provider: string;
    server_id: string;
    last_at: string;
    until: string;
  }>;
};

// Политика авторотации: стратегия по каждому хостеру, пороги и авто-режим.
// `strategies` — то, что реально применится: Aeza/Hostes = recreate (машина
// пересоздаётся), Timeweb = change_ip (меняется адрес живой машины).
export type RotationPolicy = {
  providers: Record<string, string>;
  strategies: Record<string, string>;
  strategy: string;
  auto: boolean;
  threshold: number;
  rf_threshold: number;
  require_rf: boolean;
  cooldown_hours: number;
};

// Свитч ноды на авторотации: ключ — адрес из подписки.
export type RotationTarget = {
  address: string;
  auto_rotation: boolean;
  strategy: string;
  provider: string;
  provider_server_id: string;
  note: string;
  updated_at: string;
};

// Контрольный замер: эталон проверяется с тех же узлов РФ, что и ноды.
// status = down означает «глушат сеть/белые списки», а не мёртвый IP.
export type CanaryState = {
  status: string;
  target: string;
  checked_at: string;
  ok: number;
  total: number;
  source: string;
  detail: string;
  locations: string;
};

export type RotationStats = {
  days: number;
  since: string;
  totals: {
    decisions: number;
    rotated: number;
    skipped: number;
    errors: number;
    whitelist_skips: number;
    avg_rotation_ms: number;
  };
  by_strategy: Record<string, number>;
  by_provider: Record<string, number>;
  by_trigger: Record<string, number>;
  by_reason: Record<string, number>;
  reasons: Record<string, string>;
  daily: { date: string; rotated: number; skipped: number; error: number }[];
  recent: {
    id: number; address: string; provider: string; strategy: string;
    trigger: string; status: string; reason: string; detail: string;
    verdict: string; canary: string; duration_ms: number; created_at: string;
  }[];
};

export type RotationStatsPayload = {
  stats: RotationStats;
  policy: RotationPolicy;
  canary: CanaryState | null;
};

export type ReplaceJob = {
  id: string;
  address: string;
  strategy: string;
  dry_run: boolean;
  status: "pending" | "running" | "interrupted" | "done" | "error";
  step: string;
  steps: ReplaceStep[];
  old_ip: string;
  new_ip: string;
  domain: string;
  message: string;
  // Снимок «почему меняли»: провалы подряд, контуры РФ, вердикт детекции.
  // `source` — "manual" (кнопка) или "auto" (свитч + детекция блокировки).
  reason?: Record<string, any>;
  // Машинное состояние пайпа: нужно восстановлению после рестарта панели.
  provider?: string;
  server_id?: string;
  phase?: string;
  attempts?: number;
  cancelled?: boolean;
  started_at: number;
  finished_at: number | null;
};

// Событие ленты «Уведомления»: замена IP, блокировка, развёртывание, ошибка.
export type NotificationItem = {
  id: number;
  kind: "rotation" | "block" | "deploy" | "error" | "info" | string;
  severity: "ok" | "warn" | "err" | "info";
  title: string;
  body: string;
  details: Record<string, any>;
  address: string;
  provider: string;
  provider_server_id: string;
  job_id: string;
  created_at: string;
  read: boolean;
  read_at: string | null;
};

export type NotificationStats = {
  total: number;
  unread: number;
  day_total: number;
  day_errors: number;
  day_rotations: number;
  day_blocks: number;
};

export type NotificationsPage = {
  items: NotificationItem[];
  stats: NotificationStats;
  kinds: string[];
  severities: string[];
  has_more: boolean;
};
