import type {
  User,
  DashboardSummary,
  AlertDetail,
  MLStatusResponse,
} from "../types/nids";

const API_BASE = "/api/v1";

export function getStoredToken(): string | null {
  return localStorage.getItem("nids_token");
}

export function setStoredAuth(token: string, user: User) {
  localStorage.setItem("nids_token", token);
  localStorage.setItem("nids_user", JSON.stringify(user));
}

export function clearStoredAuth() {
  localStorage.removeItem("nids_token");
  localStorage.removeItem("nids_user");
}

export function getStoredUser(): User | null {
  const raw = localStorage.getItem("nids_user");
  if (!raw) return null;
  try {
    return JSON.parse(raw) as User;
  } catch {
    return null;
  }
}

async function apiFetch<T>(path: string, options: RequestInit = {}): Promise<T> {
  const token = getStoredToken();
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (!(options.body instanceof FormData) && !headers.has("Content-Type") && options.method && options.method !== "GET") {
    headers.set("Content-Type", "application/json");
  }

  const resp = await fetch(`${API_BASE}${path}`, { ...options, headers });
  if (resp.status === 401) {
    clearStoredAuth();
    window.location.href = "/login";
    throw new Error("Session expired. Please log in again.");
  }
  if (!resp.ok) {
    const errText = await resp.text();
    let msg = `Request failed (${resp.status})`;
    try {
      const parsed = JSON.parse(errText);
      msg = parsed.detail || msg;
    } catch {
      if (errText) msg = errText;
    }
    throw new Error(msg);
  }
  return resp.json() as Promise<T>;
}

export const api = {
  async login(username: string, password: string): Promise<{ access_token: string; user: User }> {
    const body = new URLSearchParams({ username, password });
    const resp = await fetch(`${API_BASE}/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body,
    });
    if (!resp.ok) {
      const data = await resp.json().catch(() => ({}));
      throw new Error(data.detail || "Invalid credentials");
    }
    return resp.json();
  },

  health: () => fetch("/api/health").then((r) => r.json()),

  getDashboardSummary: (params = "") => apiFetch<DashboardSummary>(`/dashboard/summary${params}`),
  getProtocolAnalytics: (params = "") => apiFetch<{ protocols: Array<{ name: string; count: number }>; app_protocols: Array<{ name: string; count: number }> }>(`/analytics/protocols${params}`),
  getTopTalkers: (params = "") => apiFetch<{ top_sources: Array<{ ip: string; count: number }>; top_destinations: Array<{ ip: string; count: number }> }>(`/analytics/top-talkers${params}`),
  getTimeline: (params = "") => apiFetch<Array<{ bucket: string; total: number; suricata: number; zeek: number }>>(`/analytics/events-timeline${params}`),
  getEngineComparison: () => apiFetch<{ events_by_engine: Array<{ engine: string; count: number }>; alerts_by_engine: Array<{ engine: string; count: number }> }>("/analytics/engine-comparison"),

  getEvents: (params = "") => apiFetch<{ total: number; page: number; limit: number; items: any[] }>(`/events${params}`),
  getEventDetail: (id: string) => apiFetch<any>(`/events/${id}`),
  getConnections: (params = "") => apiFetch<{ total: number; items: any[] }>(`/connections${params}`),
  getDnsActivity: (params = "") => apiFetch<{ total: number; items: any[] }>(`/dns${params}`),

  getAlerts: (params = "") => apiFetch<{ total: number; items: any[] }>(`/alerts${params}`),
  getAlertDetail: (id: string) => apiFetch<AlertDetail>(`/alerts/${id}`),
  updateAlertStatus: (id: string, status: string, comment: string) =>
    apiFetch(`/alerts/${id}/status`, { method: "PATCH", body: JSON.stringify({ status, comment }) }),
  addAlertNote: (id: string, note: string) =>
    apiFetch(`/alerts/${id}/notes`, { method: "POST", body: JSON.stringify({ note }) }),

  getSensors: () => apiFetch<any[]>("/sensors"),
  getLiveSensorStatus: () => apiFetch<any>("/sensors/live-status"),
  restartUbuntuSensors: (iface = "eth0") => apiFetch<any>(`/sensors/restart-ubuntu?interface=${encodeURIComponent(iface)}`, { method: "POST" }),
  getCollectors: () => apiFetch<any[]>("/collectors"),
  pollCollectors: () => apiFetch<any>("/collectors/poll", { method: "POST" }),
  uploadLogFile: (engine: string, logType: string, file: File) => {
    const fd = new FormData();
    fd.append("engine", engine);
    fd.append("log_type", logType);
    fd.append("file", file);
    return apiFetch<any>("/collectors/upload", { method: "POST", body: fd });
  },
  getFeedsStatus: () => apiFetch<any>("/feeds/status"),
  updateFeeds: () => apiFetch<any>("/feeds/update", { method: "POST" }),
  replayPcap: (file: File) => {
    const fd = new FormData();
    fd.append("file", file);
    return apiFetch<any>("/pcap/replay", { method: "POST", body: fd });
  },
  ingestDemoSample: () => apiFetch<any>("/demo/ingest-sample", { method: "POST" }),
  clearDemoData: () => apiFetch<any>("/demo/clear", { method: "DELETE" }),

  getMlStatus: () => apiFetch<MLStatusResponse>("/ml/status"),
  getMlComparison: () => apiFetch<any>("/ml/comparison"),
  getMlAnomalies: () => apiFetch<{ total: number; items: any[] }>("/ml/anomalies"),
  toggleMl: (enabled: boolean) => apiFetch("/ml/toggle", { method: "POST", body: JSON.stringify({ enabled }) }),

  getReports: () => apiFetch<any[]>("/reports"),
  async exportReport(report_type: string, format: "json" | "csv" | "pdf", start_time?: string, end_time?: string) {
    const token = getStoredToken();
    const resp = await fetch(`${API_BASE}/reports/export`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
      },
      body: JSON.stringify({
        report_type,
        format,
        start_time: start_time || null,
        end_time: end_time || null,
      }),
    });
    if (!resp.ok) throw new Error("Failed to export report");
    if (format === "json") return resp.json();
    const blob = await resp.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `nids_report_${report_type}.${format}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    return null;
  },

  getSettings: () => apiFetch<any[]>("/settings"),
  updateSettings: (settings: Record<string, string>) =>
    apiFetch("/settings", { method: "PATCH", body: JSON.stringify({ settings }) }),
  getAllowlist: () => apiFetch<any[]>("/allowlist"),
  createAllowlist: (match_type: string, match_value: string, reason: string) =>
    apiFetch("/allowlist", { method: "POST", body: JSON.stringify({ match_type, match_value, reason }) }),
  deleteAllowlist: (id: string) => apiFetch(`/allowlist/${id}`, { method: "DELETE" }),

  getUsers: () => apiFetch<any[]>("/users"),
  createUser: (payload: { username: string; email: string; password: string; role: string }) =>
    apiFetch("/users", { method: "POST", body: JSON.stringify(payload) }),
  getAuditLogs: () => apiFetch<any[]>("/audit-logs"),
  getLivePackets: (params: string = "") => apiFetch<any>(`/packets/live${params}`),
};
