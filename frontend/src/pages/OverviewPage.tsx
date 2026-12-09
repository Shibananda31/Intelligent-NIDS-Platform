import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import {
  Activity,
  ShieldAlert,
  Radio,
  DatabaseZap,
  RefreshCw,
  ExternalLink,
} from "lucide-react";
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  Tooltip,
  BarChart,
  Bar,
  CartesianGrid,
} from "recharts";
import { api } from "../services/api";
import type { DashboardSummary } from "../types/nids";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { useLiveWebSocket } from "../hooks/useLiveWebSocket";

export const OverviewPage: React.FC = () => {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [timeline, setTimeline] = useState<any[]>([]);
  const [protocols, setProtocols] = useState<any[]>([]);
  const [talkers, setTalkers] = useState<{ top_sources: any[]; top_destinations: any[] }>({
    top_sources: [],
    top_destinations: [],
  });
  const [startTime, setStartTime] = useState("");
  const [endTime, setEndTime] = useState("");
  const [loading, setLoading] = useState(true);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const { wsConnected, lastPushIst } = useLiveWebSocket(() => {
    loadData();
  });

  const loadData = async () => {
    setLoading(true);
    const qs = new URLSearchParams();
    if (startTime) qs.set("start_time", new Date(startTime).toISOString());
    if (endTime) qs.set("end_time", new Date(endTime).toISOString());
    const paramStr = qs.toString() ? `?${qs.toString()}` : "";

    try {
      const [s, tl, pr, tk] = await Promise.all([
        api.getDashboardSummary(paramStr),
        api.getTimeline(paramStr),
        api.getProtocolAnalytics(paramStr),
        api.getTopTalkers(paramStr),
      ]);
      setSummary(s);
      setTimeline(tl);
      setProtocols(pr.protocols || []);
      setTalkers(tk);
    } catch (e: any) {
      setStatusMsg(e.message);
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadData();
    const timer = setInterval(() => {
      loadData();
    }, 5000);
    return () => clearInterval(timer);
  }, [startTime, endTime]);

  const handleClearDemo = async () => {
    setStatusMsg(null);
    try {
      const res = await api.clearDemoData();
      setStatusMsg(`Cleared ${res.events_deleted} demo events and ${res.alerts_deleted} demo alerts. Switched to Live Sensor Mode.`);
      await loadData();
    } catch (e: any) {
      setStatusMsg(`Error: ${e.message}`);
    }
  };

  const severityChartData = summary
    ? Object.entries(summary.alerts_by_severity).map(([name, count]) => ({ name, count }))
    : [];

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold">Security Operations Overview</h1>
          <p className="text-sm text-slate-500 dark:text-slate-400 flex flex-wrap items-center gap-2">
            <span>Unified Suricata IDS alerts, Zeek network metadata, and Scikit-learn anomaly indicators</span>
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                wsConnected
                  ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                  : "bg-slate-700/40 text-slate-400 border border-slate-700"
              }`}
            >
              {wsConnected ? "● WS: Real-Time (IST)" : "○ WS: Reconnecting..."}
            </span>
            {lastPushIst && <span className="text-[11px] font-mono text-sky-400">Last push: {lastPushIst}</span>}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <input
            type="datetime-local"
            value={startTime}
            onChange={(e) => setStartTime(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
            aria-label="Filter start time"
          />
          <input
            type="datetime-local"
            value={endTime}
            onChange={(e) => setEndTime(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
            aria-label="Filter end time"
          />
          <button
            onClick={loadData}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-white text-xs font-medium"
          >
            <RefreshCw className="w-3.5 h-3.5" /> Apply
          </button>
          <button
            type="button"
            onClick={() => window.open("/packets", "_blank", "noopener,noreferrer")}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <ExternalLink className="w-3.5 h-3.5 text-sky-500" /> Live Packets Tab
          </button>
          <button
            onClick={async () => {
              setStatusMsg(null);
              try {
                const res = await api.pollCollectors();
                setStatusMsg(`Live collectors polled: ${res.events_inserted} new events, ${res.alerts_created} alerts.`);
                await loadData();
              } catch (e: any) {
                setStatusMsg(`Error: ${e.message}`);
              }
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white text-xs font-medium"
          >
            <DatabaseZap className="w-3.5 h-3.5" /> Poll Live Sensors
          </button>
          {summary?.demo_mode && (
            <button
              onClick={handleClearDemo}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-medium"
            >
              Clear Demo Data
            </button>
          )}
        </div>
      </div>

      {statusMsg && (
        <div className="p-3 rounded-lg bg-sky-500/10 border border-sky-500/30 text-sky-600 dark:text-sky-300 text-xs">
          {statusMsg}
        </div>
      )}

      {/* KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Total Events Received</span>
            <Activity className="w-4 h-4 text-sky-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{loading ? "..." : summary?.total_events ?? 0}</div>
          <div className="mt-1 text-xs text-slate-500">
            Wire packets inspected: <span className="font-mono font-semibold text-sky-400">{(summary?.wire_packets_inspected ?? 0).toLocaleString()}</span> · Demo: {summary?.demo_events_count ?? 0}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Open Security Alerts</span>
            <ShieldAlert className="w-4 h-4 text-rose-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">{loading ? "..." : summary?.open_alerts ?? 0}</div>
          <div className="mt-1 text-xs text-slate-500">Total alerts: {summary?.total_alerts ?? 0}</div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span>Sensors & Collectors</span>
            <Radio className="w-4 h-4 text-emerald-500" />
          </div>
          <div className="mt-2 text-2xl font-bold">
            {summary?.sensors.filter((s) => s.status === "online").length ?? 0} / {summary?.sensors.length ?? 0}
          </div>
          <div className="mt-1 text-xs text-slate-500">
            Collectors configured: {summary?.collectors.length ?? 0}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <div className="text-xs text-slate-500 dark:text-slate-400 mb-2">Detection Engines</div>
          <div className="space-y-1 text-xs">
            <div className="flex justify-between">
              <span>Suricata Collector</span>
              <span className={summary?.detection_status.suricata_collector ? "text-emerald-400" : "text-slate-400"}>
                {summary?.detection_status.suricata_collector ? "Active" : "Idle"}
              </span>
            </div>
            <div className="flex justify-between">
              <span>Zeek Collector</span>
              <span className={summary?.detection_status.zeek_collector ? "text-emerald-400" : "text-slate-400"}>
                {summary?.detection_status.zeek_collector ? "Active" : "Idle"}
              </span>
            </div>
            <div className="flex justify-between">
              <span>ML Isolation Forest</span>
              <span className={summary?.detection_status.ml_enabled ? "text-emerald-400" : "text-amber-400"}>
                {summary?.detection_status.ml_enabled ? "Enabled" : "Disabled"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Charts */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Events Over Time (Suricata vs Zeek)</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="bucket" tick={{ fontSize: 10 }} />
                <YAxis tick={{ fontSize: 10 }} />
                <Tooltip />
                <Area type="monotone" dataKey="suricata" stroke="#f97316" fill="#f97316" fillOpacity={0.2} />
                <Area type="monotone" dataKey="zeek" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.2} />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Alerts by Severity</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={severityChartData}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="name" tick={{ fontSize: 10 }} />
                <YAxis tick={{ fontSize: 10 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#ef4444" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Top Talkers & Protocols */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Top Source IPs</h2>
          <div className="space-y-2 text-xs">
            {talkers.top_sources.length === 0 && <div className="text-slate-500">No events ingested yet.</div>}
            {talkers.top_sources.slice(0, 6).map((row) => (
              <div key={row.ip} className="flex justify-between py-1 border-b border-slate-200 dark:border-slate-800">
                <span className="font-mono">{row.ip}</span>
                <span className="font-semibold">{row.count}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Top Destination IPs</h2>
          <div className="space-y-2 text-xs">
            {talkers.top_destinations.length === 0 && <div className="text-slate-500">No events ingested yet.</div>}
            {talkers.top_destinations.slice(0, 6).map((row) => (
              <div key={row.ip} className="flex justify-between py-1 border-b border-slate-200 dark:border-slate-800">
                <span className="font-mono">{row.ip}</span>
                <span className="font-semibold">{row.count}</span>
              </div>
            ))}
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Protocol Distribution</h2>
          <div className="space-y-2 text-xs">
            {protocols.length === 0 && <div className="text-slate-500">No protocol data yet.</div>}
            {protocols.map((p) => (
              <div key={p.name} className="flex justify-between py-1 border-b border-slate-200 dark:border-slate-800">
                <span className="font-semibold">{p.name}</span>
                <span>{p.count}</span>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Recent Alerts */}
      <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
        <div className="flex items-center justify-between mb-3">
          <h2 className="text-sm font-semibold">Recent Security Alerts</h2>
          <Link to="/alerts" className="text-xs text-sky-400 hover:underline">
            View all alerts →
          </Link>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-xs text-left">
            <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2 pr-3">Severity</th>
                <th className="py-2 pr-3">Engine</th>
                <th className="py-2 pr-3">Title</th>
                <th className="py-2 pr-3">Source → Dest</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2">Confidence</th>
              </tr>
            </thead>
            <tbody>
              {(summary?.recent_alerts || []).length === 0 && (
                <tr>
                  <td colSpan={6} className="py-6 text-center text-slate-500">
                    No alerts yet. Click "Load Demo Sample Logs" above or upload Suricata/Zeek logs under Sensors & Collectors.
                  </td>
                </tr>
              )}
              {(summary?.recent_alerts || []).map((a) => (
                <tr key={a.id} className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td className="py-2 pr-3"><SeverityBadge severity={a.severity} /></td>
                  <td className="py-2 pr-3 uppercase font-mono">{a.source_engine}</td>
                  <td className="py-2 pr-3">
                    <Link to={`/alerts/${a.id}`} className="text-sky-500 hover:underline font-medium">
                      {a.title}
                    </Link>
                  </td>
                  <td className="py-2 pr-3 font-mono">{a.src_ip} → {a.dest_ip}</td>
                  <td className="py-2 pr-3"><StatusBadge status={a.status} /></td>
                  <td className="py-2">{Math.round((a.confidence_score || 0) * 100)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
