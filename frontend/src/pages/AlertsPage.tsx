import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { Search } from "lucide-react";
import { api } from "../services/api";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { formatIST } from "../utils/time";

export const AlertsPage: React.FC = () => {
  const [alerts, setAlerts] = useState<any[]>([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [engineFilter, setEngineFilter] = useState("");
  const [query, setQuery] = useState("");

  const loadAlerts = async () => {
    const qs = new URLSearchParams();
    if (statusFilter) qs.set("status", statusFilter);
    if (severityFilter) qs.set("severity", severityFilter);
    if (engineFilter) qs.set("source_engine", engineFilter);
    if (query) qs.set("q", query);
    const res = await api.getAlerts(`?${qs.toString()}`);
    setAlerts(res.items || []);
  };

  useEffect(() => {
    loadAlerts();
  }, [statusFilter, severityFilter, engineFilter]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">Unified Alert Management</h1>
          <p className="text-xs text-slate-500">Suricata, Zeek, Correlated, and ML anomaly indicators</p>
        </div>
        <div className="flex flex-wrap gap-2">
          <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs">
            <option value="">All Statuses</option>
            <option value="new">New</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
          <select value={severityFilter} onChange={(e) => setSeverityFilter(e.target.value)} className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs">
            <option value="">All Severities</option>
            <option value="1">Critical (1)</option>
            <option value="2">High (2)</option>
            <option value="3">Medium (3)</option>
            <option value="4">Low (4)</option>
          </select>
          <select value={engineFilter} onChange={(e) => setEngineFilter(e.target.value)} className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs">
            <option value="">All Engines</option>
            <option value="suricata">Suricata</option>
            <option value="zeek">Zeek</option>
            <option value="correlated">Correlated</option>
            <option value="ml">ML</option>
          </select>
          <div className="flex gap-1">
            <input
              type="text"
              placeholder="Search IP or signature..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
            />
            <button onClick={loadAlerts} className="p-1.5 rounded-lg bg-sky-600 text-white"><Search className="w-4 h-4" /></button>
          </div>
        </div>
      </div>

      <div className="rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="p-3">Severity</th>
              <th className="p-3">Status</th>
              <th className="p-3">Engine</th>
              <th className="p-3">Alert Title</th>
              <th className="p-3">Source → Destination</th>
              <th className="p-3">Protocol</th>
              <th className="p-3">Confidence</th>
              <th className="p-3">Created</th>
            </tr>
          </thead>
          <tbody>
            {alerts.length === 0 && (
              <tr><td colSpan={8} className="p-6 text-center text-slate-500">No alerts match the current filter.</td></tr>
            )}
            {alerts.map((a) => (
              <tr key={a.id} className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                <td className="p-3"><SeverityBadge severity={a.severity} /></td>
                <td className="p-3"><StatusBadge status={a.status} /></td>
                <td className="p-3 uppercase font-mono">{a.source_engine}</td>
                <td className="p-3">
                  <Link to={`/alerts/${a.id}`} className="text-sky-500 hover:underline font-medium">
                    {a.title}
                  </Link>
                </td>
                <td className="p-3 font-mono">{a.src_ip}:{a.src_port ?? "*"} → {a.dest_ip}:{a.dest_port ?? "*"}</td>
                <td className="p-3">{a.protocol}</td>
                <td className="p-3">{Math.round((a.confidence_score || 0) * 100)}%</td>
                <td className="p-3 font-mono whitespace-nowrap">{formatIST(a.created_at)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
