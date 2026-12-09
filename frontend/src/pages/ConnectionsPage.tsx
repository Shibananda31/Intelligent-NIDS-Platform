import React, { useEffect, useState } from "react";
import { Search } from "lucide-react";
import { api } from "../services/api";
import { formatIST } from "../utils/time";

export const ConnectionsPage: React.FC = () => {
  const [items, setItems] = useState<any[]>([]);
  const [query, setQuery] = useState("");

  const load = async () => {
    const qs = new URLSearchParams({ limit: "100" });
    if (query) qs.set("q", query);
    const res = await api.getConnections(`?${qs.toString()}`);
    setItems(res.items || []);
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">Network Connections</h1>
          <p className="text-xs text-slate-500">Zeek conn.log and Suricata flow telemetry</p>
        </div>
        <div className="flex gap-1">
          <input
            type="text"
            placeholder="Filter by IP..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
          />
          <button onClick={load} className="p-1.5 rounded-lg bg-sky-600 text-white"><Search className="w-4 h-4" /></button>
        </div>
      </div>

      <div className="rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="p-3">Timestamp</th>
              <th className="p-3">Engine</th>
              <th className="p-3">Source</th>
              <th className="p-3">Destination</th>
              <th className="p-3">Proto / Service</th>
              <th className="p-3">Duration</th>
              <th className="p-3">Orig Bytes</th>
              <th className="p-3">Resp Bytes</th>
              <th className="p-3">State</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 && (
              <tr><td colSpan={9} className="p-6 text-center text-slate-500">No connection records available.</td></tr>
            )}
            {items.map((c) => (
              <tr key={c.id} className="border-b border-slate-100 dark:border-slate-800/60">
                <td className="p-3 font-mono whitespace-nowrap">{formatIST(c.event_timestamp)}</td>
                <td className="p-3 uppercase font-mono">{c.source_engine}</td>
                <td className="p-3 font-mono">{c.src_ip}:{c.src_port ?? "*"}</td>
                <td className="p-3 font-mono">{c.dest_ip}:{c.dest_port ?? "*"}</td>
                <td className="p-3">{c.protocol}{c.service ? ` / ${c.service}` : ""}</td>
                <td className="p-3 font-mono">{c.duration ?? "-"}</td>
                <td className="p-3 font-mono">{c.orig_bytes ?? "-"}</td>
                <td className="p-3 font-mono">{c.resp_bytes ?? "-"}</td>
                <td className="p-3 font-mono">{c.conn_state || "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
