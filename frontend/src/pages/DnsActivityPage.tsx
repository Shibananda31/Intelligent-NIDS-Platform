import React, { useEffect, useState } from "react";
import { Search } from "lucide-react";
import { api } from "../services/api";
import { formatIST } from "../utils/time";

export const DnsActivityPage: React.FC = () => {
  const [items, setItems] = useState<any[]>([]);
  const [query, setQuery] = useState("");

  const load = async () => {
    const qs = new URLSearchParams({ limit: "100" });
    if (query) qs.set("q", query);
    const res = await api.getDnsActivity(`?${qs.toString()}`);
    setItems(res.items || []);
  };

  useEffect(() => {
    load();
  }, []);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">DNS Activity</h1>
          <p className="text-xs text-slate-500">Observed DNS queries, record types, and responses across Zeek and Suricata</p>
        </div>
        <div className="flex gap-1">
          <input
            type="text"
            placeholder="Filter by IP or domain..."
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
              <th className="p-3">Client IP</th>
              <th className="p-3">Resolver IP</th>
              <th className="p-3">Query</th>
              <th className="p-3">Type</th>
              <th className="p-3">RCode</th>
              <th className="p-3">Answers</th>
            </tr>
          </thead>
          <tbody>
            {items.length === 0 && (
              <tr><td colSpan={8} className="p-6 text-center text-slate-500">No DNS events recorded.</td></tr>
            )}
            {items.map((d) => (
              <tr key={d.id} className="border-b border-slate-100 dark:border-slate-800/60">
                <td className="p-3 font-mono whitespace-nowrap">{formatIST(d.event_timestamp)}</td>
                <td className="p-3 uppercase font-mono">{d.source_engine}</td>
                <td className="p-3 font-mono">{d.src_ip}</td>
                <td className="p-3 font-mono">{d.dest_ip}</td>
                <td className="p-3 font-mono text-sky-400">{d.query || "-"}</td>
                <td className="p-3">{d.qtype || "-"}</td>
                <td className="p-3">{d.rcode || "-"}</td>
                <td className="p-3 font-mono">{Array.isArray(d.answers) && d.answers.length ? d.answers.join(", ") : "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
