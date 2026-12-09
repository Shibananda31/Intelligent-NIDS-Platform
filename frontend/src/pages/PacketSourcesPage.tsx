import React, { useEffect, useState } from "react";
import { ExternalLink, Globe, HelpCircle, Search, ShieldCheck } from "lucide-react";
import { api } from "../services/api";
import { formatIST } from "../utils/time";
import { useLiveWebSocket } from "../hooks/useLiveWebSocket";

export const PacketSourcesPage: React.FC = () => {
  const [data, setData] = useState<{
    total_inspected: number;
    identified_count: number;
    unknown_count: number;
    items: any[];
  }>({ total_inspected: 0, identified_count: 0, unknown_count: 0, items: [] });
  const [filterMode, setFilterMode] = useState<"all" | "known" | "unknown">("all");
  const [query, setQuery] = useState("");

  const loadPackets = async () => {
    const qs = new URLSearchParams({ filter_mode: filterMode, limit: "100" });
    if (query.trim()) qs.set("q", query.trim());
    const res = await api.getLivePackets(`?${qs.toString()}`);
    setData(res);
  };

  const { wsConnected, lastPushIst } = useLiveWebSocket(() => {
    loadPackets();
  });

  useEffect(() => {
    loadPackets();
    const timer = setInterval(loadPackets, 5000);
    return () => clearInterval(timer);
  }, [filterMode]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <span>Live Packets &amp; Website Origins</span>
            <span
              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded-full text-[11px] font-medium ${
                wsConnected
                  ? "bg-emerald-500/15 text-emerald-400 border border-emerald-500/30"
                  : "bg-slate-700/40 text-slate-400 border border-slate-700"
              }`}
            >
              {wsConnected ? "● WS: Real-Time" : "○ WS: Reconnecting"}
            </span>
          </h1>
          <p className="text-xs text-slate-500">
            Resolves incoming/outgoing packets to website domains via TLS SNI, HTTP Host, DNS correlation, or cached PTR (12-hr IST)
            {lastPushIst ? ` · Last push: ${lastPushIst}` : ""}
          </p>
        </div>

        <button
          type="button"
          onClick={() => window.open("/packets", "_blank", "noopener,noreferrer")}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-xs font-medium hover:bg-slate-100 dark:hover:bg-slate-800"
        >
          <ExternalLink className="w-3.5 h-3.5 text-sky-500" />
          Open in New Browser Tab
        </button>
      </div>

      {/* Summary Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-xs text-slate-500">Recent Flows Inspected</div>
            <div className="text-xl font-bold mt-0.5 tabular-nums">{data.total_inspected}</div>
          </div>
          <Globe className="w-5 h-5 text-sky-500" />
        </div>
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-xs text-slate-500">Identified Websites / Services</div>
            <div className="text-xl font-bold mt-0.5 text-emerald-500 tabular-nums">{data.identified_count}</div>
          </div>
          <ShieldCheck className="w-5 h-5 text-emerald-500" />
        </div>
        <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-xs text-slate-500">Unknown Packets</div>
            <div className="text-xl font-bold mt-0.5 text-amber-500 tabular-nums">{data.unknown_count}</div>
          </div>
          <HelpCircle className="w-5 h-5 text-amber-500" />
        </div>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-1.5 text-xs">
          {(
            [
              ["all", "All Packets"],
              ["known", "Identified Websites"],
              ["unknown", "Unknown Packets Only"],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              onClick={() => setFilterMode(key)}
              className={`px-3 py-1.5 rounded-lg font-medium border transition-colors ${
                filterMode === key
                  ? "bg-sky-600 text-white border-sky-600"
                  : "bg-white dark:bg-slate-900 text-slate-600 dark:text-slate-300 border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800"
              }`}
            >
              {label}
            </button>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            loadPackets();
          }}
          className="flex items-center gap-2 text-xs"
        >
          <input
            type="text"
            placeholder="Search domain, IP, protocol..."
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            className="px-3 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 w-60"
          />
          <button
            type="submit"
            className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-medium"
          >
            <Search className="w-3.5 h-3.5" /> Search
          </button>
        </form>
      </div>

      {/* Table */}
      <div className="rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="border-b border-slate-200 dark:border-slate-800 text-slate-500">
            <tr>
              <th className="p-3">Time (IST)</th>
              <th className="p-3">Website / Packet Origin</th>
              <th className="p-3">Method</th>
              <th className="p-3">Direction</th>
              <th className="p-3">Source → Destination</th>
              <th className="p-3">Proto / App</th>
              <th className="p-3">Pkts / Bytes</th>
              <th className="p-3">Engine</th>
            </tr>
          </thead>
          <tbody>
            {data.items.length === 0 && (
              <tr>
                <td colSpan={8} className="p-6 text-center text-slate-500">
                  No matching live packets found.
                </td>
              </tr>
            )}
            {data.items.map((p) => (
              <tr key={p.id} className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                <td className="p-3 font-mono whitespace-nowrap tabular-nums">{formatIST(p.event_timestamp)}</td>
                <td className="p-3 font-medium">
                  {p.is_identified ? (
                    <span className="inline-flex items-center gap-1.5 text-emerald-600 dark:text-emerald-400">
                      <Globe className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate max-w-[230px]" title={p.website_name}>
                        {p.website_name}
                      </span>
                    </span>
                  ) : (
                    <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-amber-500/15 text-amber-600 dark:text-amber-400 border border-amber-500/30 font-semibold">
                      Unknown Packet
                    </span>
                  )}
                </td>
                <td className="p-3">
                  <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 text-[11px] font-mono">
                    {p.resolution_method}
                  </span>
                </td>
                <td className="p-3 text-slate-500">{p.direction}</td>
                <td className="p-3 font-mono tabular-nums">
                  {p.src_ip}:{p.src_port ?? "*"} → {p.dest_ip}:{p.dest_port ?? "*"}
                </td>
                <td className="p-3">
                  {p.protocol}
                  {p.app_protocol ? ` / ${p.app_protocol}` : ""}
                </td>
                <td className="p-3 font-mono tabular-nums">
                  {p.pkts_total} pkts / {p.bytes_total} B
                </td>
                <td className="p-3 uppercase font-mono">{p.source_engine}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
