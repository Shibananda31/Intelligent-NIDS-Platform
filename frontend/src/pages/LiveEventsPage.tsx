import React, { useEffect, useState } from "react";
import { Search, Eye } from "lucide-react";
import { api } from "../services/api";
import { SeverityBadge } from "../components/SeverityBadge";
import { formatIST } from "../utils/time";
import { useLiveWebSocket } from "../hooks/useLiveWebSocket";

export const LiveEventsPage: React.FC = () => {
  const [events, setEvents] = useState<any[]>([]);
  const [total, setTotal] = useState(0);
  const [engine, setEngine] = useState("");
  const [eventType, setEventType] = useState("");
  const [query, setQuery] = useState("");
  const [page, setPage] = useState(1);
  const [selected, setSelected] = useState<any | null>(null);
  const { wsConnected, lastPushIst } = useLiveWebSocket(() => {
    loadEvents();
  });

  const loadEvents = async () => {
    const qs = new URLSearchParams({ page: String(page), limit: "30" });
    if (engine) qs.set("source_engine", engine);
    if (eventType) qs.set("event_type", eventType);
    if (query) qs.set("q", query);
    const res = await api.getEvents(`?${qs.toString()}`);
    setEvents(res.items || []);
    setTotal(res.total || 0);
  };

  useEffect(() => {
    loadEvents();
    const timer = setInterval(() => {
      loadEvents();
    }, 5000);
    return () => clearInterval(timer);
  }, [page, engine, eventType]);

  const openDetail = async (id: string) => {
    const detail = await api.getEventDetail(id);
    setSelected(detail);
  };

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold flex items-center gap-2">
            <span>Unified Network Events</span>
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
            Normalized Suricata EVE and Zeek log records ({total} total · India Standard Time IST)
            {lastPushIst ? ` · Last WS update: ${lastPushIst}` : ""}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={engine}
            onChange={(e) => { setPage(1); setEngine(e.target.value); }}
            className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
          >
            <option value="">All Engines</option>
            <option value="suricata">Suricata</option>
            <option value="zeek">Zeek</option>
          </select>
          <select
            value={eventType}
            onChange={(e) => { setPage(1); setEventType(e.target.value); }}
            className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs"
          >
            <option value="">All Types</option>
            <option value="alert">alert</option>
            <option value="conn">conn</option>
            <option value="dns">dns</option>
            <option value="http">http</option>
            <option value="ssl">ssl</option>
            <option value="notice">notice</option>
            <option value="weird">weird</option>
            <option value="flow">flow</option>
            <option value="anomaly">anomaly</option>
          </select>
          <div className="flex items-center gap-1">
            <input
              type="text"
              placeholder="Search IP, signature, Community ID..."
              value={query}
              onChange={(e) => setQuery(e.target.value)}
              className="px-2.5 py-1.5 rounded-lg bg-white dark:bg-slate-900 border border-slate-300 dark:border-slate-700 text-xs w-56"
            />
            <button onClick={() => { setPage(1); loadEvents(); }} className="p-1.5 rounded-lg bg-sky-600 text-white">
              <Search className="w-4 h-4" />
            </button>
          </div>
        </div>
      </div>

      <div className="rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
            <tr>
              <th className="p-3">Timestamp</th>
              <th className="p-3">Engine</th>
              <th className="p-3">Type</th>
              <th className="p-3">Severity</th>
              <th className="p-3">Source</th>
              <th className="p-3">Destination</th>
              <th className="p-3">Proto / App</th>
              <th className="p-3">Signature / Summary</th>
              <th className="p-3">Raw</th>
            </tr>
          </thead>
          <tbody>
            {events.length === 0 && (
              <tr><td colSpan={9} className="p-6 text-center text-slate-500">No matching events found.</td></tr>
            )}
            {events.map((ev) => (
              <tr key={ev.id} className="border-b border-slate-100 dark:border-slate-800/60 hover:bg-slate-50 dark:hover:bg-slate-800/40">
                <td className="p-3 font-mono whitespace-nowrap">{formatIST(ev.event_timestamp)}</td>
                <td className="p-3 uppercase font-mono">{ev.source_engine}</td>
                <td className="p-3 font-mono">{ev.event_type}</td>
                <td className="p-3"><SeverityBadge severity={ev.severity} /></td>
                <td className="p-3 font-mono">{ev.src_ip}:{ev.src_port ?? "*"}</td>
                <td className="p-3 font-mono">{ev.dest_ip}:{ev.dest_port ?? "*"}</td>
                <td className="p-3">{ev.protocol}{ev.app_protocol ? ` / ${ev.app_protocol}` : ""}</td>
                <td className="p-3 max-w-xs truncate">{ev.signature || ev.category || "-"}</td>
                <td className="p-3">
                  <button onClick={() => openDetail(ev.id)} className="text-sky-500 hover:underline inline-flex items-center gap-1">
                    <Eye className="w-3.5 h-3.5" /> Inspect
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="flex justify-between items-center text-xs">
        <span>Page {page}</span>
        <div className="flex gap-2">
          <button disabled={page <= 1} onClick={() => setPage((p) => p - 1)} className="px-3 py-1 rounded border border-slate-700 disabled:opacity-40">Prev</button>
          <button disabled={page * 30 >= total} onClick={() => setPage((p) => p + 1)} className="px-3 py-1 rounded border border-slate-700 disabled:opacity-40">Next</button>
        </div>
      </div>

      {selected && (
        <div className="fixed inset-0 bg-black/60 flex items-center justify-center p-4 z-50">
          <div className="bg-slate-900 border border-slate-700 rounded-xl max-w-2xl w-full max-h-[85vh] flex flex-col">
            <div className="p-4 border-b border-slate-800 flex justify-between items-center">
              <h3 className="font-semibold text-sm">Normalized Event & Original Payload</h3>
              <button onClick={() => setSelected(null)} className="text-xs px-2 py-1 rounded bg-slate-800">Close</button>
            </div>
            <pre className="p-4 text-xs overflow-auto font-mono text-sky-300">
              {JSON.stringify(selected, null, 2)}
            </pre>
          </div>
        </div>
      )}
    </div>
  );
};
