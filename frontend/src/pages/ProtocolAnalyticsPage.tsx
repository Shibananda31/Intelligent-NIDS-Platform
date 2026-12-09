import React, { useEffect, useState } from "react";
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip, CartesianGrid, PieChart, Pie, Cell } from "recharts";
import { api } from "../services/api";

const COLORS = ["#38bdf8", "#f97316", "#22c55e", "#a855f7", "#eab308", "#ec4899"];

export const ProtocolAnalyticsPage: React.FC = () => {
  const [protocols, setProtocols] = useState<any[]>([]);
  const [appProtocols, setAppProtocols] = useState<any[]>([]);
  const [comparison, setComparison] = useState<{ events_by_engine: any[]; alerts_by_engine: any[] }>({
    events_by_engine: [],
    alerts_by_engine: [],
  });
  const [talkers, setTalkers] = useState<{ top_sources: any[]; top_destinations: any[] }>({
    top_sources: [],
    top_destinations: [],
  });

  useEffect(() => {
    Promise.all([api.getProtocolAnalytics(), api.getEngineComparison(), api.getTopTalkers()]).then(
      ([pr, cmp, tk]) => {
        setProtocols(pr.protocols || []);
        setAppProtocols(pr.app_protocols || []);
        setComparison(cmp);
        setTalkers(tk);
      }
    );
  }, []);

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold">Protocol & Engine Analytics</h1>
        <p className="text-xs text-slate-500">Transport/application protocol distribution and detection engine coverage</p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Application Protocols</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={appProtocols}>
                <CartesianGrid strokeDasharray="3 3" stroke="#334155" opacity={0.3} />
                <XAxis dataKey="name" tick={{ fontSize: 11 }} />
                <YAxis tick={{ fontSize: 11 }} />
                <Tooltip />
                <Bar dataKey="count" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Transport Protocol Split</h2>
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie data={protocols} dataKey="count" nameKey="name" outerRadius={85} label>
                  {protocols.map((_, idx) => (
                    <Cell key={idx} fill={COLORS[idx % COLORS.length]} />
                  ))}
                </Pie>
                <Tooltip />
              </PieChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Detection Engine Comparison</h2>
          <div className="grid grid-cols-2 gap-4 text-xs">
            <div>
              <div className="font-semibold text-slate-400 mb-2">Events Ingested</div>
              {comparison.events_by_engine.map((r) => (
                <div key={r.engine} className="flex justify-between py-1 border-b border-slate-800">
                  <span className="uppercase font-mono">{r.engine}</span>
                  <span>{r.count}</span>
                </div>
              ))}
            </div>
            <div>
              <div className="font-semibold text-slate-400 mb-2">Alerts Generated</div>
              {comparison.alerts_by_engine.map((r) => (
                <div key={r.engine} className="flex justify-between py-1 border-b border-slate-800">
                  <span className="uppercase font-mono">{r.engine}</span>
                  <span>{r.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
          <h2 className="text-sm font-semibold mb-3">Top Talkers Summary</h2>
          <div className="grid grid-cols-2 gap-4 text-xs">
            <div>
              <div className="font-semibold text-slate-400 mb-2">Top Sources</div>
              {talkers.top_sources.map((s) => (
                <div key={s.ip} className="flex justify-between py-1 border-b border-slate-800 font-mono">
                  <span>{s.ip}</span><span>{s.count}</span>
                </div>
              ))}
            </div>
            <div>
              <div className="font-semibold text-slate-400 mb-2">Top Destinations</div>
              {talkers.top_destinations.map((d) => (
                <div key={d.ip} className="flex justify-between py-1 border-b border-slate-800 font-mono">
                  <span>{d.ip}</span><span>{d.count}</span>
                </div>
              ))}
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
