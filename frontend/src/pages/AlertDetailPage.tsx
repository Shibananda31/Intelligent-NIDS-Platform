import React, { useEffect, useState } from "react";
import { useParams, Link } from "react-router-dom";
import { ArrowLeft } from "lucide-react";
import { api } from "../services/api";
import type { AlertDetail } from "../types/nids";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { formatIST } from "../utils/time";

export const AlertDetailPage: React.FC = () => {
  const { id } = useParams<{ id: string }>();
  const [alert, setAlert] = useState<AlertDetail | null>(null);
  const [newStatus, setNewStatus] = useState("investigating");
  const [comment, setComment] = useState("");
  const [noteText, setNoteText] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const loadDetail = async () => {
    if (!id) return;
    const data = await api.getAlertDetail(id);
    setAlert(data);
    setNewStatus(data.status);
  };

  useEffect(() => {
    loadDetail();
  }, [id]);

  const handleStatusUpdate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!id) return;
    try {
      await api.updateAlertStatus(id, newStatus, comment);
      setComment("");
      setMsg("Alert status updated.");
      await loadDetail();
    } catch (err: any) {
      setMsg(`Error: ${err.message}`);
    }
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!id || !noteText.trim()) return;
    try {
      await api.addAlertNote(id, noteText);
      setNoteText("");
      setMsg("Analyst note recorded.");
      await loadDetail();
    } catch (err: any) {
      setMsg(`Error: ${err.message}`);
    }
  };

  if (!alert) return <div className="text-sm text-slate-400">Loading alert details...</div>;

  const corr = alert.alert_metadata?.correlation_evidence;
  const mlExp = alert.alert_metadata?.ml_explanation;

  return (
    <div className="space-y-6">
      <div className="flex items-center gap-3">
        <Link to="/alerts" className="p-2 rounded-lg border border-slate-700 hover:bg-slate-800">
          <ArrowLeft className="w-4 h-4" />
        </Link>
        <div>
          <div className="flex items-center gap-2">
            <SeverityBadge severity={alert.severity} />
            <StatusBadge status={alert.status} />
            <span className="text-xs uppercase font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
              {alert.source_engine}
            </span>
          </div>
          <h1 className="text-xl font-bold mt-1">{alert.title}</h1>
        </div>
      </div>

      {msg && <div className="p-3 rounded-lg bg-sky-500/15 border border-sky-500/30 text-xs text-sky-300">{msg}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <div className="lg:col-span-2 space-y-4">
          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
            <h2 className="text-sm font-semibold">Alert Summary & Network Context</h2>
            <p className="text-slate-600 dark:text-slate-300">{alert.description}</p>
            <div className="grid grid-cols-2 gap-2 pt-2 font-mono">
              <div>Source: {alert.src_ip}:{alert.src_port ?? "*"}</div>
              <div>Destination: {alert.dest_ip}:{alert.dest_port ?? "*"}</div>
              <div>Protocol: {alert.protocol}</div>
              <div>Community ID: {alert.community_id || "N/A"}</div>
              <div>Confidence Score: {Math.round(alert.confidence_score * 100)}%</div>
              <div>Category: {alert.category || "-"}</div>
            </div>
          </div>

          {corr && (
            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs space-y-1">
              <h2 className="text-sm font-semibold">Correlation Evidence</h2>
              <div>Matched Fields: <span className="font-mono">{corr.matched_fields.join(", ")}</span></div>
              <div>Engines Observed: <span className="font-mono">{corr.engines_observed.join(", ")}</span></div>
              <div>Window: {corr.window_seconds}s | Linked Events: {corr.correlated_event_count}</div>
            </div>
          )}

          {mlExp && (
            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
              <h2 className="text-sm font-semibold">ML Explainability ({mlExp.algorithm} v{mlExp.model_version})</h2>
              <p className="text-amber-400">
                Statistical anomaly score: {(mlExp.anomaly_score * 100).toFixed(1)}% (indicates deviation for investigation, not guaranteed attack proof).
              </p>
              <table className="w-full text-left">
                <thead className="text-slate-500 border-b border-slate-800">
                  <tr><th className="py-1">Feature</th><th>Observed Value</th><th>Baseline Mean</th><th>Z-Score</th></tr>
                </thead>
                <tbody>
                  {mlExp.top_contributing_features.map((f) => (
                    <tr key={f.feature} className="border-b border-slate-800/50 font-mono">
                      <td className="py-1">{f.feature}</td>
                      <td>{f.value}</td>
                      <td>{f.baseline_mean}</td>
                      <td className="text-amber-300">{f.z_score >= 0 ? `+${f.z_score}σ` : `${f.z_score}σ`}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold mb-2">Linked Evidence Events ({alert.evidence_events.length})</h2>
            <div className="space-y-2">
              {alert.evidence_events.map((ev) => (
                <details key={ev.id} className="p-2.5 rounded-lg bg-slate-950/60 border border-slate-800 text-xs">
                  <summary className="cursor-pointer font-mono">
                    [{ev.source_engine.toUpperCase()} / {ev.event_type}] {ev.src_ip}:{ev.src_port ?? "*"} → {ev.dest_ip}:{ev.dest_port ?? "*"} ({formatIST(ev.event_timestamp)})
                  </summary>
                  <pre className="mt-2 text-[11px] overflow-auto text-sky-300">{JSON.stringify(ev.raw_event, null, 2)}</pre>
                </details>
              ))}
            </div>
          </div>
        </div>

        {/* Right Triage Column */}
        <div className="space-y-4">
          <form onSubmit={handleStatusUpdate} className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
            <h2 className="text-sm font-semibold">Triage Status</h2>
            <select
              value={newStatus}
              onChange={(e) => setNewStatus(e.target.value)}
              className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
            >
              <option value="new">New</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="false_positive">False Positive</option>
            </select>
            <input
              type="text"
              placeholder="Status change reason..."
              value={comment}
              onChange={(e) => setComment(e.target.value)}
              className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
            />
            <button type="submit" className="w-full py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold">
              Update Status
            </button>
          </form>

          <form onSubmit={handleAddNote} className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
            <h2 className="text-sm font-semibold">Analyst Notes</h2>
            <textarea
              rows={3}
              placeholder="Add investigation findings..."
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              className="w-full px-2.5 py-2 rounded-lg bg-slate-950 border border-slate-700"
            />
            <button type="submit" className="w-full py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-white font-semibold">
              Save Note
            </button>
            <div className="space-y-2 pt-2">
              {alert.notes.map((n) => (
                <div key={n.id} className="p-2 rounded bg-slate-950/60 border border-slate-800">
                  <div className="font-semibold text-sky-400">{n.user_name} · {formatIST(n.created_at)}</div>
                  <div className="mt-1">{n.note}</div>
                </div>
              ))}
            </div>
          </form>

          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
            <h2 className="text-sm font-semibold">Status History</h2>
            {alert.status_history.map((h) => (
              <div key={h.id} className="border-l-2 border-sky-500 pl-2 py-0.5">
                <div className="font-semibold">{h.username}: {h.old_status || "created"} → {h.new_status}</div>
                {h.comment && <div className="text-slate-400">{h.comment}</div>}
                <div className="text-[10px] text-slate-500">{formatIST(h.created_at)}</div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
