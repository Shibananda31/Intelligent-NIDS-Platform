import React, { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { BarChart3, Cpu, Database, GitCompare, ShieldAlert } from "lucide-react";
import { api } from "../services/api";
import type { MLStatusResponse } from "../types/nids";
import { SeverityBadge, StatusBadge } from "../components/SeverityBadge";
import { formatIST } from "../utils/time";

type TabKey = "anomaly" | "classification" | "comparison" | "history";

export const MlDetectionPage: React.FC = () => {
  const [tab, setTab] = useState<TabKey>("anomaly");
  const [status, setStatus] = useState<MLStatusResponse | null>(null);
  const [comparison, setComparison] = useState<any>(null);
  const [anomalies, setAnomalies] = useState<any[]>([]);

  const load = async () => {
    const [st, cmp, an] = await Promise.all([api.getMlStatus(), api.getMlComparison(), api.getMlAnomalies()]);
    setStatus(st);
    setComparison(cmp);
    setAnomalies(an.items || []);
  };

  useEffect(() => {
    load();
  }, []);

  const handleToggle = async () => {
    if (!status) return;
    await api.toggleMl(!status.ml_enabled);
    await load();
  };

  const cm = status?.active_model?.metrics?.confusion_matrix;
  const supSummary = status?.active_model?.supervised_summary;
  const ds = comparison?.dataset_summary;
  const unsup = comparison?.unsupervised;
  const sup = comparison?.supervised;

  return (
    <div className="space-y-5">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold tracking-tight">Machine Learning Analytics &amp; Dual Detection</h1>
          <p className="text-xs text-slate-500">
            Isolation Forest (unsupervised anomaly detection) + Random Forest (supervised multiclass attack classification)
          </p>
        </div>
        {status && (
          <button
            onClick={handleToggle}
            className={`px-3 py-1.5 rounded-lg text-xs font-semibold transition-colors ${
              status.ml_enabled ? "bg-emerald-600 hover:bg-emerald-500 text-white" : "bg-slate-700 text-slate-200"
            }`}
          >
            {status.ml_enabled ? "ML Inference: Enabled (Click to Disable)" : "ML Inference: Disabled (Click to Enable)"}
          </button>
        )}
      </div>

      {status && (
        <div className="p-3 rounded-lg bg-amber-500/10 border border-amber-500/25 text-xs text-amber-600 dark:text-amber-300">
          {status.disclaimer}
        </div>
      )}

      {/* Sub-navigation Tabs */}
      <div className="flex flex-wrap gap-1.5 border-b border-slate-200 dark:border-slate-800 pb-2 text-xs">
        {(
          [
            ["anomaly", "Anomaly Detection (Isolation Forest)", Cpu],
            ["classification", "Attack Classification (Random Forest)", ShieldAlert],
            ["comparison", "Model Comparison", GitCompare],
            ["history", "Training History & Dataset", Database],
          ] as const
        ).map(([key, label, Icon]) => (
          <button
            key={key}
            onClick={() => setTab(key)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md font-medium transition-colors ${
              tab === key
                ? "bg-sky-600 text-white"
                : "text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800/70"
            }`}
          >
            <Icon className="w-3.5 h-3.5" />
            {label}
          </button>
        ))}
      </div>

      {/* TAB 1: ANOMALY DETECTION */}
      {tab === "anomaly" && status && (
        <div className="space-y-4">
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2 text-xs">
              <div className="flex items-center gap-2 font-semibold text-sm">
                <Cpu className="w-4 h-4 text-sky-400" /> Active Dual-Model Metadata
              </div>
              <div>Model: <strong>{status.active_model.model_name || "Not installed"}</strong></div>
              <div>Version: <code>{status.active_model.version || "-"}</code></div>
              <div>Dataset: <code>{status.active_model.dataset_name || "-"}</code></div>
              <div>Isolation Forest on Disk: <strong>{status.model_installed ? "Yes" : "No"}</strong></div>
              <div>Random Forest on Disk: <strong>{status.rf_installed ? "Yes" : "No"}</strong></div>
            </div>

            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
              <div className="font-semibold text-sm">Isolation Forest Held-Out Evaluation</div>
              <div className="grid grid-cols-2 gap-2 pt-1 tabular-nums">
                <div className="p-2 rounded bg-slate-100 dark:bg-slate-950/60">Precision: <strong>{status.active_model.precision ?? "-"}</strong></div>
                <div className="p-2 rounded bg-slate-100 dark:bg-slate-950/60">Recall: <strong>{status.active_model.recall ?? "-"}</strong></div>
                <div className="p-2 rounded bg-slate-100 dark:bg-slate-950/60">ROC-AUC: <strong>{status.active_model.metrics?.roc_auc ?? "-"}</strong></div>
                <div className="p-2 rounded bg-slate-100 dark:bg-slate-950/60">FPR: <strong>{status.active_model.false_positive_rate ?? "-"}</strong></div>
              </div>
            </div>

            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
              <div className="font-semibold text-sm">Held-Out Test Confusion Matrix</div>
              {cm ? (
                <div className="grid grid-cols-2 gap-2 text-center font-mono tabular-nums">
                  <div className="p-2 rounded bg-emerald-500/10 border border-emerald-500/20">TN: {cm.tn.toLocaleString()}</div>
                  <div className="p-2 rounded bg-amber-500/10 border border-amber-500/20">FP: {cm.fp.toLocaleString()}</div>
                  <div className="p-2 rounded bg-rose-500/10 border border-rose-500/20">FN: {cm.fn.toLocaleString()}</div>
                  <div className="p-2 rounded bg-sky-500/10 border border-sky-500/20">TP: {cm.tp.toLocaleString()}</div>
                </div>
              ) : (
                <div className="text-slate-500">No confusion matrix recorded.</div>
              )}
            </div>
          </div>

          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold mb-3">Detected ML Anomaly &amp; Classification Indicators ({anomalies.length})</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="py-2 pr-3">Severity</th>
                    <th className="py-2 pr-3">Label Type</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 pr-3">Source → Dest</th>
                    <th className="py-2 pr-3">IF Anomaly / RF Class</th>
                    <th className="py-2 pr-3">Top Z-Score Factors</th>
                    <th className="py-2">Inspect</th>
                  </tr>
                </thead>
                <tbody>
                  {anomalies.length === 0 && (
                    <tr><td colSpan={7} className="py-6 text-center text-slate-500">No ML alerts raised yet.</td></tr>
                  )}
                  {anomalies.map((a) => {
                    const exp = a.ml_explanation || {};
                    return (
                      <tr key={a.id} className="border-b border-slate-100 dark:border-slate-800/60">
                        <td className="py-2 pr-3"><SeverityBadge severity={a.severity} /></td>
                        <td className="py-2 pr-3">
                          <span className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[11px]">
                            {exp.predicted_class && exp.predicted_class !== "BENIGN" ? "Predicted Known Attack" : "Detected Anomaly"}
                          </span>
                        </td>
                        <td className="py-2 pr-3"><StatusBadge status={a.status} /></td>
                        <td className="py-2 pr-3 font-mono">{a.src_ip} → {a.dest_ip}</td>
                        <td className="py-2 pr-3 font-mono">
                          {exp.anomaly_status || "Anomaly"} ({Math.round((a.confidence_score || 0) * 100)}%)
                          {exp.predicted_class ? ` / RF: ${exp.predicted_class}` : ""}
                        </td>
                        <td className="py-2 pr-3 font-mono text-amber-500 dark:text-amber-300">
                          {(exp.summary || []).join("; ")}
                        </td>
                        <td className="py-2">
                          <Link to={`/alerts/${a.id}`} className="text-sky-500 hover:underline">Details →</Link>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: ATTACK CLASSIFICATION (RANDOM FOREST) */}
      {tab === "classification" && (
        <div className="space-y-4">
          {supSummary ? (
            <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
              <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Random Forest Accuracy</div>
                <div className="text-xl font-bold mt-1 text-emerald-500 tabular-nums">{(supSummary.accuracy * 100).toFixed(2)}%</div>
              </div>
              <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Macro F1-Score (8 Classes)</div>
                <div className="text-xl font-bold mt-1 text-sky-500 tabular-nums">{(supSummary.macro_f1 * 100).toFixed(2)}%</div>
              </div>
              <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Weighted F1-Score</div>
                <div className="text-xl font-bold mt-1 tabular-nums">{(supSummary.weighted_f1 * 100).toFixed(2)}%</div>
              </div>
              <div className="p-3.5 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <div className="text-slate-500">Binary False Positive Rate</div>
                <div className="text-xl font-bold mt-1 text-emerald-500 tabular-nums">{(supSummary.binary_fpr * 100).toFixed(2)}%</div>
              </div>
            </div>
          ) : (
            <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs text-slate-500">
              No supervised classifier summary found.
            </div>
          )}

          {sup?.rf_per_class_report && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h2 className="text-sm font-semibold mb-3">Random Forest Per-Class Performance (Held-Out Test: {sup.test_samples?.toLocaleString()} flows)</h2>
                <table className="w-full text-xs text-left">
                  <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
                    <tr>
                      <th className="py-1.5">Traffic Category</th>
                      <th>Precision</th>
                      <th>Recall</th>
                      <th>F1-Score</th>
                      <th>Support</th>
                    </tr>
                  </thead>
                  <tbody>
                    {(sup.classes || []).map((cls: string) => {
                      const row = sup.rf_per_class_report[cls] || {};
                      return (
                        <tr key={cls} className="border-b border-slate-100 dark:border-slate-800/60 tabular-nums">
                          <td className="py-1.5 font-medium">{cls}</td>
                          <td className="font-mono">{row.precision !== undefined ? row.precision.toFixed(4) : "-"}</td>
                          <td className="font-mono">{row.recall !== undefined ? row.recall.toFixed(4) : "-"}</td>
                          <td className="font-mono font-semibold text-sky-500">{row["f1-score"] !== undefined ? row["f1-score"].toFixed(4) : "-"}</td>
                          <td className="font-mono">{row.support ?? "-"}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>

              <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
                <h2 className="text-sm font-semibold mb-3 flex items-center gap-1.5">
                  <BarChart3 className="w-4 h-4 text-sky-500" /> Random Forest Feature Importance
                </h2>
                <div className="space-y-2 text-xs">
                  {Object.entries(sup.rf_feature_importances || {}).map(([feat, imp]: [string, any]) => (
                    <div key={feat} className="space-y-1">
                      <div className="flex justify-between font-mono">
                        <span>{feat}</span>
                        <span>{(Number(imp) * 100).toFixed(1)}%</span>
                      </div>
                      <div className="h-1.5 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden">
                        <div className="h-full bg-sky-500 rounded-full" style={{ width: `${Math.min(100, Number(imp) * 350)}%` }} />
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: MODEL COMPARISON */}
      {tab === "comparison" && comparison?.available && (
        <div className="space-y-4">
          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs">
            <div className="font-semibold text-sm mb-1">Why Isolation Forest and Random Forest Solve Different Tasks</div>
            <p className="text-slate-500 dark:text-slate-400">
              Isolation Forest is <strong>unsupervised</strong> (fit solely on benign Monday traffic to spot statistical zero-day outliers without labels).
              Random Forest is <strong>supervised</strong> (fit on labeled Tuesday–Friday traffic to classify known categories such as DoS, DDoS, PortScan, Bot, Brute Force, and Web Attacks).
            </p>
          </div>

          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold mb-3">Unsupervised Comparison (Shared 20k Evaluation: 10k Monday Benign Train / 10k Held-Out Test)</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="py-2">Model</th>
                    <th>Accuracy</th>
                    <th>Precision</th>
                    <th>Recall</th>
                    <th>F1-Score</th>
                    <th>FPR</th>
                    <th>ROC-AUC</th>
                    <th>Train (s)</th>
                    <th>Predict (s)</th>
                  </tr>
                </thead>
                <tbody>
                  {(unsup?.unsupervised_comparison_20k || []).map((m: any) => (
                    <tr key={m.model} className="border-b border-slate-100 dark:border-slate-800/60 tabular-nums">
                      <td className="py-2 font-medium">{m.model}</td>
                      <td className="font-mono">{m.accuracy}</td>
                      <td className="font-mono">{m.precision}</td>
                      <td className="font-mono">{m.recall}</td>
                      <td className="font-mono font-semibold text-sky-500">{m.f1_score}</td>
                      <td className="font-mono">{m.fpr}</td>
                      <td className="font-mono">{m.roc_auc}</td>
                      <td className="font-mono">{m.train_time_sec}s</td>
                      <td className="font-mono">{m.predict_time_sec}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <h2 className="text-sm font-semibold mb-3">Supervised Comparison (Identical 228,528 Train / 48,971 Held-Out Test Split)</h2>
            <div className="overflow-x-auto">
              <table className="w-full text-xs text-left">
                <thead className="text-slate-500 border-b border-slate-200 dark:border-slate-800">
                  <tr>
                    <th className="py-2">Model</th>
                    <th>Accuracy</th>
                    <th>Macro Prec</th>
                    <th>Macro Recall</th>
                    <th>Macro F1</th>
                    <th>Weighted F1</th>
                    <th>Binary FPR</th>
                    <th>Train (s)</th>
                    <th>Predict (s)</th>
                  </tr>
                </thead>
                <tbody>
                  {(sup?.supervised_comparison || []).map((m: any) => (
                    <tr key={m.model} className="border-b border-slate-100 dark:border-slate-800/60 tabular-nums">
                      <td className="py-2 font-medium">{m.model}</td>
                      <td className="font-mono">{m.accuracy}</td>
                      <td className="font-mono">{m.macro_precision}</td>
                      <td className="font-mono">{m.macro_recall}</td>
                      <td className="font-mono font-semibold text-emerald-500">{m.macro_f1}</td>
                      <td className="font-mono">{m.weighted_f1}</td>
                      <td className="font-mono">{m.binary_fpr}</td>
                      <td className="font-mono">{m.train_time_sec}s</td>
                      <td className="font-mono">{m.predict_time_sec}s</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: TRAINING HISTORY & DATASET */}
      {tab === "history" && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2">
            <h2 className="text-sm font-semibold">Dataset Audit Summary</h2>
            <div>Dataset: <strong>{ds?.dataset || "-"}</strong></div>
            <div>Raw CSV Footprint: <strong>{ds?.raw_total_mb ?? "-"} MiB</strong> ({ds?.raw_total_rows?.toLocaleString() ?? "-"} raw rows)</div>
            <div>Duplicates Removed: <strong>{ds?.duplicate_rows_removed?.toLocaleString() ?? "-"}</strong></div>
            <div>Monday Benign Pool (Isolation Forest): <strong>{ds?.cleaned_monday_benign_rows?.toLocaleString() ?? "-"}</strong> rows</div>
            <div>Tue–Fri Multiclass Pool (Random Forest): <strong>{ds?.cleaned_tue_fri_rows?.toLocaleString() ?? "-"}</strong> rows</div>
            <div>Peak Training RAM: <strong>{comparison?.peak_ram_mb ?? status?.active_model?.peak_ram_mb ?? "-"} MB</strong></div>
            <div>Last Trained (IST): <span className="font-mono">{formatIST(comparison?.trained_at || status?.active_model?.trained_at)}</span></div>
          </div>

          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-2">
            <h2 className="text-sm font-semibold">Canonical Runtime Features ({status?.active_model?.features?.length || 10})</h2>
            <div className="flex flex-wrap gap-1.5">
              {(status?.active_model?.features || []).map((f) => (
                <span key={f} className="px-2 py-0.5 rounded bg-slate-100 dark:bg-slate-800 font-mono text-[11px]">
                  {f}
                </span>
              ))}
            </div>
            <div className="pt-2 text-slate-500">
              Identifiers (`Flow ID`, `Source IP`, `Destination IP`, `Timestamp`) are excluded to avoid data leakage.
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
