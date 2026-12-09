import React from "react";

const SEV_MAP: Record<number, { label: string; cls: string }> = {
  1: { label: "Critical", cls: "bg-red-500/15 text-red-400 border-red-500/30" },
  2: { label: "High", cls: "bg-orange-500/15 text-orange-400 border-orange-500/30" },
  3: { label: "Medium", cls: "bg-amber-500/15 text-amber-300 border-amber-500/30" },
  4: { label: "Low", cls: "bg-sky-500/15 text-sky-400 border-sky-500/30" },
  5: { label: "Info", cls: "bg-slate-500/15 text-slate-300 border-slate-500/30" },
};

export const SeverityBadge: React.FC<{ severity: number }> = ({ severity }) => {
  const cfg = SEV_MAP[severity] || SEV_MAP[5];
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border ${cfg.cls}`}>
      {cfg.label}
    </span>
  );
};

export const StatusBadge: React.FC<{ status: string }> = ({ status }) => {
  const map: Record<string, string> = {
    new: "bg-rose-500/15 text-rose-300 border-rose-500/30",
    investigating: "bg-amber-500/15 text-amber-300 border-amber-500/30",
    resolved: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    false_positive: "bg-slate-500/15 text-slate-400 border-slate-500/30",
    online: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    healthy: "bg-emerald-500/15 text-emerald-300 border-emerald-500/30",
    idle: "bg-sky-500/15 text-sky-300 border-sky-500/30",
    error: "bg-red-500/15 text-red-400 border-red-500/30",
  };
  const cls = map[status] || "bg-slate-700/40 text-slate-300 border-slate-600";
  return (
    <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs font-medium border capitalize ${cls}`}>
      {status.replace("_", " ")}
    </span>
  );
};
