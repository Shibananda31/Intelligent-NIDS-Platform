import React, { useEffect, useState } from "react";
import { api } from "../services/api";
import { formatIST } from "../utils/time";

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<any[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.getAuditLogs().then(setLogs).catch((e) => setError(e.message));
  }, []);

  return (
    <div className="space-y-4">
      <div>
        <h1 className="text-xl font-bold">System Audit Logs</h1>
        <p className="text-xs text-slate-500">Immutable record of logins, triage updates, ingestion, exports, and configuration changes</p>
      </div>

      {error && <div className="p-3 rounded-lg bg-rose-500/15 border border-rose-500/30 text-xs text-rose-300">{error}</div>}

      <div className="rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
        <table className="w-full text-xs text-left">
          <thead className="text-slate-500 border-b border-slate-800">
            <tr>
              <th className="p-3">Timestamp</th>
              <th className="p-3">User</th>
              <th className="p-3">Action</th>
              <th className="p-3">Target</th>
              <th className="p-3">Details</th>
            </tr>
          </thead>
          <tbody>
            {logs.length === 0 && (
              <tr><td colSpan={5} className="p-6 text-center text-slate-500">No audit records found.</td></tr>
            )}
            {logs.map((l) => (
              <tr key={l.id} className="border-b border-slate-100 dark:border-slate-800/60">
                <td className="p-3 font-mono whitespace-nowrap">{formatIST(l.created_at)}</td>
                <td className="p-3 font-semibold">{l.username}</td>
                <td className="p-3 font-mono text-sky-400">{l.action}</td>
                <td className="p-3 font-mono">{l.target_resource}</td>
                <td className="p-3 font-mono text-slate-400 max-w-md truncate">{JSON.stringify(l.details)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
