import React, { useEffect, useState } from "react";
import { api, getStoredUser } from "../services/api";

export const SettingsPage: React.FC = () => {
  const user = getStoredUser();
  const [settingsRows, setSettingsRows] = useState<any[]>([]);
  const [edited, setEdited] = useState<Record<string, string>>({});
  const [allowlist, setAllowlist] = useState<any[]>([]);
  const [matchType, setMatchType] = useState("ip");
  const [matchValue, setMatchValue] = useState("");
  const [reason, setReason] = useState("");
  const [users, setUsers] = useState<any[]>([]);
  const [newUser, setNewUser] = useState({ username: "", email: "", password: "", role: "analyst" });
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const [s, al] = await Promise.all([api.getSettings(), api.getAllowlist()]);
    setSettingsRows(s);
    const map: Record<string, string> = {};
    s.forEach((r: any) => (map[r.key] = r.value));
    setEdited(map);
    setAllowlist(al);
    if (user?.role === "admin") {
      api.getUsers().then(setUsers).catch(() => {});
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleSaveSettings = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.updateSettings(edited);
      setMsg("System settings updated.");
      await load();
    } catch (err: any) {
      setMsg(`Error: ${err.message}`);
    }
  };

  const handleAddAllowlist = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createAllowlist(matchType, matchValue, reason);
      setMatchValue("");
      setReason("");
      setMsg("Allowlist suppression rule added.");
      await load();
    } catch (err: any) {
      setMsg(`Error: ${err.message}`);
    }
  };

  const handleCreateUser = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await api.createUser(newUser);
      setNewUser({ username: "", email: "", password: "", role: "analyst" });
      setMsg("User created.");
      await load();
    } catch (err: any) {
      setMsg(`Error: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h1 className="text-xl font-bold">Platform Settings & Administration</h1>
        <p className="text-xs text-slate-500">System parameters, safe allowlist suppression rules, and RBAC user administration</p>
      </div>

      {msg && <div className="p-3 rounded-lg bg-sky-500/15 border border-sky-500/30 text-xs text-sky-300">{msg}</div>}

      <form onSubmit={handleSaveSettings} className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
        <h2 className="text-sm font-semibold">System Configuration</h2>
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          {settingsRows.map((row) => (
            <div key={row.key}>
              <label className="block font-mono text-slate-400 mb-1">{row.key}</label>
              <input
                type="text"
                value={edited[row.key] ?? ""}
                onChange={(e) => setEdited({ ...edited, [row.key]: e.target.value })}
                disabled={user?.role !== "admin"}
                className="w-full px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-700 font-mono"
              />
            </div>
          ))}
        </div>
        {user?.role === "admin" && (
          <button type="submit" className="px-4 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold">
            Save Settings
          </button>
        )}
      </form>

      <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
        <h2 className="text-sm font-semibold">Allowlist & Suppression Rules (With Audit Trail)</h2>
        <form onSubmit={handleAddAllowlist} className="flex flex-wrap gap-2">
          <select value={matchType} onChange={(e) => setMatchType(e.target.value)} className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700">
            <option value="ip">IP Address</option>
            <option value="signature">Signature Substring</option>
            <option value="community_id">Community ID</option>
          </select>
          <input type="text" placeholder="Value (e.g. 192.168.10.2)" value={matchValue} onChange={(e) => setMatchValue(e.target.value)} required className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700" />
          <input type="text" placeholder="Justification reason..." value={reason} onChange={(e) => setReason(e.target.value)} required className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 flex-1 min-w-[200px]" />
          <button type="submit" className="px-3 py-1.5 rounded-lg bg-emerald-600 text-white font-semibold">Add Rule</button>
        </form>
        <table className="w-full text-left">
          <thead className="text-slate-500 border-b border-slate-800">
            <tr><th className="py-2">Type</th><th>Value</th><th>Reason</th><th>Created By</th><th>Action</th></tr>
          </thead>
          <tbody>
            {allowlist.length === 0 && <tr><td colSpan={5} className="py-3 text-slate-500">No active suppression rules.</td></tr>}
            {allowlist.map((r) => (
              <tr key={r.id} className="border-b border-slate-800/50">
                <td className="py-2 font-mono">{r.match_type}</td>
                <td className="font-mono">{r.match_value}</td>
                <td>{r.reason}</td>
                <td>{r.created_by}</td>
                <td>
                  <button onClick={async () => { await api.deleteAllowlist(r.id); await load(); }} className="text-rose-400 hover:underline">
                    Remove
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {user?.role === "admin" && (
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
          <h2 className="text-sm font-semibold">User Management (RBAC)</h2>
          <form onSubmit={handleCreateUser} className="flex flex-wrap gap-2">
            <input type="text" placeholder="Username" value={newUser.username} onChange={(e) => setNewUser({ ...newUser, username: e.target.value })} required className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700" />
            <input type="email" placeholder="Email" value={newUser.email} onChange={(e) => setNewUser({ ...newUser, email: e.target.value })} required className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700" />
            <input type="password" placeholder="Password (min 6)" value={newUser.password} onChange={(e) => setNewUser({ ...newUser, password: e.target.value })} required className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700" />
            <select value={newUser.role} onChange={(e) => setNewUser({ ...newUser, role: e.target.value })} className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700">
              <option value="admin">Admin</option>
              <option value="analyst">Analyst</option>
              <option value="viewer">Viewer</option>
            </select>
            <button type="submit" className="px-3 py-1.5 rounded-lg bg-sky-600 text-white font-semibold">Create User</button>
          </form>
          <table className="w-full text-left">
            <thead className="text-slate-500 border-b border-slate-800">
              <tr><th className="py-2">Username</th><th>Email</th><th>Role</th><th>Active</th></tr>
            </thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id} className="border-b border-slate-800/50">
                  <td className="py-2 font-semibold">{u.username}</td>
                  <td>{u.email}</td>
                  <td className="uppercase">{u.role}</td>
                  <td>{u.is_active ? "Yes" : "No"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
