import React, { useEffect, useState } from "react";
import { RefreshCw, Upload, Shield, FileCode, RotateCw, ExternalLink } from "lucide-react";
import { api } from "../services/api";
import { StatusBadge } from "../components/SeverityBadge";
import { formatIST } from "../utils/time";

export const SensorsCollectorsPage: React.FC = () => {
  const [sensors, setSensors] = useState<any[]>([]);
  const [collectors, setCollectors] = useState<any[]>([]);
  const [liveStatus, setLiveStatus] = useState<any>(null);
  const [feedsStatus, setFeedsStatus] = useState<any>(null);
  const [engine, setEngine] = useState("suricata");
  const [logType, setLogType] = useState("conn");
  const [file, setFile] = useState<File | null>(null);
  const [pcapFile, setPcapFile] = useState<File | null>(null);
  const [busy, setBusy] = useState(false);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    const [s, c, ls, fs] = await Promise.all([
      api.getSensors(),
      api.getCollectors(),
      api.getLiveSensorStatus().catch(() => null),
      api.getFeedsStatus().catch(() => null),
    ]);
    setSensors(s);
    setCollectors(c);
    setLiveStatus(ls);
    setFeedsStatus(fs);
  };

  useEffect(() => {
    load();
  }, []);

  const handlePoll = async () => {
    setMsg(null);
    try {
      const res = await api.pollCollectors();
      setMsg(`Polled ${res.collectors_polled} collector(s): ${res.events_inserted} inserted, ${res.duplicates_skipped} duplicates, ${res.parse_errors} parse error(s).`);
      await load();
    } catch (e: any) {
      setMsg(`Error: ${e.message}`);
    }
  };

  const handleRestartSensors = async () => {
    setMsg(null);
    setBusy(true);
    try {
      const res = await api.restartUbuntuSensors("eth0");
      setMsg(res.ok ? "Ubuntu-NIDS Suricata & Zeek sensors restarted on eth0." : `Sensor restart output: ${res.output}`);
      await load();
    } catch (e: any) {
      setMsg(`Sensor restart failed: ${e.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleUpdateFeeds = async () => {
    setMsg(null);
    setBusy(true);
    try {
      const res = await api.updateFeeds();
      setMsg(`Threat feeds updated: ${res.total_active_signatures} total active Suricata signatures compiled. Click "Restart Live Sensors" to load them into Suricata.`);
      await load();
    } catch (e: any) {
      setMsg(`Feed update error: ${e.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handlePcapReplay = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pcapFile) return;
    setMsg(null);
    setBusy(true);
    try {
      const res = await api.replayPcap(pcapFile);
      setMsg(
        `PCAP '${res.filename}' replayed through Suricata + Zeek: ${res.suricata_events} Suricata + ${res.zeek_events} Zeek parsed, ${res.events_inserted} inserted, ${res.alerts_created} alerts, ${res.ml_alerts_created} ML indicators.`
      );
      setPcapFile(null);
      await load();
    } catch (err: any) {
      setMsg(`PCAP replay error: ${err.message}`);
    } finally {
      setBusy(false);
    }
  };

  const handleUpload = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!file) return;
    setMsg(null);
    try {
      const res = await api.uploadLogFile(engine, logType, file);
      setMsg(`Uploaded ${file.name}: ${res.events_inserted} inserted, ${res.alerts_created} alerts, ${res.ml_alerts_created} ML indicators, ${res.parse_error_count} parse error(s).`);
      await load();
    } catch (err: any) {
      setMsg(`Upload error: ${err.message}`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-xl font-bold">Sensors, Threat Feeds & PCAP Replay</h1>
          <p className="text-xs text-slate-500">Live Ubuntu-NIDS sensors, free ET Open / Abuse.ch rule feeds, and offline PCAP replay</p>
        </div>
        <div className="flex gap-2">
          <button onClick={handleRestartSensors} disabled={busy} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white text-xs font-semibold">
            <RotateCw className="w-4 h-4" /> Restart Live Sensors
          </button>
          <button onClick={handlePoll} disabled={busy} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white text-xs font-semibold">
            <RefreshCw className="w-4 h-4" /> Poll Collectors Now
          </button>
        </div>
      </div>

      {msg && <div className="p-3 rounded-lg bg-sky-500/15 border border-sky-500/30 text-xs text-sky-300">{msg}</div>}

      {/* Feature A: Live Ubuntu-NIDS Sensor Status */}
      {liveStatus && (
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-slate-400">Suricata 7.0.3 (Ubuntu-NIDS eth0)</div>
            <div className="mt-2 flex items-center justify-between">
              <span className="text-base font-bold">{liveStatus.suricata_live ? "Capturing Live" : "Stopped"}</span>
              <StatusBadge status={liveStatus.suricata_live ? "online" : "idle"} />
            </div>
          </div>
          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-slate-400">Zeek 9.0.2 (Ubuntu-NIDS eth0)</div>
            <div className="mt-2 flex items-center justify-between">
              <span className="text-base font-bold">{liveStatus.zeek_live ? "Capturing Live" : "Stopped"}</span>
              <StatusBadge status={liveStatus.zeek_live ? "online" : "idle"} />
            </div>
          </div>
          <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
            <div className="text-slate-400">Loaded Suricata Signatures</div>
            <div className="mt-2 text-base font-bold text-sky-400">{liveStatus.active_signatures ?? 0} rules</div>
          </div>
        </div>
      )}

      {/* Feature B: Free Threat Intelligence Feeds */}
      <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Shield className="w-4 h-4 text-sky-400" />
            <h2 className="text-sm font-semibold">Free Threat Intelligence & IDS Rule Feeds</h2>
          </div>
          <button onClick={handleUpdateFeeds} disabled={busy} className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-50 text-white font-semibold">
            <RefreshCw className="w-3.5 h-3.5" /> {busy ? "Updating..." : "Update ET Open & Abuse.ch Feeds"}
          </button>
        </div>
        <div className="text-slate-400">
          Active Ruleset: <code className="text-sky-300">{feedsStatus?.active_rules_file || "custom.rules"}</code> · Total Signatures:{" "}
          <strong>{feedsStatus?.total_active_signatures ?? 0}</strong> · Last Updated:{" "}
          <span className="font-mono">{feedsStatus?.last_updated ? formatIST(feedsStatus.last_updated) : "Never"}</span>
        </div>
        {(feedsStatus?.feeds || []).length > 0 && (
          <table className="w-full text-left">
            <thead className="text-slate-500 border-b border-slate-800">
              <tr><th className="py-1.5">Feed Source</th><th>Rules</th><th>Status</th><th>License</th></tr>
            </thead>
            <tbody>
              {feedsStatus.feeds.map((f: any) => (
                <tr key={f.id} className="border-b border-slate-800/50">
                  <td className="py-1.5 font-medium">{f.name}</td>
                  <td className="font-mono">{f.rule_count}</td>
                  <td><StatusBadge status={f.status === "error" ? "error" : "healthy"} /></td>
                  <td className="text-slate-400">{f.license || "Local"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {/* Feature C: Safe PCAP Replay Pipeline */}
      <form onSubmit={handlePcapReplay} className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
        <div className="flex items-center gap-2">
          <FileCode className="w-4 h-4 text-emerald-400" />
          <h2 className="text-sm font-semibold">PCAP Replay Pipeline (.pcap / .pcapng → Suricata + Zeek + ML)</h2>
        </div>
        <p className="text-slate-400">
          Upload any authorized capture file (e.g., from Wireshark SampleCaptures or NETRESEC). It runs offline through Suricata 7.0.3 and Zeek 9.0.2 in Ubuntu-NIDS, correlates Community IDs, and runs Isolation Forest anomaly scoring.
        </p>
        <div className="flex flex-wrap gap-3 items-center">
          <input type="file" accept=".pcap,.pcapng,.cap" onChange={(e) => setPcapFile(e.target.files?.[0] || null)} required />
          <button type="submit" disabled={busy} className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-white font-semibold">
            <Upload className="w-4 h-4" /> {busy ? "Replaying..." : "Replay PCAP & Ingest"}
          </button>
        </div>
      </form>

      {/* Registered Sensors & Collectors */}
      <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 overflow-x-auto">
        <h2 className="text-sm font-semibold mb-3">Log Collectors ({sensors.length} sensor)</h2>
        <table className="w-full text-xs text-left">
          <thead className="text-slate-500 border-b border-slate-800">
            <tr><th className="py-2">Collector</th><th>Engine</th><th>Source Path</th><th>Ingested</th><th>Errors</th><th>Status</th><th>Last Message</th></tr>
          </thead>
          <tbody>
            {collectors.map((c) => (
              <tr key={c.id} className="border-b border-slate-800/50">
                <td className="py-2 font-medium">{c.name}</td>
                <td className="uppercase font-mono">{c.engine}</td>
                <td className="font-mono max-w-xs truncate">{c.source_path}</td>
                <td>{c.events_ingested}</td>
                <td>{c.parse_errors}</td>
                <td><StatusBadge status={c.status} /></td>
                <td className="text-slate-400 max-w-xs truncate">{c.last_error || "-"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {/* Manual Text Log Upload */}
      <form onSubmit={handleUpload} className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 space-y-3 text-xs">
        <h2 className="text-sm font-semibold">Manual Log Import (Suricata EVE JSON / Zeek TSV or JSON)</h2>
        <div className="flex flex-wrap gap-3 items-center">
          <select value={engine} onChange={(e) => setEngine(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700">
            <option value="suricata">Suricata (eve.json)</option>
            <option value="zeek">Zeek (TSV / JSON)</option>
          </select>
          {engine === "zeek" && (
            <select value={logType} onChange={(e) => setLogType(e.target.value)} className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700">
              <option value="conn">conn.log</option>
              <option value="dns">dns.log</option>
              <option value="http">http.log</option>
              <option value="ssl">ssl.log</option>
              <option value="notice">notice.log</option>
              <option value="weird">weird.log</option>
            </select>
          )}
          <input type="file" onChange={(e) => setFile(e.target.files?.[0] || null)} className="text-xs" required />
          <button type="submit" className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-sky-600 hover:bg-sky-500 text-white font-semibold">
            <Upload className="w-4 h-4" /> Upload & Ingest
          </button>
        </div>
      </form>

      {/* Free External Sources Directory */}
      {(feedsStatus?.free_external_sources || []).length > 0 && (
        <div className="p-4 rounded-xl bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 text-xs space-y-2">
          <h2 className="text-sm font-semibold">Curated Free Defensive Traffic, Rule & Dataset Sources</h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-2">
            {feedsStatus.free_external_sources.map((src: any) => (
              <a
                key={src.name}
                href={src.url}
                target="_blank"
                rel="noreferrer"
                className="flex items-center justify-between p-2.5 rounded-lg bg-slate-950/50 border border-slate-800 hover:border-sky-500/50"
              >
                <div>
                  <div className="font-semibold text-sky-400">{src.name}</div>
                  <div className="text-slate-400">{src.category}</div>
                </div>
                <ExternalLink className="w-3.5 h-3.5 text-slate-400" />
              </a>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
