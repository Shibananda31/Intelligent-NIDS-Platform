import React, { useEffect, useState } from "react";
import { NavLink, Outlet, useLocation, useNavigate } from "react-router-dom";
import {
  LayoutDashboard,
  Activity,
  ShieldAlert,
  Network,
  Globe,
  BarChart3,
  Cpu,
  FileText,
  Radio,
  Settings,
  ClipboardList,
  LogOut,
  Sun,
  Moon,
  ShieldCheck,
  AlertTriangle,
  Wifi,
} from "lucide-react";
import { api, clearStoredAuth, getStoredUser } from "../services/api";

const NAV_ITEMS = [
  { to: "/", label: "Overview", icon: LayoutDashboard },
  { to: "/packets", label: "Live Packets (Websites)", icon: Wifi },
  { to: "/events", label: "Live Events", icon: Activity },
  { to: "/alerts", label: "Alerts", icon: ShieldAlert },
  { to: "/connections", label: "Connections", icon: Network },
  { to: "/dns", label: "DNS Activity", icon: Globe },
  { to: "/analytics", label: "Protocol Analytics", icon: BarChart3 },
  { to: "/ml", label: "ML Detection", icon: Cpu },
  { to: "/reports", label: "Reports", icon: FileText },
  { to: "/sensors", label: "Sensors & Collectors", icon: Radio },
  { to: "/settings", label: "Settings", icon: Settings },
  { to: "/audit-logs", label: "Audit Logs", icon: ClipboardList },
];

export const DashboardLayout: React.FC = () => {
  const navigate = useNavigate();
  const location = useLocation();
  const user = getStoredUser();
  const [dark, setDark] = useState(true);
  const [health, setHealth] = useState<{ status?: string; demo_mode?: boolean; ml_model_available?: boolean }>({});

  useEffect(() => {
    document.documentElement.classList.toggle("dark", dark);
  }, [dark]);

  useEffect(() => {
    api.health().then(setHealth).catch(() => setHealth({ status: "offline" }));
  }, [location.pathname]);

  const handleLogout = () => {
    clearStoredAuth();
    navigate("/login");
  };

  return (
    <div className="min-h-screen flex bg-slate-100 text-slate-900 dark:bg-slate-950 dark:text-slate-100">
      {/* Minimal Sidebar */}
      <aside className="w-60 shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col">
        <div className="h-12 px-4 flex items-center gap-2.5 border-b border-slate-200 dark:border-slate-800">
          <ShieldCheck className="w-5 h-5 text-sky-500" />
          <div>
            <div className="text-sm font-semibold tracking-tight leading-tight">SentinelNIDS</div>
            <div className="text-[10px] uppercase tracking-wider text-slate-500 dark:text-slate-400">
              Suricata · Zeek · ML
            </div>
          </div>
        </div>

        <nav className="flex-1 p-2.5 space-y-0.5 overflow-y-auto" aria-label="Main navigation">
          {NAV_ITEMS.map(({ to, label, icon: Icon }) => (
            <NavLink
              key={to}
              to={to}
              end={to === "/"}
              className={({ isActive }) =>
                `flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-[13px] font-medium transition-colors ${
                  isActive
                    ? "bg-sky-500/10 text-sky-600 dark:text-sky-400 border border-sky-500/20"
                    : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60"
                }`
              }
            >
              <Icon className="w-4 h-4 shrink-0" />
              <span>{label}</span>
            </NavLink>
          ))}
        </nav>

        <div className="p-3 border-t border-slate-200 dark:border-slate-800 text-xs flex items-center justify-between">
          <div>
            <div className="font-semibold">{user?.username || "Analyst"}</div>
            <div className="text-slate-500 dark:text-slate-400 capitalize">Role: {user?.role || "viewer"}</div>
          </div>
          <button
            onClick={handleLogout}
            title="Sign out"
            className="p-2 rounded-lg text-slate-500 hover:text-rose-500 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            <LogOut className="w-4 h-4" />
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-12 px-6 border-b border-slate-200 dark:border-slate-800 bg-white/90 dark:bg-slate-950/90 backdrop-blur flex items-center justify-between">
          <div className="flex items-center gap-3 text-xs">
            <span className="flex items-center gap-1.5">
              <span className={`w-1.5 h-1.5 rounded-full ${health.status === "healthy" ? "bg-emerald-500" : "bg-rose-500"}`} />
              API: <strong className="capitalize">{health.status || "checking"}</strong>
            </span>
            <span className="text-slate-300 dark:text-slate-700">|</span>
            <span className="hidden sm:inline text-slate-500 dark:text-slate-400">
              ML Model: <strong className="text-slate-700 dark:text-slate-200">{health.ml_model_available ? "Loaded" : "Not Installed"}</strong>
            </span>
            {!health.demo_mode && (
              <span className="hidden md:inline-flex items-center gap-1 px-2 py-0.5 rounded-full bg-emerald-500/10 border border-emerald-500/20 text-emerald-600 dark:text-emerald-400 text-[11px] font-medium">
                <ShieldCheck className="w-3 h-3" /> Live Sensor Mode
              </span>
            )}
          </div>

          <button
            onClick={() => setDark((d) => !d)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
          >
            {dark ? <Sun className="w-3.5 h-3.5 text-amber-400" /> : <Moon className="w-3.5 h-3.5 text-slate-700" />}
            <span>{dark ? "Light Mode" : "Dark Mode"}</span>
          </button>
        </header>

        {health.demo_mode && (
          <div className="px-6 py-2 bg-amber-500/15 border-b border-amber-500/30 text-amber-700 dark:text-amber-300 text-xs flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 shrink-0" />
            <span>
              <strong>DEMO MODE ACTIVE:</strong> Displaying sanitized sample Suricata/Zeek logs for evaluation. Not live host packet capture.
            </span>
          </div>
        )}

        <main className="flex-1 p-6 overflow-y-auto">
          <Outlet />
        </main>
      </div>
    </div>
  );
};
