import React from "react";
import { BrowserRouter, Routes, Route, Navigate } from "react-router-dom";
import { getStoredToken } from "./services/api";
import { DashboardLayout } from "./layouts/DashboardLayout";
import { LoginPage } from "./pages/LoginPage";
import { OverviewPage } from "./pages/OverviewPage";
import { LiveEventsPage } from "./pages/LiveEventsPage";
import { PacketSourcesPage } from "./pages/PacketSourcesPage";
import { AlertsPage } from "./pages/AlertsPage";
import { AlertDetailPage } from "./pages/AlertDetailPage";
import { ConnectionsPage } from "./pages/ConnectionsPage";
import { DnsActivityPage } from "./pages/DnsActivityPage";
import { ProtocolAnalyticsPage } from "./pages/ProtocolAnalyticsPage";
import { MlDetectionPage } from "./pages/MlDetectionPage";
import { ReportsPage } from "./pages/ReportsPage";
import { SensorsCollectorsPage } from "./pages/SensorsCollectorsPage";
import { SettingsPage } from "./pages/SettingsPage";
import { AuditLogsPage } from "./pages/AuditLogsPage";

const ProtectedRoute: React.FC<{ children: React.ReactNode }> = ({ children }) => {
  if (!getStoredToken()) {
    return <Navigate to="/login" replace />;
  }
  return <>{children}</>;
};

export function App() {
  return (
    <BrowserRouter>
      <Routes>
        <Route path="/login" element={<LoginPage />} />
        <Route
          path="/"
          element={
            <ProtectedRoute>
              <DashboardLayout />
            </ProtectedRoute>
          }
        >
          <Route index element={<OverviewPage />} />
          <Route path="events" element={<LiveEventsPage />} />
          <Route path="packets" element={<PacketSourcesPage />} />
          <Route path="alerts" element={<AlertsPage />} />
          <Route path="alerts/:id" element={<AlertDetailPage />} />
          <Route path="connections" element={<ConnectionsPage />} />
          <Route path="dns" element={<DnsActivityPage />} />
          <Route path="analytics" element={<ProtocolAnalyticsPage />} />
          <Route path="ml" element={<MlDetectionPage />} />
          <Route path="reports" element={<ReportsPage />} />
          <Route path="sensors" element={<SensorsCollectorsPage />} />
          <Route path="settings" element={<SettingsPage />} />
          <Route path="audit-logs" element={<AuditLogsPage />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

export default App;
