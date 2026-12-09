import { useEffect, useRef, useState } from "react";
import { getStoredToken } from "../services/api";

export interface LiveWsEvent {
  type: string;
  events_inserted?: number;
  alerts_created?: number;
  ml_alerts_created?: number;
  timestamp_ist?: string;
}

export function useLiveWebSocket(onUpdate: (msg: LiveWsEvent) => void) {
  const [wsConnected, setWsConnected] = useState(false);
  const [lastPushIst, setLastPushIst] = useState<string | null>(null);
  const callbackRef = useRef(onUpdate);
  callbackRef.current = onUpdate;

  useEffect(() => {
    const token = getStoredToken();
    if (!token) return;

    let ws: WebSocket | null = null;
    let reconnectTimer: number | undefined;
    let pingTimer: number | undefined;
    let closedByUser = false;

    const connect = () => {
      const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
      const wsUrl = `${proto}//${window.location.host}/api/v1/ws/live?token=${encodeURIComponent(token)}`;
      ws = new WebSocket(wsUrl);

      ws.onopen = () => {
        setWsConnected(true);
        pingTimer = window.setInterval(() => {
          if (ws && ws.readyState === WebSocket.OPEN) {
            ws.send("ping");
          }
        }, 20000);
      };

      ws.onmessage = (ev) => {
        try {
          const data: LiveWsEvent = JSON.parse(ev.data);
          if (data.timestamp_ist) {
            setLastPushIst(data.timestamp_ist);
          }
          if (data.type === "telemetry_update") {
            callbackRef.current(data);
          }
        } catch {
          // Ignore malformed keepalive frames
        }
      };

      ws.onclose = () => {
        setWsConnected(false);
        if (pingTimer) window.clearInterval(pingTimer);
        if (!closedByUser) {
          reconnectTimer = window.setTimeout(connect, 3000);
        }
      };

      ws.onerror = () => {
        ws?.close();
      };
    };

    connect();
    return () => {
      closedByUser = true;
      if (pingTimer) window.clearInterval(pingTimer);
      if (reconnectTimer) window.clearTimeout(reconnectTimer);
      ws?.close();
    };
  }, []);

  return { wsConnected, lastPushIst };
}
