export interface User {
  id: string;
  username: string;
  email: string;
  role: "admin" | "analyst" | "viewer";
}

export interface DashboardSummary {
  total_events: number;
  wire_packets_inspected?: number;
  server_time_ist?: string;
  total_alerts: number;
  open_alerts: number;
  demo_mode: boolean;
  demo_events_count: number;
  alerts_by_severity: Record<string, number>;
  sensors: SensorItem[];
  collectors: CollectorItem[];
  detection_status: {
    suricata_collector: boolean;
    zeek_collector: boolean;
    ml_enabled: boolean;
  };
  recent_alerts: AlertSummary[];
}

export interface SensorItem {
  id: string;
  name: string;
  hostname?: string;
  ip_address?: string;
  sensor_type: string;
  status: string;
  environment: string;
  last_seen?: string;
}

export interface CollectorItem {
  id: string;
  name: string;
  engine: string;
  log_format?: string;
  source_path?: string;
  last_offset?: number;
  events_ingested: number;
  parse_errors: number;
  status: string;
  last_error?: string | null;
  last_run_at?: string | null;
}

export interface NetworkEventItem {
  id: string;
  source_engine: string;
  event_type: string;
  event_timestamp: string;
  src_ip: string | null;
  src_port: number | null;
  dest_ip: string | null;
  dest_port: number | null;
  protocol: string | null;
  app_protocol: string | null;
  severity: number;
  signature: string | null;
  category: string | null;
  community_id: string | null;
  is_demo: boolean;
  raw_event?: Record<string, unknown>;
}

export interface AlertSummary {
  id: string;
  title: string;
  description?: string;
  source_engine: string;
  severity: number;
  status: string;
  src_ip: string | null;
  src_port?: number | null;
  dest_ip: string | null;
  dest_port?: number | null;
  protocol: string | null;
  signature?: string | null;
  category?: string | null;
  community_id?: string | null;
  confidence_score: number;
  is_suppressed?: boolean;
  is_demo: boolean;
  created_at: string;
}

export interface AlertDetail extends AlertSummary {
  updated_at?: string;
  alert_metadata?: {
    correlation_evidence?: {
      matched_fields: string[];
      window_seconds: number;
      correlated_event_count: number;
      engines_observed: string[];
    };
    suppression_reason?: string | null;
    ml_explanation?: {
      algorithm: string;
      model_version: string;
      anomaly_score: number;
      decision_function: number;
      top_contributing_features: Array<{
        feature: string;
        value: number;
        baseline_mean: number;
        z_score: number;
        abs_z: number;
      }>;
      summary: string[];
    };
  };
  evidence_events: NetworkEventItem[];
  status_history: Array<{
    id: string;
    username: string;
    old_status: string | null;
    new_status: string;
    comment: string | null;
    created_at: string;
  }>;
  notes: Array<{
    id: string;
    user_name: string;
    note: string;
    created_at: string;
  }>;
}

export interface MLStatusResponse {
  ml_enabled: boolean;
  model_installed: boolean;
  rf_installed?: boolean;
  active_model: {
    id: string | null;
    model_name: string | null;
    version: string | null;
    algorithm: string | null;
    dataset_name: string | null;
    features?: string[];
    train_normal_samples?: number | null;
    test_total_samples?: number | null;
    peak_ram_mb?: number | null;
    precision: number | null;
    recall: number | null;
    f1_score: number | null;
    false_positive_rate: number | null;
    metrics: {
      precision?: number;
      recall?: number;
      f1_score?: number;
      false_positive_rate?: number;
      accuracy?: number;
      roc_auc?: number;
      confusion_matrix?: { tn: number; fp: number; fn: number; tp: number };
    } | null;
    supervised_summary?: {
      classes: string[];
      train_samples: number;
      val_samples: number;
      test_samples: number;
      accuracy: number;
      macro_f1: number;
      weighted_f1: number;
      binary_fpr: number;
    } | null;
    trained_at: string | null;
  };
  disclaimer: string;
}
