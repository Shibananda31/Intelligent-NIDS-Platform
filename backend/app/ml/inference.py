import json
import logging
import os
from typing import Dict, Any, Optional, List
import joblib
import pandas as pd
from sqlalchemy.orm import Session

from app.core.config import settings
from app.models.nids import NetworkEvent, Alert, AlertStatusHistory, MLModelVersion

logger = logging.getLogger(__name__)

CANONICAL_10_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "dest_port",
    "byte_rate",
    "pkt_rate",
    "fwd_pkt_len_mean",
    "bwd_pkt_len_mean",
]

LEGACY_8_FEATURES = [
    "duration",
    "orig_bytes",
    "resp_bytes",
    "orig_pkts",
    "resp_pkts",
    "src_port",
    "dest_port",
    "proto_code",
]

# Backward-compatible export
FEATURE_ORDER = CANONICAL_10_FEATURES


def _proto_to_code(proto: Optional[str]) -> float:
    p = (proto or "").upper()
    if p == "TCP":
        return 6.0
    if p == "UDP":
        return 17.0
    if p == "ICMP":
        return 1.0
    return 0.0


def extract_features_from_event(event: NetworkEvent) -> Optional[Dict[str, float]]:
    """Extracts flow features from Zeek conn or Suricata flow events."""
    if event.event_type not in ("conn", "flow"):
        return None
    raw = event.raw_event or {}

    if event.source_engine == "zeek":
        duration = max(float(raw.get("duration") or 0.0), 0.0)
        orig_bytes = max(float(raw.get("orig_bytes") or 0.0), 0.0)
        resp_bytes = max(float(raw.get("resp_bytes") or 0.0), 0.0)
        orig_pkts = max(float(raw.get("orig_pkts") or 0.0), 0.0)
        resp_pkts = max(float(raw.get("resp_pkts") or 0.0), 0.0)
    else:
        flow = raw.get("flow") or {}
        duration = max(float(flow.get("age") or 0.0), 0.0)
        orig_bytes = max(float(flow.get("bytes_toserver") or 0.0), 0.0)
        resp_bytes = max(float(flow.get("bytes_toclient") or 0.0), 0.0)
        orig_pkts = max(float(flow.get("pkts_toserver") or 0.0), 0.0)
        resp_pkts = max(float(flow.get("pkts_toclient") or 0.0), 0.0)

    safe_dur = duration if duration > 1e-6 else 1e-6
    byte_rate = (orig_bytes + resp_bytes) / safe_dur
    pkt_rate = (orig_pkts + resp_pkts) / safe_dur
    fwd_mean = orig_bytes / (orig_pkts if orig_pkts > 0 else 1.0)
    bwd_mean = resp_bytes / (resp_pkts if resp_pkts > 0 else 1.0)

    return {
        "duration": duration,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "orig_pkts": orig_pkts,
        "resp_pkts": resp_pkts,
        "src_port": float(event.src_port or 0),
        "dest_port": float(event.dest_port or 0),
        "proto_code": _proto_to_code(event.protocol),
        "byte_rate": byte_rate,
        "pkt_rate": pkt_rate,
        "fwd_pkt_len_mean": fwd_mean,
        "bwd_pkt_len_mean": bwd_mean,
    }


class MLInferenceService:
    """
    Loads saved Scikit-learn Isolation Forest (unsupervised) and Random Forest (supervised)
    pipelines to produce separate, explainable anomaly & attack classification outputs.
    """

    _model = None
    _scaler = None
    _rf_model = None
    _label_map: Dict[str, str] = {}
    _metadata: Dict[str, Any] = {}
    _comparison: Dict[str, Any] = {}
    _loaded_mtime: float = 0.0

    @classmethod
    def _model_paths(cls):
        model_dir = settings.ML_MODEL_DIR
        return (
            os.path.join(model_dir, "isolation_forest.joblib"),
            os.path.join(model_dir, "feature_scaler.joblib"),
            os.path.join(model_dir, "model_metadata.json"),
            os.path.join(model_dir, "random_forest.joblib"),
            os.path.join(model_dir, "label_mapping.json"),
            os.path.join(model_dir, "model_metrics.json"),
        )

    @classmethod
    def is_model_available(cls) -> bool:
        m_path, s_path, *_ = cls._model_paths()
        return os.path.exists(m_path) and os.path.exists(s_path)

    @classmethod
    def is_rf_available(cls) -> bool:
        _, _, _, rf_path, _, _ = cls._model_paths()
        return os.path.exists(rf_path)

    @classmethod
    def load_model(cls) -> bool:
        m_path, s_path, meta_path, rf_path, lbl_path, metrics_path = cls._model_paths()
        if not (os.path.exists(m_path) and os.path.exists(s_path)):
            cls._model = None
            cls._scaler = None
            cls._rf_model = None
            cls._metadata = {}
            cls._label_map = {}
            cls._comparison = {}
            return False

        mtime = os.path.getmtime(m_path)
        if os.path.exists(rf_path):
            mtime += os.path.getmtime(rf_path)
        if cls._model is not None and mtime == cls._loaded_mtime:
            return True

        cls._model = joblib.load(m_path)
        cls._scaler = joblib.load(s_path)
        if os.path.exists(meta_path):
            with open(meta_path, "r", encoding="utf-8") as f:
                cls._metadata = json.load(f)
        if os.path.exists(rf_path):
            try:
                cls._rf_model = joblib.load(rf_path)
            except Exception as exc:
                logger.warning("Failed to load Random Forest artifact: %s", exc)
                cls._rf_model = None
        else:
            cls._rf_model = None

        if os.path.exists(lbl_path):
            with open(lbl_path, "r", encoding="utf-8") as f:
                cls._label_map = json.load(f)
        else:
            cls._label_map = {}

        if os.path.exists(metrics_path):
            with open(metrics_path, "r", encoding="utf-8") as f:
                cls._comparison = json.load(f)
        else:
            cls._comparison = {}

        cls._loaded_mtime = mtime
        return True

    @classmethod
    def get_metadata(cls) -> Dict[str, Any]:
        cls.load_model()
        return cls._metadata

    @classmethod
    def get_comparison_metrics(cls) -> Dict[str, Any]:
        cls.load_model()
        return cls._comparison

    @classmethod
    def _active_feature_order(cls) -> List[str]:
        feats = cls._metadata.get("features")
        if isinstance(feats, list) and len(feats) > 0:
            return feats
        n_expected = getattr(cls._scaler, "n_features_in_", 10)
        return LEGACY_8_FEATURES if n_expected == 8 else CANONICAL_10_FEATURES

    @classmethod
    def evaluate_event(
        cls,
        db: Session,
        event: NetworkEvent,
        ml_enabled: bool = True,
    ) -> Optional[Alert]:
        if not ml_enabled or not cls.load_model():
            return None

        feat_dict = extract_features_from_event(event)
        if feat_dict is None:
            return None

        try:
            active_features = cls._active_feature_order()
            vec_vals = [float(feat_dict.get(k, 0.0)) for k in active_features]
            vec_df = pd.DataFrame([vec_vals], columns=active_features)

            # 1. Isolation Forest (Unsupervised) — uses scaled array if scaler feature count matches
            if getattr(cls._scaler, "n_features_in_", len(active_features)) == len(active_features):
                scaled = cls._scaler.transform(vec_df.to_numpy(dtype="float32"))
            else:
                scaled = vec_df.to_numpy(dtype="float32")
            prediction = int(cls._model.predict(scaled)[0])  # -1 = anomaly, 1 = normal
            raw_score = float(cls._model.decision_function(scaled)[0])
            anomaly_score = float(min(max(0.5 - raw_score, 0.0), 1.0))
            anomaly_status = "Anomaly" if prediction == -1 else "Normal"

            # 2. Random Forest (Supervised Multiclass) — separate prediction, no forced scaling
            predicted_class = None
            class_probabilities: Dict[str, float] = {}
            classification_status = "Not Loaded"
            rf_attack_prob = 0.0

            if cls._rf_model is not None and getattr(cls._rf_model, "n_features_in_", len(active_features)) == len(active_features):
                rf_raw = cls._rf_model.predict(vec_df.to_numpy(dtype="float32"))[0]
                predicted_class = cls._label_map.get(str(int(rf_raw)), str(rf_raw))
                if hasattr(cls._rf_model, "predict_proba"):
                    probs = cls._rf_model.predict_proba(vec_df.to_numpy(dtype="float32"))[0]
                    ranked = sorted(
                        [(cls._label_map.get(str(i), str(i)), float(p)) for i, p in enumerate(probs)],
                        key=lambda x: x[1],
                        reverse=True,
                    )
                    class_probabilities = {k: round(v, 4) for k, v in ranked[:4]}
                    benign_p = dict(ranked).get("BENIGN", 0.0)
                    rf_attack_prob = max(0.0, 1.0 - benign_p)
                classification_status = "Benign Pattern" if predicted_class == "BENIGN" else f"Predicted {predicted_class}"

            rf_flags_attack = predicted_class is not None and predicted_class != "BENIGN" and rf_attack_prob >= 0.65
            if_flags_anomaly = prediction == -1

            if not if_flags_anomaly and not rf_flags_attack:
                return None

            disagreement_flag = (if_flags_anomaly and predicted_class == "BENIGN") or (rf_flags_attack and not if_flags_anomaly)

            # Z-score explainability for Isolation Forest baseline
            means = cls._metadata.get("feature_means", {})
            stds = cls._metadata.get("feature_stds", {})
            contributions: List[Dict[str, Any]] = []
            for fname in active_features:
                val = float(feat_dict.get(fname, 0.0))
                mean = float(means.get(fname, 0.0))
                std = float(stds.get(fname, 1.0)) or 1.0
                z = (val - mean) / std
                contributions.append(
                    {
                        "feature": fname,
                        "value": round(val, 3),
                        "baseline_mean": round(mean, 3),
                        "z_score": round(z, 2),
                        "abs_z": abs(z),
                    }
                )
            contributions.sort(key=lambda c: c["abs_z"], reverse=True)
            top_reasons = [
                f"{c['feature']}={c['value']:g} ({c['z_score']:+.1f}σ vs baseline)"
                for c in contributions[:3]
            ]

            active_model = db.query(MLModelVersion).filter(MLModelVersion.is_active == True).first()

            if rf_flags_attack and if_flags_anomaly:
                title = f"ML Dual Detection: {predicted_class} ({event.protocol or 'Network'})"
                category = f"ML Predicted Attack ({predicted_class})"
                conf = round(max(anomaly_score, rf_attack_prob), 3)
            elif rf_flags_attack:
                title = f"ML Classification Indicator: Predicted {predicted_class}"
                category = f"ML Predicted Known Attack ({predicted_class})"
                conf = round(rf_attack_prob, 3)
            else:
                title = f"ML Anomaly Indicator: Unusual {event.protocol or 'Network'} Flow"
                category = "ML Behavioral Anomaly"
                conf = round(anomaly_score, 3)

            note_disagree = " [Note: Isolation Forest & Random Forest disagree — flagged for analyst investigation.]" if disagreement_flag else ""
            alert = Alert(
                title=title,
                description=(
                    f"Flow {event.src_ip}:{event.src_port or '*'} -> {event.dest_ip}:{event.dest_port or '*'}. "
                    f"IsolationForest={anomaly_status} (score={anomaly_score:.2f}); "
                    f"RandomForest={classification_status}. "
                    f"Statistical indicator for investigation, not guaranteed proof.{note_disagree} "
                    f"Top factors: {'; '.join(top_reasons)}."
                ),
                source_engine="ml",
                severity=2 if (rf_flags_attack and conf >= 0.80) or anomaly_score >= 0.75 else 3,
                status="new",
                src_ip=event.src_ip,
                src_port=event.src_port,
                dest_ip=event.dest_ip,
                dest_port=event.dest_port,
                protocol=event.protocol,
                signature="ML Dual Engine (IsolationForest + RandomForest)" if cls._rf_model is not None else "ML Isolation Forest Flow Anomaly",
                category=category,
                community_id=event.community_id,
                confidence_score=conf,
                model_version_id=active_model.id if active_model else None,
                is_demo=event.is_demo,
                alert_metadata={
                    "ml_explanation": {
                        "algorithm": cls._metadata.get("algorithm", "IsolationForest"),
                        "model_version": cls._metadata.get("version", "2.0.0"),
                        "anomaly_prediction": prediction,
                        "anomaly_score": round(anomaly_score, 4),
                        "anomaly_status": anomaly_status,
                        "decision_function": round(raw_score, 4),
                        "predicted_class": predicted_class,
                        "class_probabilities": class_probabilities,
                        "classification_status": classification_status,
                        "disagreement_flag": disagreement_flag,
                        "top_contributing_features": contributions[:5],
                        "summary": top_reasons,
                    }
                },
            )
            alert.events.append(event)
            db.add(alert)
            db.flush()
            db.add(
                AlertStatusHistory(
                    alert_id=alert.id,
                    username="system",
                    old_status=None,
                    new_status="new",
                    comment=f"ML dual inference raised (anomaly={anomaly_status}, rf={classification_status})",
                )
            )
            return alert
        except Exception as exc:
            logger.exception("ML inference error on event %s: %s", getattr(event, "id", "?"), exc)
            return None
