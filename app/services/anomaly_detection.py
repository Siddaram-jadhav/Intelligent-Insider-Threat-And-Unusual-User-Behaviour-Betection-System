import os
import json
import joblib
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from app.extensions import db
from app.models import ActivityLog, AnomalyResult
from app.services.preprocessing import extract_activity_features, FEATURE_COLUMNS, prepare_dataframe_from_logs

MODEL_DIR = Path(__file__).resolve().parent.parent.parent / 'ml' / 'model'
MODEL_PATH = MODEL_DIR / 'isolation_forest.joblib'
SCALER_PATH = MODEL_DIR / 'scaler.joblib'

# Singleton cache for loaded model
_model_cache = None
_scaler_cache = None

def get_ml_model():
    """Load or initialize the Isolation Forest model and standard scaler."""
    global _model_cache, _scaler_cache
    if _model_cache is not None and _scaler_cache is not None:
        return _model_cache, _scaler_cache

    if MODEL_PATH.exists() and SCALER_PATH.exists():
        try:
            _model_cache = joblib.load(MODEL_PATH)
            _scaler_cache = joblib.load(SCALER_PATH)
            return _model_cache, _scaler_cache
        except Exception as e:
            print(f"[ML WARNING] Error loading saved model: {e}. Reinitializing.")

    # Train a baseline model on synthetic baseline or existing logs
    train_isolation_forest_model()
    return _model_cache, _scaler_cache

def train_isolation_forest_model(logs=None, contamination=0.08, random_state=42):
    """
    Trains an Isolation Forest model using provided activity logs or default historical samples.
    """
    global _model_cache, _scaler_cache
    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    if logs and len(logs) >= 20:
        df = prepare_dataframe_from_logs(logs)
    else:
        # Generate baseline normal operational feature matrix
        np.random.seed(random_state)
        n_samples = 300
        data = {
            'login_hour': np.clip(np.random.normal(11.0, 2.5, n_samples), 8.0, 19.0),
            'day_of_week': np.random.choice([0, 1, 2, 3, 4], n_samples),
            'login_attempts': np.random.choice([1, 1, 1, 2], n_samples),
            'failed_login_count': np.random.choice([0, 0, 0, 0, 1], n_samples),
            'files_accessed': np.clip(np.random.exponential(4.0, n_samples) + 1, 1, 15),
            'downloads_count': np.clip(np.random.exponential(1.5, n_samples), 0, 6),
            'unauthorized_count': np.zeros(n_samples),
            'time_between_activities': np.clip(np.random.exponential(45.0, n_samples) + 5, 2, 300),
            'activity_frequency': np.clip(np.random.poisson(3.0, n_samples), 1, 10),
            'deviation_from_normal': np.clip(np.random.beta(1.5, 8.0, n_samples), 0.0, 0.3)
        }
        df = pd.DataFrame(data)[FEATURE_COLUMNS]

    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(df[FEATURE_COLUMNS])

    model = IsolationForest(
        n_estimators=150,
        contamination=contamination,
        random_state=random_state,
        max_samples='auto',
        n_jobs=-1
    )
    model.fit(X_scaled)

    joblib.dump(model, MODEL_PATH)
    joblib.dump(scaler, SCALER_PATH)

    _model_cache = model
    _scaler_cache = scaler
    print(f"[ML] Isolation Forest trained successfully on {len(df)} samples and saved to {MODEL_PATH}")
    return model, scaler

def run_rule_based_checks(activity, features, deviation_meta):
    """
    Evaluates independent rule-based security policies.
    Returns:
        is_rule_violation (bool),
        rules_triggered (list of dicts with rule_name, severity, reason, and points)
    """
    rules_triggered = []

    # Rule 1: Unauthorized Access Attempt
    if activity.activity_type == 'UNAUTHORIZED_ACCESS_ATTEMPT':
        rules_triggered.append({
            'rule': 'UNAUTHORIZED_RESOURCE_ACCESS',
            'severity': 'HIGH',
            'points': 35,
            'reason': f"Direct unauthorized access attempt to restricted resource '{activity.resource_name or 'Confidential File'}'"
        })

    # Rule 2: Multiple Failed Logins
    if features.get('failed_login_count', 0) >= 3 or (activity.activity_type == 'LOGIN_FAILED' and activity.user.failed_attempts >= 3):
        rules_triggered.append({
            'rule': 'BRUTE_FORCE_FAILED_LOGINS',
            'severity': 'HIGH',
            'points': 30,
            'reason': f"Repeated failed authentication attempts ({int(features.get('failed_login_count', 0))} recent failures)"
        })

    # Rule 3: Mass File Download
    if activity.download_count >= 40:
        rules_triggered.append({
            'rule': 'MASS_DATA_EXFILTRATION_VOLUME',
            'severity': 'CRITICAL',
            'points': 40,
            'reason': f"Unusually large bulk file download event ({activity.download_count} files downloaded in single action)"
        })
    elif activity.download_count >= 15:
        rules_triggered.append({
            'rule': 'ABNORMAL_DOWNLOAD_SPIKE',
            'severity': 'MEDIUM',
            'points': 20,
            'reason': f"Elevated file download count ({activity.download_count} files)"
        })

    # Rule 4: Anomalous Midnight / Off-Hours Login
    login_hour = features.get('login_hour', 12)
    if (login_hour < 5 or login_hour >= 23) and activity.activity_type in (
        'LOGIN_SUCCESS', 'FILE_DOWNLOAD', 'FILE_ACCESS', 'FILE_MODIFY', 'FILE_CREATE', 'FILE_DELETE'
    ):
        rules_triggered.append({
            'rule': 'OFF_HOURS_SECURITY_EVENT',
            'severity': 'MEDIUM',
            'points': 20,
            'reason': f"Security-relevant activity detected during off-peak night hours ({int(login_hour):02d}:00)"
        })

    # Rule 5: Rapid Activity Burst Frequency
    if features.get('activity_frequency', 0) > 25:
        rules_triggered.append({
            'rule': 'HIGH_FREQUENCY_BURST_ACTIVITY',
            'severity': 'MEDIUM',
            'points': 15,
            'reason': f"High activity burst frequency ({int(features.get('activity_frequency', 0))} actions in past 60 min)"
        })

    is_rule_violation = len(rules_triggered) > 0
    return is_rule_violation, rules_triggered

def detect_anomaly(activity):
    """
    Executes both Isolation Forest statistical anomaly detection and rule-based checks.
    Saves an AnomalyResult record into the database.
    """
    model, scaler = get_ml_model()
    features, feature_vector, deviation_meta = extract_activity_features(activity)

    # 1. Isolation Forest Inference
    X_df = pd.DataFrame([features])[FEATURE_COLUMNS]
    X_scaled = scaler.transform(X_df)

    # decision_function: lower (more negative) = more anomalous
    raw_decision = float(model.decision_function(X_scaled)[0])
    prediction = int(model.predict(X_scaled)[0])  # -1 = anomaly, 1 = normal
    is_ml_anomaly = (prediction == -1)

    # Map raw decision function to normalized anomaly score (0.0 to 1.0)
    # Typically raw_decision is around -0.3 to +0.2; negative means anomaly.
    norm_anomaly_score = float(np.clip(0.5 - (raw_decision * 1.8), 0.0, 1.0))

    # 2. Rule-based checks
    is_rule_violation, rules_triggered = run_rule_based_checks(activity, features, deviation_meta)

    # 3. Store or Update AnomalyResult
    anomaly_record = AnomalyResult.query.filter_by(activity_id=activity.id).first()
    if not anomaly_record:
        anomaly_record = AnomalyResult(
            activity_id=activity.id,
            user_id=activity.user_id,
            is_anomaly=is_ml_anomaly or is_rule_violation,
            anomaly_score=norm_anomaly_score,
            raw_decision_score=raw_decision,
            ml_model='IsolationForest (Scikit-Learn)',
            features_json=json.dumps(features)
        )
        db.session.add(anomaly_record)
    else:
        anomaly_record.is_anomaly = is_ml_anomaly or is_rule_violation
        anomaly_record.anomaly_score = norm_anomaly_score
        anomaly_record.raw_decision_score = raw_decision
        anomaly_record.features_json = json.dumps(features)
    db.session.commit()

    return {
        'is_ml_anomaly': is_ml_anomaly,
        'anomaly_score': norm_anomaly_score,
        'raw_decision_score': raw_decision,
        'is_rule_violation': is_rule_violation,
        'rules_triggered': rules_triggered,
        'features': features,
        'deviation_meta': deviation_meta,
        'anomaly_record': anomaly_record
    }
