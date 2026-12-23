from datetime import datetime, timezone
from flask import current_app
from app.extensions import db
from app.models import ActivityLog, User
from app.services.behaviour_profiling import get_or_create_profile
from app.services.anomaly_detection import detect_anomaly
from app.services.risk_scoring import calculate_risk_score
from app.services.alert_service import evaluate_and_generate_alert
from app.services.notification_service import send_anomaly_notification

def log_activity(
    user_id,
    activity_type,
    resource_name=None,
    file_count=0,
    download_count=0,
    login_status='SUCCESS',
    ip_address='127.0.0.1',
    details=None,
    is_simulated=False,
    timestamp=None
):
    """
    Core Activity Monitoring Pipeline:
    1. Persists activity in MySQL ActivityLog.
    2. Runs feature preprocessing and user behavioural profiling.
    3. Runs Isolation Forest ML statistical anomaly detection.
    4. Evaluates independent security rules.
    5. Calculates 0-100 explainable risk score and categorization.
    6. Generates automated SecurityAlert if risk threshold is met.
    """
    user = db.session.get(User, user_id)
    if not user:
        raise ValueError(f"User ID {user_id} does not exist.")

    if timestamp is None:
        timestamp = datetime.now(timezone.utc)

    # 1. Create and store ActivityLog
    activity = ActivityLog(
        user_id=user_id,
        activity_type=activity_type,
        timestamp=timestamp,
        resource_name=resource_name,
        file_count=file_count,
        download_count=download_count,
        login_status=login_status,
        ip_address=ip_address,
        details=details,
        is_simulated=is_simulated
    )
    db.session.add(activity)
    db.session.commit()

    # 2. Update user profile counter
    profile = get_or_create_profile(user_id)
    profile.total_recorded_activities += 1
    db.session.commit()

    # 3. Anomaly Detection (Isolation Forest + Rule-Based)
    anomaly_result = detect_anomaly(activity)

    # 4. Risk Scoring (0 to 100)
    risk_result = calculate_risk_score(activity, anomaly_result)

    # 5. Security Alert Evaluation
    alert = evaluate_and_generate_alert(activity, risk_result)

    # 6. Trigger Real-Time Alarm & Message Notification ONLY when a SecurityAlert is generated
    # (Prevents false alarms on Low-risk normal/non-restricted file activities)
    if (alert is not None) and (not is_simulated):
        try:
            in_testing = bool(current_app and current_app.config.get('TESTING'))
        except RuntimeError:
            in_testing = False
        if not in_testing:
            send_anomaly_notification(activity, anomaly_result, risk_result, alert=alert)

    return {
        'activity': activity,
        'anomaly': anomaly_result,
        'risk': risk_result,
        'alert': alert
    }
