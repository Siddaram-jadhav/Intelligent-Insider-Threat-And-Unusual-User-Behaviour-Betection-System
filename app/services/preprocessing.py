import numpy as np
import pandas as pd
from datetime import timedelta
from app.models import ActivityLog
from app.services.behaviour_profiling import calculate_behavioral_deviation, get_or_create_profile

# List of 10 standard numerical features fed into ML Isolation Forest
FEATURE_COLUMNS = [
    'login_hour',               # 1. Hour of day (0-23)
    'day_of_week',              # 2. Day of week (0-6)
    'login_attempts',           # 3. Total login attempts in recent window
    'failed_login_count',       # 4. Failed logins in recent 1 hour
    'files_accessed',           # 5. Number of files accessed in activity
    'downloads_count',          # 6. Number of files downloaded
    'unauthorized_count',       # 7. Unauthorized attempts in recent 1 hour
    'time_between_activities',  # 8. Minutes since last activity (log-scaled)
    'activity_frequency',       # 9. Activities in last 1 hour
    'deviation_from_normal'     # 10. Behavioral baseline deviation (0.0 to 1.0)
]

def extract_activity_features(activity):
    """
    Extracts a feature dictionary and numerical vector for an individual ActivityLog.
    Calculates windowed and baseline metrics from historical activity records.
    """
    user_id = activity.user_id
    act_time = activity.timestamp

    # 1. Time-based features
    login_hour = float(act_time.hour)
    day_of_week = float(act_time.weekday())

    # 2. Recent window queries (last 60 minutes)
    window_start = act_time - timedelta(minutes=60)
    recent_activities = ActivityLog.query.filter(
        ActivityLog.user_id == user_id,
        ActivityLog.timestamp >= window_start,
        ActivityLog.timestamp <= act_time
    ).all()

    activity_frequency = float(len(recent_activities))
    failed_login_count = float(sum(1 for a in recent_activities if a.activity_type == 'LOGIN_FAILED')) if activity.activity_type == 'LOGIN_FAILED' else 0.0
    unauthorized_count = float(sum(1 for a in recent_activities if a.activity_type == 'UNAUTHORIZED_ACCESS_ATTEMPT')) if activity.activity_type == 'UNAUTHORIZED_ACCESS_ATTEMPT' else 0.0
    login_attempts = float(sum(1 for a in recent_activities if a.activity_type in ('LOGIN_SUCCESS', 'LOGIN_FAILED')))

    # 3. Time between activities (in minutes)
    prev_act = ActivityLog.query.filter(
        ActivityLog.user_id == user_id,
        ActivityLog.timestamp < act_time
    ).order_by(ActivityLog.timestamp.desc()).first()

    if prev_act and prev_act.timestamp:
        diff_minutes = (act_time - prev_act.timestamp).total_seconds() / 60.0
        time_between = max(0.1, min(1440.0, diff_minutes))
    else:
        time_between = 60.0  # default baseline for first action

    # 4. Current event metrics
    files_accessed = float(activity.file_count)
    downloads_count = float(activity.download_count)

    # 5. Baseline deviation from profiling module
    deviation_score, deviation_meta = calculate_behavioral_deviation(user_id, activity)

    features = {
        'login_hour': round(login_hour, 2),
        'day_of_week': round(day_of_week, 2),
        'login_attempts': round(login_attempts, 2),
        'failed_login_count': round(failed_login_count, 2),
        'files_accessed': round(files_accessed, 2),
        'downloads_count': round(downloads_count, 2),
        'unauthorized_count': round(unauthorized_count, 2),
        'time_between_activities': round(time_between, 2),
        'activity_frequency': round(activity_frequency, 2),
        'deviation_from_normal': round(deviation_score, 3)
    }

    feature_vector = [features[col] for col in FEATURE_COLUMNS]
    return features, feature_vector, deviation_meta

def prepare_dataframe_from_logs(logs):
    """Converts a collection of ActivityLog objects into a cleaned Pandas DataFrame for ML training."""
    data = []
    for log in logs:
        feats, _, _ = extract_activity_features(log)
        data.append(feats)

    df = pd.DataFrame(data)
    # Ensure correct column ordering and handle any missing values
    for col in FEATURE_COLUMNS:
        if col not in df.columns:
            df[col] = 0.0
    df = df[FEATURE_COLUMNS].fillna(0.0)
    return df
