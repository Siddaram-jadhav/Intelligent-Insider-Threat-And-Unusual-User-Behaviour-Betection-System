from datetime import datetime, timezone, timedelta
from app.extensions import db
from app.models import User, ActivityLog, UserBehaviourProfile

def get_or_create_profile(user_id):
    """Retrieve existing user profile or initialize baseline defaults."""
    profile = UserBehaviourProfile.query.filter_by(user_id=user_id).first()
    if not profile:
        profile = UserBehaviourProfile(
            user_id=user_id,
            normal_login_start_hour=9.0,
            normal_login_end_hour=18.0,
            avg_daily_file_access=5.0,
            avg_daily_downloads=2.0,
            normal_working_days='Mon,Tue,Wed,Thu,Fri',
            avg_failed_logins=0.1,
            total_observed_days=1,
            total_recorded_activities=0,
            last_updated=datetime.now(timezone.utc)
        )
        db.session.add(profile)
        db.session.commit()
    return profile

def update_user_baseline(user_id):
    """
    Recompute historical behavioral baseline metrics for a user using their activity history.
    """
    profile = get_or_create_profile(user_id)
    activities = ActivityLog.query.filter_by(user_id=user_id).order_by(ActivityLog.timestamp.asc()).all()

    if not activities or len(activities) < 5:
        # Insufficient data to reliably recalibrate; keep default/current baseline
        return profile

    login_hours = []
    daily_files = {}
    daily_downloads = {}
    failed_logins = 0

    for act in activities:
        date_str = act.timestamp.strftime('%Y-%m-%d')
        daily_files.setdefault(date_str, 0)
        daily_downloads.setdefault(date_str, 0)

        if act.activity_type == 'LOGIN_SUCCESS':
            login_hours.append(act.timestamp.hour + (act.timestamp.minute / 60.0))
        elif act.activity_type == 'LOGIN_FAILED':
            failed_logins += 1
        elif act.activity_type in ('FILE_ACCESS', 'FILE_DOWNLOAD', 'FILE_MODIFY', 'FILE_CREATE', 'FILE_DELETE'):
            daily_files[date_str] += max(1, act.file_count)
            if act.activity_type == 'FILE_DOWNLOAD':
                daily_downloads[date_str] += max(1, act.download_count)

    days_count = max(1, len(daily_files))
    profile.total_observed_days = days_count
    profile.total_recorded_activities = len(activities)

    if login_hours:
        # Set normal login window based on 10th and 90th percentiles or min/max with margin
        sorted_hours = sorted(login_hours)
        p10 = sorted_hours[max(0, int(len(sorted_hours) * 0.1))]
        p90 = sorted_hours[min(len(sorted_hours) - 1, int(len(sorted_hours) * 0.9))]
        profile.normal_login_start_hour = max(6.0, round(p10 - 1.0, 1))
        profile.normal_login_end_hour = min(22.0, round(p90 + 1.0, 1))

    total_files = sum(daily_files.values())
    total_downloads = sum(daily_downloads.values())
    profile.avg_daily_file_access = round(total_files / days_count, 1)
    profile.avg_daily_downloads = round(total_downloads / days_count, 1)
    profile.avg_failed_logins = round(failed_logins / days_count, 2)
    profile.last_updated = datetime.now(timezone.utc)

    db.session.commit()
    return profile

def calculate_behavioral_deviation(user_id, activity):
    """
    Quantifies how much the current activity deviates from the established behavioral profile.
    Returns:
        deviation_score: float (0.0 to 1.0)
        deviation_details: dict
    """
    profile = get_or_create_profile(user_id)
    act_hour = activity.timestamp.hour + (activity.timestamp.minute / 60.0)

    # 1. Hour deviation
    hour_deviation = 0.0
    if act_hour < profile.normal_login_start_hour:
        hour_diff = profile.normal_login_start_hour - act_hour
        hour_deviation = min(1.0, hour_diff / 8.0)
    elif act_hour > profile.normal_login_end_hour:
        hour_diff = act_hour - profile.normal_login_end_hour
        hour_deviation = min(1.0, hour_diff / 6.0)

    # 2. File count deviation
    file_deviation = 0.0
    if activity.file_count > profile.avg_daily_file_access:
        ratio = activity.file_count / max(1.0, profile.avg_daily_file_access)
        file_deviation = min(1.0, (ratio - 1.0) / 10.0)

    # 3. Download count deviation
    download_deviation = 0.0
    if activity.download_count > profile.avg_daily_downloads:
        ratio = activity.download_count / max(1.0, profile.avg_daily_downloads)
        download_deviation = min(1.0, (ratio - 1.0) / 8.0)

    overall_deviation = (hour_deviation * 0.35) + (file_deviation * 0.30) + (download_deviation * 0.35)

    return overall_deviation, {
        'hour_deviation': round(hour_deviation, 3),
        'file_deviation': round(file_deviation, 3),
        'download_deviation': round(download_deviation, 3),
        'normal_hours': f"{int(profile.normal_login_start_hour):02d}:00 - {int(profile.normal_login_end_hour):02d}:00",
        'activity_hour': f"{activity.timestamp.strftime('%H:%M')}",
        'avg_daily_files': profile.avg_daily_file_access,
        'current_files': activity.file_count,
        'avg_daily_downloads': profile.avg_daily_downloads,
        'current_downloads': activity.download_count
    }
