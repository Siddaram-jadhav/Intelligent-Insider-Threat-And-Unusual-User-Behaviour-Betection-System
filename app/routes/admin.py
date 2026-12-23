import os
from datetime import datetime, timezone, timedelta
from flask import Blueprint, render_template, request, redirect, url_for, flash, jsonify, session, current_app
from sqlalchemy import func, desc
from app.extensions import db
from app.models import (
    User, ActivityLog, UserBehaviourProfile,
    AnomalyResult, RiskAssessment, SecurityAlert, IncidentInvestigation
)
from pathlib import Path
from app.utils.helpers import admin_required, get_lan_ip

def _get_public_url():
    url = current_app.config.get('PUBLIC_URL')
    if url:
        return url
    url_file = Path(current_app.root_path).parent / 'instance' / 'public_url.txt'
    if url_file.exists():
        val = url_file.read_text(encoding='utf-8').strip()
        if val:
            return val
    return None
from app.services.anomaly_detection import train_isolation_forest_model, get_ml_model
from app.services.behaviour_profiling import update_user_baseline
from app.services.notification_service import (
    get_notification_settings,
    save_notification_settings,
    get_recent_notification_logs,
    send_test_notification
)

admin_bp = Blueprint('admin', __name__)

@admin_bp.route('/')
@admin_required
def index():
    return redirect(url_for('admin.dashboard'))

@admin_bp.route('/dashboard')
@admin_required
def dashboard():
    # 1. Top Stat Cards
    total_users = User.query.filter_by(role='user').count()
    total_activities = ActivityLog.query.count()

    # Suspicious vs normal activity counts
    suspicious_count = AnomalyResult.query.filter_by(is_anomaly=True).count()
    normal_count = max(0, total_activities - suspicious_count)

    # High-risk users (highest risk assessment >= 50)
    high_risk_users_count = db.session.query(RiskAssessment.user_id)\
        .filter(RiskAssessment.risk_score >= 50.0).distinct().count()

    critical_alerts_count = SecurityAlert.query.filter_by(risk_category='Critical').count()
    active_alerts_count = SecurityAlert.query.filter_by(status='Active').count()

    # Recent tables
    recent_activities = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).limit(8).all()
    recent_alerts = SecurityAlert.query.order_by(SecurityAlert.timestamp.desc()).limit(6).all()
    latest_anomalies = AnomalyResult.query.filter_by(is_anomaly=True)\
        .order_by(AnomalyResult.detected_at.desc()).limit(6).all()

    # High risk users list
    subq = db.session.query(
        RiskAssessment.user_id,
        func.max(RiskAssessment.risk_score).label('max_score'),
        func.max(RiskAssessment.calculated_at).label('last_calc')
    ).group_by(RiskAssessment.user_id).subquery()

    high_risk_users = db.session.query(User, subq.c.max_score)\
        .join(subq, User.id == subq.c.user_id)\
        .order_by(desc(subq.c.max_score))\
        .limit(5).all()

    lan_ip = get_lan_ip()
    port = os.getenv('FLASK_PORT', '5000')
    share_url = f"http://{lan_ip}:{port}"
    public_url = _get_public_url()

    return render_template(
        'admin/dashboard.html',
        total_users=total_users,
        total_activities=total_activities,
        normal_count=normal_count,
        suspicious_count=suspicious_count,
        high_risk_users_count=high_risk_users_count,
        critical_alerts_count=critical_alerts_count,
        active_alerts_count=active_alerts_count,
        recent_activities=recent_activities,
        recent_alerts=recent_alerts,
        latest_anomalies=latest_anomalies,
        high_risk_users=high_risk_users,
        share_url=share_url,
        public_url=public_url
    )

@admin_bp.route('/users')
@admin_required
def users():
    search = request.args.get('search', '').strip()
    role_filter = request.args.get('role', '')
    status_filter = request.args.get('status', '')

    query = User.query
    if search:
        query = query.filter(
            (User.username.ilike(f'%{search}%')) |
            (User.email.ilike(f'%{search}%')) |
            (User.department.ilike(f'%{search}%'))
        )
    if role_filter:
        query = query.filter_by(role=role_filter)
    if status_filter:
        query = query.filter_by(status=status_filter)

    users_list = query.order_by(User.created_at.desc()).all()

    # Compute latest risk score for each user
    user_data = []
    for u in users_list:
        latest_risk = RiskAssessment.query.filter_by(user_id=u.id)\
            .order_by(RiskAssessment.calculated_at.desc()).first()
        activities_count = ActivityLog.query.filter_by(user_id=u.id).count()
        alerts_count = SecurityAlert.query.filter_by(user_id=u.id).count()

        user_data.append({
            'user': u,
            'risk_score': latest_risk.risk_score if latest_risk else 0.0,
            'risk_category': latest_risk.risk_category if latest_risk else 'Low',
            'activities_count': activities_count,
            'alerts_count': alerts_count
        })

    return render_template('admin/users.html', users=user_data, search=search, role_filter=role_filter, status_filter=status_filter)

@admin_bp.route('/users/<int:user_id>')
@admin_required
def user_detail(user_id):
    target_user = User.query.get_or_404(user_id)
    profile = UserBehaviourProfile.query.filter_by(user_id=target_user.id).first()
    activities = ActivityLog.query.filter_by(user_id=target_user.id)\
        .order_by(ActivityLog.timestamp.desc()).limit(20).all()
    alerts = SecurityAlert.query.filter_by(user_id=target_user.id)\
        .order_by(SecurityAlert.timestamp.desc()).all()
    risk_history = RiskAssessment.query.filter_by(user_id=target_user.id)\
        .order_by(RiskAssessment.calculated_at.desc()).limit(15).all()

    return render_template(
        'admin/user_detail.html',
        target_user=target_user,
        profile=profile,
        activities=activities,
        alerts=alerts,
        risk_history=risk_history
    )

@admin_bp.route('/users/<int:user_id>/toggle-status', methods=['POST'])
@admin_required
def toggle_user_status(user_id):
    target_user = User.query.get_or_404(user_id)
    if target_user.id == session.get('user_id'):
        flash("You cannot deactivate your own administrator account.", "danger")
        return redirect(url_for('admin.users'))

    target_user.status = 'inactive' if target_user.status == 'active' else 'active'
    db.session.commit()
    flash(f"User '{target_user.username}' status updated to {target_user.status.upper()}.", "success")
    return redirect(request.referrer or url_for('admin.users'))

@admin_bp.route('/behaviour')
@admin_required
def behaviour():
    profiles = UserBehaviourProfile.query.join(User).order_by(User.username.asc()).all()
    return render_template('admin/behaviour.html', profiles=profiles)

@admin_bp.route('/behaviour/recalibrate/<int:user_id>', methods=['POST'])
@admin_required
def recalibrate_baseline(user_id):
    target_user = User.query.get_or_404(user_id)
    profile = update_user_baseline(target_user.id)
    flash(f"Behavioral baseline for '{target_user.username}' successfully recalibrated from activity logs.", "success")
    return redirect(url_for('admin.behaviour'))

@admin_bp.route('/anomaly-detection')
@admin_required
def anomaly_detection():
    total_anomalies = AnomalyResult.query.filter_by(is_anomaly=True).count()
    total_evaluated = AnomalyResult.query.count()
    recent_anomalies = AnomalyResult.query.order_by(AnomalyResult.detected_at.desc()).limit(20).all()

    return render_template(
        'admin/anomaly_detection.html',
        total_anomalies=total_anomalies,
        total_evaluated=total_evaluated,
        recent_anomalies=recent_anomalies
    )

@admin_bp.route('/anomaly-detection/retrain', methods=['POST'])
@admin_required
def retrain_model():
    all_logs = ActivityLog.query.all()
    model, scaler = train_isolation_forest_model(logs=all_logs)
    flash(f"Isolation Forest model successfully retrained on {len(all_logs)} recorded activity samples.", "success")
    return redirect(url_for('admin.anomaly_detection'))

@admin_bp.route('/risk-assessment')
@admin_required
def risk_assessment():
    page = request.args.get('page', 1, type=int)
    category_filter = request.args.get('category', '')

    query = RiskAssessment.query
    if category_filter:
        query = query.filter_by(risk_category=category_filter)

    pagination = query.order_by(RiskAssessment.calculated_at.desc()).paginate(page=page, per_page=15, error_out=False)

    # Category totals
    cat_counts = {
        'Low': RiskAssessment.query.filter_by(risk_category='Low').count(),
        'Medium': RiskAssessment.query.filter_by(risk_category='Medium').count(),
        'High': RiskAssessment.query.filter_by(risk_category='High').count(),
        'Critical': RiskAssessment.query.filter_by(risk_category='Critical').count()
    }

    return render_template(
        'admin/risk_assessment.html',
        assessments=pagination.items,
        pagination=pagination,
        cat_counts=cat_counts,
        category_filter=category_filter
    )

@admin_bp.route('/settings')
@admin_required
def settings():
    notif_settings = get_notification_settings()
    notif_logs = get_recent_notification_logs(limit=15)
    return render_template('admin/settings.html', notif_settings=notif_settings, notif_logs=notif_logs)

@admin_bp.route('/settings/notifications', methods=['POST'])
@admin_required
def update_notifications():
    new_cfg = {
        'alarm_enabled': request.form.get('alarm_enabled') == 'on',
        'webhook_url': request.form.get('webhook_url', '').strip(),
        'telegram_bot_token': request.form.get('telegram_bot_token', '').strip(),
        'telegram_chat_id': request.form.get('telegram_chat_id', '').strip(),
        'email_enabled': request.form.get('email_enabled') == 'on',
        'smtp_host': request.form.get('smtp_host', 'smtp.gmail.com').strip(),
        'smtp_port': int(request.form.get('smtp_port') or 587),
        'smtp_user': request.form.get('smtp_user', '').strip(),
        'recipient_email': request.form.get('recipient_email', '').strip(),
    }
    smtp_pwd = request.form.get('smtp_password', '').strip()
    if smtp_pwd:
        new_cfg['smtp_password'] = smtp_pwd

    save_notification_settings(new_cfg)
    flash('Alarm and external message notification settings saved.', 'success')
    return redirect(url_for('admin.settings'))

@admin_bp.route('/settings/test-alarm', methods=['POST'])
@admin_required
def test_alarm():
    admin_name = session.get('username', 'admin')
    send_test_notification(admin_username=admin_name)
    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
        return jsonify({'ok': True, 'message': 'Test alarm and notification message dispatched.'})
    flash('Test alarm triggered and notification message dispatched to configured channels.', 'info')
    return redirect(url_for('admin.settings'))

@admin_bp.route('/api/latest-alert')
@admin_required
def api_latest_alert():
    """Returns latest generated SecurityAlert for real-time Admin alarm polling."""
    latest_alert = SecurityAlert.query.order_by(SecurityAlert.id.desc()).first()

    event = None
    if latest_alert:
        target_act = latest_alert.activity
        event = {
            'alert_id': latest_alert.id,
            'activity_id': latest_alert.activity_id,
            'username': latest_alert.username,
            'activity_description': latest_alert.activity_description,
            'reason': latest_alert.detection_reason,
            'risk_score': round(latest_alert.risk_score, 1),
            'risk_category': latest_alert.risk_category,
            'ip_address': target_act.ip_address if target_act else '-',
            'timestamp': latest_alert.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC') if latest_alert.timestamp else '',
            'investigate_url': url_for('investigations.detail', alert_id=latest_alert.id)
        }

    return jsonify({
        'latest_alert_id': latest_alert.id if latest_alert else 0,
        'event': event
    })

@admin_bp.route('/api/public-url')
@admin_required
def api_public_url():
    return jsonify({'public_url': _get_public_url()})

@admin_bp.route('/api/stats')
@admin_required
def api_stats():
    """
    Returns real-time aggregated data from the MySQL/SQLite database for the 7 Chart.js dashboard charts.
    """
    # 1. Normal vs Suspicious Activities
    total_anomalies = AnomalyResult.query.filter_by(is_anomaly=True).count()
    total_activities = ActivityLog.query.count()
    normal_count = max(0, total_activities - total_anomalies)

    # 2. Daily Activity Trends (last 7 days)
    today = datetime.now(timezone.utc).date()
    daily_labels = []
    daily_normal = []
    daily_suspicious = []

    for i in range(6, -1, -1):
        day = today - timedelta(days=i)
        day_str = day.strftime('%b %d')
        daily_labels.append(day_str)

        start = datetime.combine(day, datetime.min.time(), tzinfo=timezone.utc)
        end = datetime.combine(day, datetime.max.time(), tzinfo=timezone.utc)

        day_total = ActivityLog.query.filter(ActivityLog.timestamp >= start, ActivityLog.timestamp <= end).count()
        day_anom = AnomalyResult.query.join(ActivityLog)\
            .filter(AnomalyResult.is_anomaly == True, ActivityLog.timestamp >= start, ActivityLog.timestamp <= end).count()

        daily_suspicious.append(day_anom)
        daily_normal.append(max(0, day_total - day_anom))

    # 3. Risk Distribution
    risk_dist = {
        'Low (0-25)': RiskAssessment.query.filter_by(risk_category='Low').count(),
        'Medium (26-50)': RiskAssessment.query.filter_by(risk_category='Medium').count(),
        'High (51-75)': RiskAssessment.query.filter_by(risk_category='High').count(),
        'Critical (76-100)': RiskAssessment.query.filter_by(risk_category='Critical').count()
    }

    # 4. Login Activity Analysis (by Hour of Day: 0 to 23)
    hourly_logins = [0] * 24
    logins = ActivityLog.query.filter(ActivityLog.activity_type.in_(['LOGIN_SUCCESS', 'LOGIN_FAILED'])).all()
    for l in logins:
        if l.timestamp:
            hourly_logins[l.timestamp.hour] += 1

    # 5. Suspicious Activity Timeline (recent anomalies with timestamp and score)
    recent_anom = AnomalyResult.query.filter_by(is_anomaly=True)\
        .order_by(AnomalyResult.detected_at.desc()).limit(15).all()
    timeline_labels = [a.detected_at.strftime('%H:%M:%S') for a in reversed(recent_anom)]
    timeline_scores = [round(a.anomaly_score * 100, 1) for a in reversed(recent_anom)]

    # 6. User Risk Comparison (Top 5 users by maximum risk score)
    subq = db.session.query(
        RiskAssessment.user_id,
        func.max(RiskAssessment.risk_score).label('max_score')
    ).group_by(RiskAssessment.user_id).order_by(desc('max_score')).limit(5).all()

    user_risk_names = []
    user_risk_scores = []
    for uid, mscore in subq:
        u = db.session.get(User, uid)
        if u:
            user_risk_names.append(u.username)
            user_risk_scores.append(round(mscore, 1))

    # 7. Activity Type Distribution
    type_counts = db.session.query(
        ActivityLog.activity_type, func.count(ActivityLog.id)
    ).group_by(ActivityLog.activity_type).all()

    type_labels = [tc[0].replace('_', ' ').title() for tc in type_counts]
    type_values = [tc[1] for tc in type_counts]

    return jsonify({
        'normal_vs_suspicious': {
            'labels': ['Normal Activities', 'Suspicious Activities'],
            'data': [normal_count, total_anomalies]
        },
        'daily_trends': {
            'labels': daily_labels,
            'normal': daily_normal,
            'suspicious': daily_suspicious
        },
        'risk_distribution': {
            'labels': list(risk_dist.keys()),
            'data': list(risk_dist.values())
        },
        'hourly_logins': {
            'labels': [f"{h:02d}:00" for h in range(24)],
            'data': hourly_logins
        },
        'timeline': {
            'labels': timeline_labels if timeline_labels else ['No Anomalies'],
            'data': timeline_scores if timeline_scores else [0]
        },
        'user_risk_comparison': {
            'labels': user_risk_names,
            'data': user_risk_scores
        },
        'activity_types': {
            'labels': type_labels,
            'data': type_values
        }
    })
