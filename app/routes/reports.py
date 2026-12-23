import io
import csv
from datetime import datetime, timezone
from flask import Blueprint, render_template, Response, request
from app.models import User, ActivityLog, AnomalyResult, RiskAssessment, SecurityAlert
from app.utils.helpers import admin_required

reports_bp = Blueprint('reports', __name__)

@reports_bp.route('/')
@admin_required
def index():
    total_users = User.query.filter_by(role='user').count()
    total_activities = ActivityLog.query.count()
    normal_activities = ActivityLog.query.join(AnomalyResult, isouter=True)\
        .filter((AnomalyResult.is_anomaly == False) | (AnomalyResult.id == None)).count()
    suspicious_activities = AnomalyResult.query.filter_by(is_anomaly=True).count()
    total_alerts = SecurityAlert.query.count()
    critical_incidents = SecurityAlert.query.filter_by(risk_category='Critical').count()

    risk_stats = {
        'Low': RiskAssessment.query.filter_by(risk_category='Low').count(),
        'Medium': RiskAssessment.query.filter_by(risk_category='Medium').count(),
        'High': RiskAssessment.query.filter_by(risk_category='High').count(),
        'Critical': RiskAssessment.query.filter_by(risk_category='Critical').count()
    }

    # Summary table by user
    users = User.query.filter_by(role='user').all()
    user_summaries = []
    for u in users:
        u_acts = ActivityLog.query.filter_by(user_id=u.id).count()
        u_anoms = AnomalyResult.query.filter_by(user_id=u.id, is_anomaly=True).count()
        u_alerts = SecurityAlert.query.filter_by(user_id=u.id).count()
        latest_risk = RiskAssessment.query.filter_by(user_id=u.id)\
            .order_by(RiskAssessment.calculated_at.desc()).first()

        user_summaries.append({
            'username': u.username,
            'department': u.department,
            'total_activities': u_acts,
            'anomalies': u_anoms,
            'alerts': u_alerts,
            'max_risk_score': latest_risk.risk_score if latest_risk else 0.0,
            'risk_category': latest_risk.risk_category if latest_risk else 'Low'
        })

    return render_template(
        'admin/reports.html',
        total_users=total_users,
        total_activities=total_activities,
        normal_activities=normal_activities,
        suspicious_activities=suspicious_activities,
        total_alerts=total_alerts,
        critical_incidents=critical_incidents,
        risk_stats=risk_stats,
        user_summaries=user_summaries,
        generated_at=datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    )

@reports_bp.route('/export-csv')
@admin_required
def export_csv():
    output = io.StringIO()
    writer = csv.writer(output)

    # Header
    writer.writerow([
        'Activity ID', 'Timestamp', 'User ID', 'Username', 'Department',
        'Activity Type', 'Resource Name', 'Files Accessed', 'Downloads',
        'Login Status', 'IP Address', 'ML Anomaly', 'Anomaly Score',
        'Risk Score', 'Risk Category', 'Reasons'
    ])

    logs = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).all()
    for log in logs:
        anom = log.anomaly_result
        risk = log.risk_assessment
        reasons_str = " | ".join(risk.reasons) if risk and risk.reasons else "Normal"

        writer.writerow([
            log.id,
            log.timestamp.strftime('%Y-%m-%d %H:%M:%S') if log.timestamp else '',
            log.user_id,
            log.user.username if log.user else 'Unknown',
            log.user.department if log.user else 'N/A',
            log.activity_type,
            log.resource_name or '',
            log.file_count,
            log.download_count,
            log.login_status,
            log.ip_address,
            'YES' if anom and anom.is_anomaly else 'NO',
            round(anom.anomaly_score, 4) if anom else 0.0,
            round(risk.risk_score, 1) if risk else 0.0,
            risk.risk_category if risk else 'Low',
            reasons_str
        ])

    csv_data = output.getvalue()
    timestamp_str = datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')
    filename = f"insider_threat_security_report_{timestamp_str}.csv"

    return Response(
        csv_data,
        mimetype='text/csv',
        headers={'Content-Disposition': f'attachment; filename={filename}'}
    )
