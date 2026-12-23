from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.models import SecurityAlert, User
from app.utils.helpers import admin_required
from app.services.alert_service import acknowledge_alert, resolve_alert

alerts_bp = Blueprint('alerts', __name__)

@alerts_bp.route('/')
@admin_required
def index():
    page = request.args.get('page', 1, type=int)
    severity = request.args.get('severity', '')
    status_filter = request.args.get('status', '')
    username = request.args.get('username', '').strip()

    query = SecurityAlert.query
    if severity:
        query = query.filter_by(risk_category=severity)
    if status_filter:
        query = query.filter_by(status=status_filter)
    if username:
        query = query.filter(SecurityAlert.username.ilike(f'%{username}%'))

    pagination = query.order_by(SecurityAlert.timestamp.desc()).paginate(page=page, per_page=15, error_out=False)

    counts = {
        'total': SecurityAlert.query.count(),
        'Active': SecurityAlert.query.filter_by(status='Active').count(),
        'Acknowledged': SecurityAlert.query.filter_by(status='Acknowledged').count(),
        'Resolved': SecurityAlert.query.filter_by(status='Resolved').count()
    }

    return render_template(
        'admin/alerts.html',
        alerts=pagination.items,
        pagination=pagination,
        severity=severity,
        status_filter=status_filter,
        username=username,
        counts=counts
    )

@alerts_bp.route('/<int:alert_id>/acknowledge', methods=['POST'])
@admin_required
def acknowledge(alert_id):
    admin_user = User.query.get_or_404(session['user_id'])
    notes = request.form.get('notes', 'Alert acknowledged and queued for SOC investigation.')
    acknowledge_alert(alert_id, admin_user, notes=notes)
    flash(f"Security Alert #{alert_id} has been acknowledged.", "info")
    return redirect(request.referrer or url_for('alerts.index'))

@alerts_bp.route('/<int:alert_id>/resolve', methods=['POST'])
@admin_required
def resolve(alert_id):
    admin_user = User.query.get_or_404(session['user_id'])
    action_taken = request.form.get('action_taken', 'Dismissed as Normal')
    notes = request.form.get('notes', 'Security incident resolved after administrative review.')
    resolve_alert(alert_id, admin_user, action_taken=action_taken, notes=notes)
    flash(f"Security Alert #{alert_id} marked as RESOLVED ({action_taken}).", "success")
    return redirect(request.referrer or url_for('alerts.index'))
