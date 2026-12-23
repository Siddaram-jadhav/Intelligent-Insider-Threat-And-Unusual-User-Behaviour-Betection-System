from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.extensions import db
from app.models import SecurityAlert, IncidentInvestigation, User, ActivityLog, UserBehaviourProfile
from app.utils.helpers import admin_required

investigations_bp = Blueprint('investigations', __name__)

@investigations_bp.route('/')
@admin_required
def index():
    status_filter = request.args.get('status', '')
    page = request.args.get('page', 1, type=int)

    query = IncidentInvestigation.query
    if status_filter:
        query = query.filter_by(status=status_filter)

    pagination = query.order_by(IncidentInvestigation.updated_at.desc()).paginate(page=page, per_page=15, error_out=False)

    return render_template(
        'admin/investigations.html',
        investigations=pagination.items,
        pagination=pagination,
        status_filter=status_filter
    )

@investigations_bp.route('/<int:alert_id>')
@admin_required
def detail(alert_id):
    alert = SecurityAlert.query.get_or_404(alert_id)
    activity = alert.activity
    user = alert.user
    profile = UserBehaviourProfile.query.filter_by(user_id=user.id).first()
    investigations = IncidentInvestigation.query.filter_by(alert_id=alert.id)\
        .order_by(IncidentInvestigation.created_at.asc()).all()

    # User activity timeline surrounding the event
    timeline_activities = ActivityLog.query.filter_by(user_id=user.id)\
        .order_by(ActivityLog.timestamp.desc()).limit(15).all()

    return render_template(
        'admin/investigation_detail.html',
        alert=alert,
        activity=activity,
        target_user=user,
        profile=profile,
        investigations=investigations,
        timeline_activities=timeline_activities
    )

@investigations_bp.route('/<int:alert_id>/add-notes', methods=['POST'])
@admin_required
def add_notes(alert_id):
    alert = SecurityAlert.query.get_or_404(alert_id)
    admin_user = User.query.get_or_404(session['user_id'])
    notes = request.form.get('notes', '').strip()
    status = request.form.get('status', 'Under Investigation')
    action_taken = request.form.get('action_taken', 'None')

    if not notes:
        flash('Investigation notes cannot be empty.', 'danger')
        return redirect(url_for('investigations.detail', alert_id=alert_id))

    inv = IncidentInvestigation(
        alert_id=alert.id,
        user_id=alert.user_id,
        admin_id=admin_user.id,
        status=status,
        action_taken=action_taken,
        investigation_notes=notes
    )
    db.session.add(inv)

    # Update alert status if marked resolved
    if status in ('Resolved', 'False Positive'):
        alert.status = 'Resolved'
    else:
        alert.status = 'Acknowledged'

    db.session.commit()
    flash('Investigation findings and administrative action recorded successfully.', 'success')
    return redirect(url_for('investigations.detail', alert_id=alert_id))
