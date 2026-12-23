from flask import Blueprint, render_template, request
from app.models import ActivityLog, User
from app.utils.helpers import admin_required

activities_bp = Blueprint('activities', __name__)

@activities_bp.route('/')
@admin_required
def index():
    page = request.args.get('page', 1, type=int)
    username_filter = request.args.get('username', '').strip()
    activity_type = request.args.get('type', '')
    login_status = request.args.get('status', '')

    query = ActivityLog.query.join(User)

    if username_filter:
        query = query.filter(User.username.ilike(f'%{username_filter}%'))
    if activity_type:
        query = query.filter(ActivityLog.activity_type == activity_type)
    if login_status:
        query = query.filter(ActivityLog.login_status == login_status)

    pagination = query.order_by(ActivityLog.timestamp.desc()).paginate(page=page, per_page=20, error_out=False)

    # Distinct activity types for dropdown filter
    all_types = [r[0] for r in ActivityLog.query.with_entities(ActivityLog.activity_type).distinct()]

    return render_template(
        'admin/activities.html',
        activities=pagination.items,
        pagination=pagination,
        username_filter=username_filter,
        activity_type=activity_type,
        login_status=login_status,
        all_types=all_types
    )

@activities_bp.route('/<int:activity_id>')
@admin_required
def detail(activity_id):
    activity = ActivityLog.query.get_or_404(activity_id)
    return render_template('admin/activity_detail.html', activity=activity)
