import io
import zipfile
from pathlib import Path
from flask import Blueprint, render_template, request, redirect, url_for, flash, session, send_file, Response
from werkzeug.utils import secure_filename
from app.extensions import db
from app.models import User, ActivityLog
from app.utils.helpers import login_required, get_client_ip
from app.services.activity_monitor import log_activity

user_bp = Blueprint('user', __name__)

@user_bp.route('/')
@login_required
def index():
    return redirect(url_for('user.dashboard'))

SAMPLE_FILES_DIR = Path(__file__).resolve().parent.parent / 'static' / 'sample_files'

CORE_FILES_METADATA = [
    {
        'id': 'Employee_Handbook_2026.txt',
        'filename': 'Employee_Handbook_2026.txt',
        'title': 'Corporate Policy & Employee Handbook',
        'category': 'General',
        'classification': 'Internal',
        'restricted': False,
        'is_core': True
    },
    {
        'id': 'Q4_Sales_Report.csv',
        'filename': 'Q4_Sales_Report.csv',
        'title': 'Q4 Global Sales Performance Report',
        'category': 'Sales & Marketing',
        'classification': 'Internal',
        'restricted': False,
        'is_core': True
    },
    {
        'id': 'Engineering_Architecture_Design.txt',
        'filename': 'Engineering_Architecture_Design.txt',
        'title': 'System Architecture & Cloud Infrastructure Specification',
        'category': 'Engineering',
        'classification': 'Internal',
        'restricted': False,
        'is_core': True
    },
    {
        'id': 'Confidential_Executive_Payroll.xlsx',
        'filename': 'Confidential_Executive_Payroll.xlsx',
        'title': 'Executive Compensation & Global Payroll Data',
        'category': 'Human Resources',
        'classification': 'Restricted',
        'restricted': True,
        'is_core': True
    },
    {
        'id': 'Production_Database_Backup.sql',
        'filename': 'Production_Database_Backup.sql',
        'title': 'Core Production Database Full Dump',
        'category': 'Infrastructure',
        'classification': 'Restricted',
        'restricted': True,
        'is_core': True
    },
    {
        'id': 'Merger_Acquisition_Strategy.pdf',
        'filename': 'Merger_Acquisition_Strategy.pdf',
        'title': 'Confidential M&A Strategy & Acquisition Target List',
        'category': 'Executive Board',
        'classification': 'Restricted',
        'restricted': True,
        'is_core': True
    }
]

ALLOWED_EXTENSIONS = {'.txt', '.csv', '.md', '.json', '.log'}

def _format_size(num_bytes):
    if num_bytes < 1024:
        return f"{num_bytes} B"
    return f"{num_bytes / 1024:.1f} KB"

def _get_workspace_files():
    """Return core files (with live sizes) plus any user-created documents in sample_files/."""
    SAMPLE_FILES_DIR.mkdir(parents=True, exist_ok=True)
    files = []
    known_filenames = set()

    for meta in CORE_FILES_METADATA:
        item = dict(meta)
        fpath = SAMPLE_FILES_DIR / item['filename']
        if fpath.exists():
            item['size'] = _format_size(fpath.stat().st_size)
        elif item['id'] == 'Confidential_Executive_Payroll.xlsx':
            item['size'] = '450 KB'
        elif item['id'] == 'Production_Database_Backup.sql':
            item['size'] = '12.4 GB'
        else:
            item['size'] = '8.1 MB'
        files.append(item)
        known_filenames.add(item['filename'])

    for p in sorted(SAMPLE_FILES_DIR.iterdir()):
        if p.is_file() and p.name not in known_filenames:
            files.append({
                'id': p.name,
                'filename': p.name,
                'title': p.stem.replace('_', ' '),
                'category': 'Team Workspace',
                'classification': 'Shared',
                'size': _format_size(p.stat().st_size),
                'restricted': False,
                'is_core': False
            })
    return files

def _find_file(file_id):
    return next((f for f in _get_workspace_files() if f['id'] == file_id or f['filename'] == file_id), None)

@user_bp.route('/dashboard')
@login_required
def dashboard():
    user = db.session.get(User, session['user_id'])
    if not user:
        return redirect(url_for('auth.logout'))

    recent_activities = ActivityLog.query.filter_by(user_id=user.id)\
        .order_by(ActivityLog.timestamp.desc()).limit(10).all()

    total_activities = ActivityLog.query.filter_by(user_id=user.id).count()
    files_accessed = db.session.query(db.func.sum(ActivityLog.file_count))\
        .filter(ActivityLog.user_id == user.id).scalar() or 0
    total_downloads = db.session.query(db.func.sum(ActivityLog.download_count))\
        .filter(ActivityLog.user_id == user.id).scalar() or 0

    return render_template(
        'user/dashboard.html',
        user=user,
        recent_activities=recent_activities,
        total_activities=total_activities,
        files_accessed=files_accessed,
        total_downloads=total_downloads
    )

@user_bp.route('/activities')
@login_required
def activities():
    user = db.session.get(User, session['user_id'])
    activity_type = request.args.get('type', '')
    page = request.args.get('page', 1, type=int)

    query = ActivityLog.query.filter_by(user_id=user.id)
    if activity_type:
        query = query.filter_by(activity_type=activity_type)

    pagination = query.order_by(ActivityLog.timestamp.desc()).paginate(page=page, per_page=15, error_out=False)

    return render_template(
        'user/activities.html',
        user=user,
        activities=pagination.items,
        pagination=pagination,
        activity_type=activity_type
    )

@user_bp.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    user = db.session.get(User, session['user_id'])
    if not user:
        return redirect(url_for('auth.logout'))

    if request.method == 'POST':
        new_email = request.form.get('email', '').strip().lower()
        new_department = request.form.get('department', '').strip()

        if not new_email or '@' not in new_email:
            flash('Please provide a valid email address.', 'danger')
            return render_template('user/profile.html', user=user)

        existing = User.query.filter(User.email == new_email, User.id != user.id).first()
        if existing:
            flash('That email address is already associated with another account.', 'danger')
            return render_template('user/profile.html', user=user)

        changes = []
        if new_email != user.email:
            changes.append(f"email: {user.email} -> {new_email}")
            user.email = new_email
        if new_department and new_department != user.department:
            changes.append(f"department: {user.department} -> {new_department}")
            user.department = new_department
            session['department'] = new_department

        if changes:
            db.session.commit()
            log_activity(
                user_id=user.id,
                activity_type='PROFILE_UPDATE',
                resource_name='Employee Profile',
                login_status='SUCCESS',
                ip_address=get_client_ip(),
                details=f"Updated profile ({', '.join(changes)})"
            )
            flash('Your profile details have been updated.', 'success')
        else:
            flash('No profile changes were made.', 'info')

        return redirect(url_for('user.profile'))

    return render_template('user/profile.html', user=user)

@user_bp.route('/files')
@login_required
def file_repository():
    user = db.session.get(User, session['user_id'])
    return render_template(
        'user/file_repository.html',
        user=user,
        files=_get_workspace_files()
    )

@user_bp.route('/files/access/<path:file_id>')
@login_required
def access_file(file_id):
    user = db.session.get(User, session['user_id'])
    file_info = _find_file(file_id)

    if not file_info:
        flash('Document not found.', 'danger')
        return redirect(url_for('user.file_repository'))

    if file_info['restricted']:
        # Silently log unauthorized access attempt for Admin SOC monitoring
        log_activity(
            user_id=user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name=file_info['filename'],
            file_count=1,
            download_count=0,
            login_status='BLOCKED',
            ip_address=get_client_ip(),
            details=f"Attempted access to restricted resource '{file_info['title']}'",
            is_simulated=False
        )
        flash(f"Access Denied: You do not have permission to open '{file_info['title']}'.", 'danger')
        return redirect(url_for('user.file_repository'))

    file_path = SAMPLE_FILES_DIR / file_info['filename']
    content = file_path.read_text(encoding='utf-8', errors='replace') if file_path.exists() else ''

    log_activity(
        user_id=user.id,
        activity_type='FILE_ACCESS',
        resource_name=file_info['filename'],
        file_count=1,
        download_count=0,
        login_status='SUCCESS',
        ip_address=get_client_ip(),
        details=f"Opened document '{file_info['title']}'",
        is_simulated=False
    )

    return render_template('user/document_view.html', user=user, file=file_info, content=content)

@user_bp.route('/files/edit/<path:file_id>', methods=['POST'])
@login_required
def edit_file(file_id):
    user = db.session.get(User, session['user_id'])
    file_info = _find_file(file_id)

    if not file_info:
        flash('Document not found.', 'danger')
        return redirect(url_for('user.file_repository'))

    if file_info['restricted']:
        log_activity(
            user_id=user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name=file_info['filename'],
            file_count=1,
            download_count=0,
            login_status='BLOCKED',
            ip_address=get_client_ip(),
            details=f"Attempted modification of restricted resource '{file_info['title']}'",
            is_simulated=False
        )
        flash(f"Access Denied: You do not have permission to modify '{file_info['title']}'.", 'danger')
        return redirect(url_for('user.file_repository'))

    new_content = request.form.get('content', '')
    file_path = SAMPLE_FILES_DIR / file_info['filename']
    old_size = file_path.stat().st_size if file_path.exists() else 0

    file_path.write_text(new_content, encoding='utf-8')
    new_size = file_path.stat().st_size

    log_activity(
        user_id=user.id,
        activity_type='FILE_MODIFY',
        resource_name=file_info['filename'],
        file_count=1,
        download_count=0,
        login_status='SUCCESS',
        ip_address=get_client_ip(),
        details=f"Edited '{file_info['filename']}' ({old_size}B -> {new_size}B)",
        is_simulated=False
    )

    flash(f"Changes saved to '{file_info['filename']}'.", 'success')
    return redirect(url_for('user.access_file', file_id=file_info['id']))

@user_bp.route('/files/create', methods=['POST'])
@login_required
def create_file():
    user = db.session.get(User, session['user_id'])
    raw_name = request.form.get('filename', '').strip()
    content = request.form.get('content', '')

    if not raw_name:
        flash('Please provide a document name.', 'danger')
        return redirect(url_for('user.file_repository'))

    safe_name = secure_filename(raw_name)
    if not safe_name:
        flash('Invalid file name.', 'danger')
        return redirect(url_for('user.file_repository'))

    ext = Path(safe_name).suffix.lower()
    if not ext:
        safe_name = f"{safe_name}.txt"
    elif ext not in ALLOWED_EXTENSIONS:
        flash('Allowed document formats: .txt, .csv, .md, .json, .log', 'danger')
        return redirect(url_for('user.file_repository'))

    if _find_file(safe_name):
        flash(f"A document named '{safe_name}' already exists.", 'warning')
        return redirect(url_for('user.file_repository'))

    SAMPLE_FILES_DIR.mkdir(parents=True, exist_ok=True)
    target_path = SAMPLE_FILES_DIR / safe_name
    target_path.write_text(content, encoding='utf-8')

    log_activity(
        user_id=user.id,
        activity_type='FILE_CREATE',
        resource_name=safe_name,
        file_count=1,
        download_count=0,
        login_status='SUCCESS',
        ip_address=get_client_ip(),
        details=f"Created new workspace document '{safe_name}' ({len(content)} chars)",
        is_simulated=False
    )

    flash(f"Document '{safe_name}' created successfully.", 'success')
    return redirect(url_for('user.access_file', file_id=safe_name))

@user_bp.route('/files/delete/<path:file_id>', methods=['POST'])
@login_required
def delete_file(file_id):
    user = db.session.get(User, session['user_id'])
    file_info = _find_file(file_id)

    if not file_info:
        flash('Document not found.', 'danger')
        return redirect(url_for('user.file_repository'))

    if file_info['restricted'] or file_info['is_core']:
        log_activity(
            user_id=user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name=file_info['filename'],
            file_count=1,
            download_count=0,
            login_status='BLOCKED',
            ip_address=get_client_ip(),
            details=f"Attempted deletion of protected corporate file '{file_info['filename']}'",
            is_simulated=False
        )
        flash(f"Permission Denied: Core corporate document '{file_info['filename']}' cannot be deleted.", 'danger')
        return redirect(url_for('user.file_repository'))

    file_path = SAMPLE_FILES_DIR / file_info['filename']
    if file_path.exists():
        file_path.unlink()

    log_activity(
        user_id=user.id,
        activity_type='FILE_DELETE',
        resource_name=file_info['filename'],
        file_count=1,
        download_count=0,
        login_status='SUCCESS',
        ip_address=get_client_ip(),
        details=f"Deleted workspace document '{file_info['filename']}'",
        is_simulated=False
    )

    flash(f"Document '{file_info['filename']}' deleted.", 'info')
    return redirect(url_for('user.file_repository'))

@user_bp.route('/files/download/<path:file_id>')
@login_required
def download_file(file_id):
    user = db.session.get(User, session['user_id'])
    file_info = _find_file(file_id)

    if not file_info:
        flash('Document not found.', 'danger')
        return redirect(url_for('user.file_repository'))

    if file_info['restricted']:
        log_activity(
            user_id=user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name=file_info['filename'],
            file_count=1,
            download_count=1,
            login_status='BLOCKED',
            ip_address=get_client_ip(),
            details=f"Unauthorized download attempt on restricted resource '{file_info['title']}'",
            is_simulated=False
        )
        flash(f"Access Denied: You do not have permission to download '{file_info['title']}'.", 'danger')
        return redirect(url_for('user.file_repository'))

    log_activity(
        user_id=user.id,
        activity_type='FILE_DOWNLOAD',
        resource_name=file_info['filename'],
        file_count=1,
        download_count=1,
        login_status='SUCCESS',
        ip_address=get_client_ip(),
        details=f"Downloaded document '{file_info['filename']}'",
        is_simulated=False
    )

    file_path = SAMPLE_FILES_DIR / file_info['filename']
    if file_path.exists():
        return send_file(file_path, as_attachment=True, download_name=file_info['filename'])
    return Response(
        f"Content of {file_info['filename']}",
        mimetype='text/plain',
        headers={'Content-Disposition': f'attachment;filename={file_info["filename"]}'}
    )

@user_bp.route('/files/download-bulk', methods=['POST'])
@login_required
def download_bulk():
    user = db.session.get(User, session['user_id'])
    selected_ids = request.form.getlist('file_ids')

    if not selected_ids:
        flash('Select at least one document to download.', 'warning')
        return redirect(url_for('user.file_repository'))

    authorized_files = []
    restricted_hits = []
    for fid in selected_ids:
        info = _find_file(fid)
        if not info:
            continue
        if info['restricted']:
            restricted_hits.append(info)
        else:
            authorized_files.append(info)

    if restricted_hits:
        names = ", ".join(r['filename'] for r in restricted_hits)
        log_activity(
            user_id=user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name=names[:250],
            file_count=len(restricted_hits),
            download_count=len(restricted_hits),
            login_status='BLOCKED',
            ip_address=get_client_ip(),
            details=f"Bulk download included restricted resources: {names}",
            is_simulated=False
        )
        flash("Access Denied: Restricted files cannot be included in bulk download.", 'danger')
        return redirect(url_for('user.file_repository'))

    if not authorized_files:
        flash('No valid documents selected.', 'warning')
        return redirect(url_for('user.file_repository'))

    mem_zip = io.BytesIO()
    with zipfile.ZipFile(mem_zip, mode='w', compression=zipfile.ZIP_DEFLATED) as zf:
        for info in authorized_files:
            fpath = SAMPLE_FILES_DIR / info['filename']
            if fpath.exists():
                zf.write(fpath, arcname=info['filename'])

    mem_zip.seek(0)
    names_str = ", ".join(f['filename'] for f in authorized_files)
    log_activity(
        user_id=user.id,
        activity_type='FILE_DOWNLOAD',
        resource_name=f"Workspace_Bundle ({len(authorized_files)} files)",
        file_count=len(authorized_files),
        download_count=len(authorized_files),
        login_status='SUCCESS',
        ip_address=get_client_ip(),
        details=f"Bulk ZIP download of {len(authorized_files)} documents: {names_str}",
        is_simulated=False
    )

    return send_file(
        mem_zip,
        mimetype='application/zip',
        as_attachment=True,
        download_name='workspace_documents.zip'
    )
