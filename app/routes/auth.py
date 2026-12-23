from datetime import datetime, timezone
from flask import Blueprint, render_template, request, redirect, url_for, flash, session
from app.extensions import db
from app.models import User
from app.utils.helpers import login_required, get_client_ip
from app.services.activity_monitor import log_activity
from app.services.behaviour_profiling import get_or_create_profile

auth_bp = Blueprint('auth', __name__)

@auth_bp.route('/register', methods=['GET', 'POST'])
def register():
    if 'user_id' in session:
        return redirect(url_for('admin.dashboard' if session.get('role') == 'admin' else 'user.dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        email = request.form.get('email', '').strip().lower()
        password = request.form.get('password', '')
        confirm_password = request.form.get('confirm_password', '')
        department = request.form.get('department', 'General').strip()

        # Input validations
        if not username or not email or not password:
            flash('All required fields must be filled.', 'danger')
            return render_template('auth/register.html', username=username, email=email, department=department)

        if len(username) < 3:
            flash('Username must be at least 3 characters long.', 'danger')
            return render_template('auth/register.html', username=username, email=email, department=department)

        if len(password) < 6:
            flash('Password must be at least 6 characters long.', 'danger')
            return render_template('auth/register.html', username=username, email=email, department=department)

        if password != confirm_password:
            flash('Passwords do not match.', 'danger')
            return render_template('auth/register.html', username=username, email=email, department=department)

        if User.query.filter_by(username=username).first():
            flash('Username is already registered.', 'danger')
            return render_template('auth/register.html', username=username, email=email, department=department)

        if User.query.filter_by(email=email).first():
            flash('Email address is already registered.', 'danger')
            return render_template('auth/register.html', username=username, email=email, department=department)

        new_user = User(
            username=username,
            email=email,
            role='user',
            status='active',
            department=department
        )
        new_user.set_password(password)
        db.session.add(new_user)
        db.session.commit()

        # Initialize default baseline profile
        get_or_create_profile(new_user.id)

        # Log registration activity
        log_activity(
            user_id=new_user.id,
            activity_type='USER_REGISTERED',
            resource_name='Authentication Module',
            details=f"User {username} registered account in department {department}",
            ip_address=get_client_ip()
        )

        flash('Registration successful! Please log in with your credentials.', 'success')
        return redirect(url_for('auth.login'))

    return render_template('auth/register.html')

@auth_bp.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('admin.dashboard' if session.get('role') == 'admin' else 'user.dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')
        client_ip = get_client_ip()

        user = User.query.filter_by(username=username).first()

        if not user:
            flash('Invalid username or password.', 'danger')
            return render_template('auth/login.html', username=username)

        if user.status != 'active':
            flash('Your account has been deactivated. Please contact the SOC Security Administrator.', 'danger')
            log_activity(
                user_id=user.id,
                activity_type='LOGIN_FAILED',
                login_status='BLOCKED',
                resource_name='Authentication Portal',
                details='Login attempted on suspended/deactivated account',
                ip_address=client_ip
            )
            return render_template('auth/login.html', username=username)

        # Verify password
        if not user.check_password(password):
            user.failed_attempts += 1
            db.session.commit()

            # Record failed login in activity monitoring system
            log_activity(
                user_id=user.id,
                activity_type='LOGIN_FAILED',
                login_status='FAILED',
                resource_name='Authentication Portal',
                details=f"Failed password attempt ({user.failed_attempts} sequential failures)",
                ip_address=client_ip
            )

            flash('Invalid username or password.', 'danger')
            return render_template('auth/login.html', username=username)

        # Authentication Successful
        user.failed_attempts = 0
        user.last_login = datetime.now(timezone.utc)
        db.session.commit()

        # Session assignment
        session.clear()
        session['user_id'] = user.id
        session['username'] = user.username
        session['role'] = user.role
        session['department'] = user.department

        # Record successful login activity
        log_activity(
            user_id=user.id,
            activity_type='LOGIN_SUCCESS',
            login_status='SUCCESS',
            resource_name='SOC Portal Session',
            details=f"Authorized user session opened for {user.username}",
            ip_address=client_ip
        )

        flash(f'Welcome back, {user.username}!', 'success')
        next_page = request.args.get('next')
        if next_page and not next_page.startswith('/auth'):
            if user.is_admin and '/user' not in next_page:
                return redirect(next_page)
            if (not user.is_admin) and '/admin' not in next_page:
                return redirect(next_page)

        if user.is_admin:
            return redirect(url_for('admin.dashboard'))
        return redirect(url_for('user.dashboard'))

    return render_template('auth/login.html')

@auth_bp.route('/logout')
def logout():
    user_id = session.get('user_id')
    if user_id:
        user = db.session.get(User, user_id)
        if user:
            log_activity(
                user_id=user.id,
                activity_type='LOGOUT',
                resource_name='Session Terminated',
                details=f"User {user.username} logged out voluntarily",
                ip_address=get_client_ip()
            )
    session.clear()
    flash('You have been logged out securely.', 'info')
    return redirect(url_for('auth.login'))

@auth_bp.route('/change-password', methods=['GET', 'POST'])
@login_required
def change_password():
    user = User.query.get_or_404(session['user_id'])

    if request.method == 'POST':
        current_password = request.form.get('current_password', '')
        new_password = request.form.get('new_password', '')
        confirm_password = request.form.get('confirm_password', '')

        if not user.check_password(current_password):
            flash('Current password is incorrect.', 'danger')
            return render_template('auth/change_password.html', user=user)

        if len(new_password) < 6:
            flash('New password must be at least 6 characters long.', 'danger')
            return render_template('auth/change_password.html', user=user)

        if new_password != confirm_password:
            flash('New passwords do not match.', 'danger')
            return render_template('auth/change_password.html', user=user)

        user.set_password(new_password)
        db.session.commit()

        log_activity(
            user_id=user.id,
            activity_type='PASSWORD_CHANGE',
            resource_name='Account Security Settings',
            details=f"User {user.username} updated account password",
            ip_address=get_client_ip()
        )

        flash('Your password has been updated successfully.', 'success')
        return redirect(url_for('user.profile'))

    return render_template('auth/change_password.html', user=user)
