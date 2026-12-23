import json
from datetime import datetime, timezone
from werkzeug.security import generate_password_hash, check_password_hash
from app.extensions import db

def utc_now():
    return datetime.now(timezone.utc)

class User(db.Model):
    __tablename__ = 'users'

    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False, index=True)
    email = db.Column(db.String(120), unique=True, nullable=False, index=True)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(20), nullable=False, default='user')  # 'admin' or 'user'
    status = db.Column(db.String(20), nullable=False, default='active')  # 'active' or 'inactive'
    department = db.Column(db.String(80), nullable=True, default='General')
    failed_attempts = db.Column(db.Integer, nullable=False, default=0)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    last_login = db.Column(db.DateTime, nullable=True)

    # Relationships
    activities = db.relationship('ActivityLog', back_populates='user', lazy='dynamic', cascade='all, delete-orphan')
    behaviour_profile = db.relationship('UserBehaviourProfile', back_populates='user', uselist=False, cascade='all, delete-orphan')
    risk_assessments = db.relationship('RiskAssessment', back_populates='user', lazy='dynamic', cascade='all, delete-orphan')
    alerts = db.relationship('SecurityAlert', back_populates='user', lazy='dynamic', cascade='all, delete-orphan')

    def set_password(self, password):
        self.password_hash = generate_password_hash(password)

    def check_password(self, password):
        return check_password_hash(self.password_hash, password)

    @property
    def is_admin(self):
        return self.role == 'admin'

    @property
    def is_active(self):
        return self.status == 'active'

    def to_dict(self):
        return {
            'id': self.id,
            'username': self.username,
            'email': self.email,
            'role': self.role,
            'status': self.status,
            'department': self.department,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None,
            'last_login': self.last_login.strftime('%Y-%m-%d %H:%M:%S') if self.last_login else 'Never'
        }

    def __repr__(self):
        return f"<User {self.username} [{self.role}]>"


class ActivityLog(db.Model):
    __tablename__ = 'activity_logs'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    activity_type = db.Column(db.String(50), nullable=False, index=True)
    # Types: LOGIN_SUCCESS, LOGOUT, LOGIN_FAILED, FILE_ACCESS, FILE_DOWNLOAD, UNAUTHORIZED_ACCESS_ATTEMPT, PASSWORD_CHANGE
    timestamp = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    resource_name = db.Column(db.String(255), nullable=True)
    file_count = db.Column(db.Integer, default=0, nullable=False)
    download_count = db.Column(db.Integer, default=0, nullable=False)
    login_status = db.Column(db.String(20), default='SUCCESS', nullable=False)  # SUCCESS, FAILED, BLOCKED, N/A
    ip_address = db.Column(db.String(45), default='127.0.0.1', nullable=False)
    details = db.Column(db.Text, nullable=True)
    is_simulated = db.Column(db.Boolean, default=False, nullable=False)

    # Relationships
    user = db.relationship('User', back_populates='activities')
    anomaly_result = db.relationship('AnomalyResult', back_populates='activity', uselist=False, cascade='all, delete-orphan')
    risk_assessment = db.relationship('RiskAssessment', back_populates='activity', uselist=False, cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Unknown',
            'activity_type': self.activity_type,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S') if self.timestamp else None,
            'resource_name': self.resource_name or '-',
            'file_count': self.file_count,
            'download_count': self.download_count,
            'login_status': self.login_status,
            'ip_address': self.ip_address,
            'details': self.details,
            'is_simulated': self.is_simulated
        }

    def __repr__(self):
        return f"<ActivityLog {self.id} {self.activity_type} user={self.user_id}>"


class UserBehaviourProfile(db.Model):
    __tablename__ = 'user_behaviour_profiles'

    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), unique=True, nullable=False, index=True)
    normal_login_start_hour = db.Column(db.Float, default=9.0, nullable=False)   # 9 AM
    normal_login_end_hour = db.Column(db.Float, default=18.0, nullable=False)    # 6 PM
    avg_daily_file_access = db.Column(db.Float, default=6.0, nullable=False)
    avg_daily_downloads = db.Column(db.Float, default=2.0, nullable=False)
    normal_working_days = db.Column(db.String(50), default='Mon,Tue,Wed,Thu,Fri', nullable=False)
    avg_failed_logins = db.Column(db.Float, default=0.2, nullable=False)
    total_observed_days = db.Column(db.Integer, default=1, nullable=False)
    total_recorded_activities = db.Column(db.Integer, default=0, nullable=False)
    last_updated = db.Column(db.DateTime, default=utc_now, nullable=False)

    # Relationships
    user = db.relationship('User', back_populates='behaviour_profile')

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Unknown',
            'normal_login_start_hour': self.normal_login_start_hour,
            'normal_login_end_hour': self.normal_login_end_hour,
            'working_hours_label': f"{int(self.normal_login_start_hour):02d}:00 - {int(self.normal_login_end_hour):02d}:00",
            'avg_daily_file_access': round(self.avg_daily_file_access, 1),
            'avg_daily_downloads': round(self.avg_daily_downloads, 1),
            'normal_working_days': self.normal_working_days,
            'avg_failed_logins': round(self.avg_failed_logins, 2),
            'total_observed_days': self.total_observed_days,
            'total_recorded_activities': self.total_recorded_activities,
            'last_updated': self.last_updated.strftime('%Y-%m-%d %H:%M:%S') if self.last_updated else None
        }

    def __repr__(self):
        return f"<UserBehaviourProfile user={self.user_id}>"


class AnomalyResult(db.Model):
    __tablename__ = 'anomaly_results'

    id = db.Column(db.Integer, primary_key=True)
    activity_id = db.Column(db.Integer, db.ForeignKey('activity_logs.id', ondelete='CASCADE'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    is_anomaly = db.Column(db.Boolean, default=False, nullable=False)
    anomaly_score = db.Column(db.Float, default=0.0, nullable=False)  # Normalized anomaly degree
    raw_decision_score = db.Column(db.Float, default=0.0, nullable=False)
    ml_model = db.Column(db.String(50), default='IsolationForest', nullable=False)
    detected_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    features_json = db.Column(db.Text, nullable=True)

    # Relationships
    activity = db.relationship('ActivityLog', back_populates='anomaly_result')
    user = db.relationship('User')

    @property
    def features(self):
        if self.features_json:
            try:
                return json.loads(self.features_json)
            except Exception:
                return {}
        return {}

    def to_dict(self):
        return {
            'id': self.id,
            'activity_id': self.activity_id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Unknown',
            'is_anomaly': self.is_anomaly,
            'anomaly_score': round(self.anomaly_score, 4),
            'ml_model': self.ml_model,
            'detected_at': self.detected_at.strftime('%Y-%m-%d %H:%M:%S') if self.detected_at else None,
            'features': self.features
        }


class RiskAssessment(db.Model):
    __tablename__ = 'risk_assessments'

    id = db.Column(db.Integer, primary_key=True)
    activity_id = db.Column(db.Integer, db.ForeignKey('activity_logs.id', ondelete='CASCADE'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    risk_score = db.Column(db.Float, nullable=False, default=0.0)  # 0 to 100
    risk_category = db.Column(db.String(20), nullable=False, default='Low')  # Low, Medium, High, Critical
    score_reasons_json = db.Column(db.Text, nullable=True)  # List of textual explanation strings
    calculated_at = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)

    # Relationships
    activity = db.relationship('ActivityLog', back_populates='risk_assessment')
    user = db.relationship('User', back_populates='risk_assessments')

    @property
    def reasons(self):
        if self.score_reasons_json:
            try:
                return json.loads(self.score_reasons_json)
            except Exception:
                return [self.score_reasons_json]
        return []

    def to_dict(self):
        return {
            'id': self.id,
            'activity_id': self.activity_id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Unknown',
            'risk_score': round(self.risk_score, 1),
            'risk_category': self.risk_category,
            'reasons': self.reasons,
            'calculated_at': self.calculated_at.strftime('%Y-%m-%d %H:%M:%S') if self.calculated_at else None
        }

    def __repr__(self):
        return f"<RiskAssessment user={self.user_id} score={self.risk_score} [{self.risk_category}]>"


class SecurityAlert(db.Model):
    __tablename__ = 'security_alerts'

    id = db.Column(db.Integer, primary_key=True)
    activity_id = db.Column(db.Integer, db.ForeignKey('activity_logs.id', ondelete='SET NULL'), nullable=True, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    username = db.Column(db.String(80), nullable=False)
    activity_description = db.Column(db.String(255), nullable=False)
    detection_reason = db.Column(db.Text, nullable=False)
    risk_score = db.Column(db.Float, nullable=False)
    risk_category = db.Column(db.String(20), nullable=False)  # Low, Medium, High, Critical
    timestamp = db.Column(db.DateTime, default=utc_now, nullable=False, index=True)
    status = db.Column(db.String(30), default='Active', nullable=False)  # Active, Acknowledged, Resolved

    # Relationships
    activity = db.relationship('ActivityLog')
    user = db.relationship('User', back_populates='alerts')
    investigations = db.relationship('IncidentInvestigation', back_populates='alert', cascade='all, delete-orphan')

    def to_dict(self):
        return {
            'id': self.id,
            'activity_id': self.activity_id,
            'user_id': self.user_id,
            'username': self.username,
            'activity_description': self.activity_description,
            'detection_reason': self.detection_reason,
            'risk_score': round(self.risk_score, 1),
            'risk_category': self.risk_category,
            'timestamp': self.timestamp.strftime('%Y-%m-%d %H:%M:%S') if self.timestamp else None,
            'status': self.status
        }

    def __repr__(self):
        return f"<SecurityAlert {self.id} {self.username} [{self.risk_category}]>"


class IncidentInvestigation(db.Model):
    __tablename__ = 'incident_investigations'

    id = db.Column(db.Integer, primary_key=True)
    alert_id = db.Column(db.Integer, db.ForeignKey('security_alerts.id', ondelete='CASCADE'), nullable=False, index=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'), nullable=False, index=True)
    admin_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='SET NULL'), nullable=True)
    status = db.Column(db.String(40), default='Under Investigation', nullable=False)
    # Under Investigation, Resolved, False Positive, Escalated
    action_taken = db.Column(db.String(80), default='None', nullable=False)
    # None, User Warned, Account Suspended, Permissions Revoked, Dismissed as Normal
    investigation_notes = db.Column(db.Text, nullable=False)
    created_at = db.Column(db.DateTime, default=utc_now, nullable=False)
    updated_at = db.Column(db.DateTime, default=utc_now, onupdate=utc_now, nullable=False)

    # Relationships
    alert = db.relationship('SecurityAlert', back_populates='investigations')
    user = db.relationship('User', foreign_keys=[user_id])
    admin = db.relationship('User', foreign_keys=[admin_id])

    def to_dict(self):
        return {
            'id': self.id,
            'alert_id': self.alert_id,
            'user_id': self.user_id,
            'username': self.user.username if self.user else 'Unknown',
            'admin_id': self.admin_id,
            'admin_name': self.admin.username if self.admin else 'System Admin',
            'status': self.status,
            'action_taken': self.action_taken,
            'investigation_notes': self.investigation_notes,
            'created_at': self.created_at.strftime('%Y-%m-%d %H:%M:%S') if self.created_at else None,
            'updated_at': self.updated_at.strftime('%Y-%m-%d %H:%M:%S') if self.updated_at else None
        }

    def __repr__(self):
        return f"<IncidentInvestigation alert={self.alert_id} status={self.status}>"
