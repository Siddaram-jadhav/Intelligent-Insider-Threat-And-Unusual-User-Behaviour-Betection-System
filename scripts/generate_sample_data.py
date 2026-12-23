import os
import sys
import random
from pathlib import Path
from datetime import datetime, timezone, timedelta

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.extensions import db
from app.models import (
    User, ActivityLog, UserBehaviourProfile,
    AnomalyResult, RiskAssessment, SecurityAlert, IncidentInvestigation
)
from app.services.activity_monitor import log_activity
from app.services.behaviour_profiling import get_or_create_profile, update_user_baseline
from app.services.anomaly_detection import train_isolation_forest_model
from app.services.alert_service import acknowledge_alert, resolve_alert

SAMPLE_USERS = [
    {
        'username': 'admin',
        'email': 'admin@soc.cybersecurity.org',
        'role': 'admin',
        'department': 'Cyber Security Operations Center',
        'password': 'Admin@12345'
    },
    {
        'username': 'john_dev',
        'email': 'john.developer@organization.com',
        'role': 'user',
        'department': 'Engineering',
        'password': 'User@12345'
    },
    {
        'username': 'emily_hr',
        'email': 'emily.hr@organization.com',
        'role': 'user',
        'department': 'Human Resources',
        'password': 'User@12345'
    },
    {
        'username': 'mark_sales',
        'email': 'mark.sales@organization.com',
        'role': 'user',
        'department': 'Sales & Marketing',
        'password': 'User@12345'
    },
    {
        'username': 'sarah_fin',
        'email': 'sarah.finance@organization.com',
        'role': 'user',
        'department': 'Finance & Accounting',
        'password': 'User@12345'
    },
    {
        'username': 'alex_ops',
        'email': 'alex.ops@organization.com',
        'role': 'user',
        'department': 'IT Operations',
        'password': 'User@12345'
    },
    {
        'username': 'david_intern',
        'email': 'david.intern@organization.com',
        'role': 'user',
        'department': 'Engineering',
        'password': 'User@12345'
    }
]

NORMAL_FILES = [
    'Q4_Sales_Report.csv',
    'Employee_Handbook_2026.txt',
    'Engineering_Architecture_Design.txt',
    'Sprint_Planning_Notes.docx',
    'Customer_Support_Metrics.xlsx',
    'Weekly_Status_Report.pdf',
    'Product_Roadmap_2026.pptx'
]

def generate_sample_data():
    app = create_app()
    with app.app_context():
        print("=================================================================")
        print(" GENERATING REALISTIC BEHAVIORAL DATA & THREAT SCENARIOS")
        print("=================================================================")

        # 1. Initialize Users
        user_objects = {}
        for u_data in SAMPLE_USERS:
            user = User.query.filter_by(username=u_data['username']).first()
            if not user:
                user = User(
                    username=u_data['username'],
                    email=u_data['email'],
                    role=u_data['role'],
                    status='active',
                    department=u_data['department']
                )
                user.set_password(u_data['password'])
                db.session.add(user)
                db.session.commit()
                print(f"[+] Created user: {user.username} ({user.department}) [{user.role}]")
            else:
                print(f"[*] User {user.username} exists.")
            user_objects[u_data['username']] = user

        # 2. Generate 14 Days of Realistic Normal Baseline Activity
        # For each normal user, simulate normal working hour sessions (9 AM to 6 PM)
        print("\n[*] Synthesizing 14-day historical baseline activity logs...")
        now = datetime.now(timezone.utc)
        normal_users = [u for u in user_objects.values() if u.role == 'user']

        random.seed(42)

        for day_offset in range(14, 0, -1):
            day_date = (now - timedelta(days=day_offset)).date()
            weekday = day_date.weekday()

            if weekday >= 5:
                # Weekend: skip most corporate activities
                continue

            for user in normal_users:
                # Login time between 8:45 AM and 9:45 AM
                login_hour = random.randint(8, 9)
                login_minute = random.randint(30, 59) if login_hour == 8 else random.randint(0, 45)
                login_time = datetime(day_date.year, day_date.month, day_date.day, login_hour, login_minute, tzinfo=timezone.utc)

                # 1. Login success
                act_login = ActivityLog(
                    user_id=user.id,
                    activity_type='LOGIN_SUCCESS',
                    timestamp=login_time,
                    resource_name='SOC Portal Session',
                    file_count=0,
                    download_count=0,
                    login_status='SUCCESS',
                    ip_address=f"192.168.1.{10 + user.id}",
                    details=f"Normal morning login session by {user.username}",
                    is_simulated=True
                )
                db.session.add(act_login)

                # 2. File accesses (3 to 8 files throughout working hours)
                num_file_events = random.randint(3, 7)
                for f_idx in range(num_file_events):
                    file_hour = random.randint(10, 16)
                    file_min = random.randint(0, 59)
                    f_time = datetime(day_date.year, day_date.month, day_date.day, file_hour, file_min, tzinfo=timezone.utc)
                    f_name = random.choice(NORMAL_FILES)
                    downloads = 1 if random.random() < 0.3 else 0

                    act_file = ActivityLog(
                        user_id=user.id,
                        activity_type='FILE_DOWNLOAD' if downloads > 0 else 'FILE_ACCESS',
                        timestamp=f_time,
                        resource_name=f_name,
                        file_count=1,
                        download_count=downloads,
                        login_status='SUCCESS',
                        ip_address=f"192.168.1.{10 + user.id}",
                        details=f"Routine file work on {f_name}",
                        is_simulated=True
                    )
                    db.session.add(act_file)

                # 3. Evening Logout
                logout_time = datetime(day_date.year, day_date.month, day_date.day, 17, random.randint(30, 59), tzinfo=timezone.utc)
                act_logout = ActivityLog(
                    user_id=user.id,
                    activity_type='LOGOUT',
                    timestamp=logout_time,
                    resource_name='Session Terminated',
                    file_count=0,
                    download_count=0,
                    login_status='SUCCESS',
                    ip_address=f"192.168.1.{10 + user.id}",
                    details="End of day logout",
                    is_simulated=True
                )
                db.session.add(act_logout)

        db.session.commit()
        print("[+] 14-day historical baseline activities committed.")

        # 3. Recalibrate Baselines & Train Isolation Forest
        print("\n[*] Establishing individual behavioural baselines...")
        for user in normal_users:
            profile = update_user_baseline(user.id)
            print(f"    - {user.username}: Normal Hours [{int(profile.normal_login_start_hour):02d}:00 - {int(profile.normal_login_end_hour):02d}:00], Avg Files: {profile.avg_daily_file_access}/day, Avg Downloads: {profile.avg_daily_downloads}/day")

        print("\n[*] Training Isolation Forest model on realistic baseline logs...")
        all_baseline_logs = ActivityLog.query.all()
        model, scaler = train_isolation_forest_model(logs=all_baseline_logs)
        print("[+] Isolation Forest model serialized to ml/model/isolation_forest.joblib")

        # 4. Inject the 6 Target Threat Scenarios
        print("\n[*] Injecting Specific Threat Scenarios for Project Evaluation...")

        admin_user = user_objects['admin']

        # SCENARIO 1: Normal User Activity
        # User 'john_dev' normal file access at 10:15 AM
        sc1_time = now - timedelta(hours=5)
        res1 = log_activity(
            user_id=user_objects['john_dev'].id,
            activity_type='FILE_ACCESS',
            resource_name='Engineering_Architecture_Design.txt',
            file_count=2,
            download_count=1,
            login_status='SUCCESS',
            ip_address='192.168.1.11',
            details='Scenario 1: Normal authorized developer routine document access',
            is_simulated=True,
            timestamp=sc1_time
        )
        print(f"[+] Scenario 1 (Normal User Activity): Risk={res1['risk']['risk_score']} [{res1['risk']['risk_category']}], ML Anomaly={res1['anomaly']['is_ml_anomaly']}")

        # SCENARIO 2: Unusual Login
        # User 'emily_hr' logging in at 2:30 AM (outside normal 09:00 - 18:00 window)
        sc2_time = now - timedelta(hours=3, minutes=30)
        res2 = log_activity(
            user_id=user_objects['emily_hr'].id,
            activity_type='LOGIN_SUCCESS',
            resource_name='Corporate Portal Gateway',
            file_count=0,
            download_count=0,
            login_status='SUCCESS',
            ip_address='185.220.101.5',
            details='Scenario 2: Off-hours authentication event at midnight (02:30 AM)',
            is_simulated=True,
            timestamp=sc2_time
        )
        print(f"[+] Scenario 2 (Unusual Login Time): Risk={res2['risk']['risk_score']} [{res2['risk']['risk_category']}], ML Anomaly={res2['anomaly']['is_ml_anomaly']}")

        # SCENARIO 3: Excessive File Downloads
        # User 'mark_sales' downloading 120 customer and financial records
        sc3_time = now - timedelta(hours=2, minutes=15)
        res3 = log_activity(
            user_id=user_objects['mark_sales'].id,
            activity_type='FILE_DOWNLOAD',
            resource_name='Bulk_CRM_Export_Q4.zip',
            file_count=120,
            download_count=120,
            login_status='SUCCESS',
            ip_address='192.168.1.13',
            details='Scenario 3: Bulk data exfiltration simulation: 120 files in single download',
            is_simulated=True,
            timestamp=sc3_time
        )
        print(f"[+] Scenario 3 (Excessive File Downloads): Risk={res3['risk']['risk_score']} [{res3['risk']['risk_category']}], Alert={res3['alert'] is not None}")

        # SCENARIO 4: Repeated Failed Login Attempts
        # User 'sarah_fin' experiencing 5 sequential failed logins in 2 minutes
        sc4_time = now - timedelta(hours=1, minutes=45)
        user_objects['sarah_fin'].failed_attempts = 4
        db.session.commit()
        res4 = log_activity(
            user_id=user_objects['sarah_fin'].id,
            activity_type='LOGIN_FAILED',
            resource_name='Financial Ledger Gateway',
            file_count=0,
            download_count=0,
            login_status='FAILED',
            ip_address='198.51.100.44',
            details='Scenario 4: Sequential failed credential attempts (Brute-Force signature)',
            is_simulated=True,
            timestamp=sc4_time
        )
        print(f"[+] Scenario 4 (Repeated Failed Logins): Risk={res4['risk']['risk_score']} [{res4['risk']['risk_category']}], Alert={res4['alert'] is not None}")

        # SCENARIO 5: Unauthorized Access Attempt
        # User 'david_intern' attempting access to restricted executive salary database
        sc5_time = now - timedelta(minutes=55)
        res5 = log_activity(
            user_id=user_objects['david_intern'].id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name='Confidential_Executive_Payroll.xlsx',
            file_count=1,
            download_count=0,
            login_status='BLOCKED',
            ip_address='192.168.1.16',
            details='Scenario 5: Unauthorized permission boundary violation on executive salaries',
            is_simulated=True,
            timestamp=sc5_time
        )
        print(f"[+] Scenario 5 (Unauthorized Access): Risk={res5['risk']['risk_score']} [{res5['risk']['risk_category']}], Alert={res5['alert'] is not None}")

        # SCENARIO 6: Combined Suspicious Behaviour
        # User 'alex_ops': Midnight off-hours login + mass file download of 140 core database configs + unauthorized system dump access
        sc6_time = now - timedelta(minutes=25)
        res6 = log_activity(
            user_id=user_objects['alex_ops'].id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name='Production_Database_Backup.sql',
            file_count=140,
            download_count=140,
            login_status='BLOCKED',
            ip_address='194.26.29.112',
            details='Scenario 6: Critical composite threat - off-hours unauthorized exfiltration attempt of core production DB (140 files)',
            is_simulated=True,
            timestamp=sc6_time
        )
        print(f"[+] Scenario 6 (Combined Threat Behaviour): Risk={res6['risk']['risk_score']} [{res6['risk']['risk_category']}], Alert={res6['alert'] is not None}")

        # 5. Populate Initial Incident Investigation Trails
        print("\n[*] Populating Incident Investigation records...")
        alerts = SecurityAlert.query.all()
        for alert in alerts:
            if alert.risk_category == 'Critical':
                inv = IncidentInvestigation(
                    alert_id=alert.id,
                    user_id=alert.user_id,
                    admin_id=admin_user.id,
                    status='Under Investigation',
                    action_taken='Account Suspended',
                    investigation_notes=f"CRITICAL INCIDENT: Suspect user account temporarily suspended pending SOC lead review. Telemetry indicates unauthorized access attempt combined with abnormal volume."
                )
                db.session.add(inv)
            elif alert.risk_category == 'High':
                inv = IncidentInvestigation(
                    alert_id=alert.id,
                    user_id=alert.user_id,
                    admin_id=admin_user.id,
                    status='Under Investigation',
                    action_taken='User Warned',
                    investigation_notes=f"HIGH SEVERITY ALERT: Anomaly confirmed by Isolation Forest. Reached out to department supervisor for activity justification."
                )
                db.session.add(inv)

        db.session.commit()
        print(f"[+] {len(alerts)} Security Alerts and associated Incident Investigation cases created.")

        print("\n=================================================================")
        print(" SAMPLE DATA GENERATION COMPLETE!")
        print(" Total Users:           7")
        print(f" Total Activities:      {ActivityLog.query.count()}")
        print(f" Total Anomalies:       {AnomalyResult.query.filter_by(is_anomaly=True).count()}")
        print(f" Total Security Alerts: {SecurityAlert.query.count()}")
        print("=================================================================")

if __name__ == '__main__':
    generate_sample_data()
