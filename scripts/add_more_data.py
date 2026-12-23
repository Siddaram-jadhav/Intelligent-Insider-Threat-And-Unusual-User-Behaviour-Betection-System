import sys
from pathlib import Path
from datetime import datetime, timezone, timedelta

PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.extensions import db
from app.models import User, ActivityLog, AnomalyResult, RiskAssessment, SecurityAlert, IncidentInvestigation
from app.services.activity_monitor import log_activity
from app.services.behaviour_profiling import get_or_create_profile, update_user_baseline
from app.services.alert_service import acknowledge_alert, resolve_alert

NEW_USERS = [
    ('priya_eng', 'priya.eng@organization.com', 'Engineering', 'User@12345'),
    ('rohan_fin', 'rohan.fin@organization.com', 'Finance & Accounting', 'User@12345'),
    ('ananya_hr', 'ananya.hr@organization.com', 'Human Resources', 'User@12345'),
]

def add_more_data():
    app = create_app()
    with app.app_context():
        # 1. Add 3 additional employee accounts if missing
        users_map = {u.username: u for u in User.query.all()}
        for username, email, dept, pwd in NEW_USERS:
            if username not in users_map:
                u = User(
                    username=username,
                    email=email,
                    role='user',
                    status='active',
                    department=dept
                )
                u.set_password(pwd)
                db.session.add(u)
                db.session.commit()
                get_or_create_profile(u.id)
                users_map[username] = u
                print(f"[+] Added user: {username} ({dept})")

        now = datetime.now(timezone.utc)

        def dt(days_ago, hour, minute):
            d = (now - timedelta(days=days_ago)).date()
            return datetime(d.year, d.month, d.day, hour, minute, tzinfo=timezone.utc)

        # 2. Define 20 diverse realistic activities over the past 6 days & today
        events = [
            # --- 10 Normal Routine Activities ---
            ('priya_eng', 'LOGIN_SUCCESS', 'Corporate Workspace Portal', 0, 0, 'SUCCESS', '192.168.1.21',
             'Morning sign in from engineering workstation', dt(4, 9, 15)),
            ('priya_eng', 'FILE_ACCESS', 'Engineering_Architecture_Design.txt', 2, 0, 'SUCCESS', '192.168.1.21',
             'Reviewed system architecture specifications', dt(4, 10, 40)),
            ('priya_eng', 'FILE_MODIFY', 'Engineering_Architecture_Design.txt', 1, 0, 'SUCCESS', '192.168.1.21',
             'Updated API gateway notes (1420B -> 1680B)', dt(3, 14, 20)),
            ('rohan_fin', 'LOGIN_SUCCESS', 'Corporate Workspace Portal', 0, 0, 'SUCCESS', '192.168.1.22',
             'Regular morning login', dt(3, 9, 30)),
            ('rohan_fin', 'FILE_DOWNLOAD', 'Q4_Sales_Report.csv', 1, 1, 'SUCCESS', '192.168.1.22',
             'Downloaded quarterly revenue sheet', dt(3, 11, 10)),
            ('ananya_hr', 'LOGIN_SUCCESS', 'Corporate Workspace Portal', 0, 0, 'SUCCESS', '192.168.1.23',
             'Regular office sign in', dt(2, 9, 5)),
            ('ananya_hr', 'FILE_CREATE', 'Onboarding_Checklist_2026.txt', 1, 0, 'SUCCESS', '192.168.1.23',
             'Created HR onboarding checklist document', dt(2, 11, 45)),
            ('john_dev', 'FILE_MODIFY', 'Sprint_Notes_Dec.md', 2, 0, 'SUCCESS', '192.168.1.11',
             'Updated sprint backlog items', dt(1, 15, 10)),
            ('emily_hr', 'FILE_ACCESS', 'Employee_Handbook_2026.txt', 2, 1, 'SUCCESS', '192.168.1.12',
             'Reviewed corporate handbook policy', dt(1, 11, 25)),
            ('sarah_fin', 'FILE_DOWNLOAD', 'Q4_Sales_Report.csv', 1, 2, 'SUCCESS', '192.168.1.14',
             'Routine financial reconciliation download', dt(0, 10, 20)),

            # --- 4 Medium-Risk Activities ---
            ('rohan_fin', 'LOGIN_SUCCESS', 'Corporate Workspace Portal', 0, 0, 'SUCCESS', '103.42.88.19',
             'Late-night portal login outside normal 09:00-18:00 hours', dt(2, 23, 35)),
            ('mark_sales', 'FILE_DOWNLOAD', 'Regional_Client_Leads.zip', 18, 18, 'SUCCESS', '192.168.1.13',
             'Elevated batch download of 18 sales spreadsheets', dt(2, 19, 45)),
            ('ananya_hr', 'FILE_DOWNLOAD', 'HR_Policy_Archive.zip', 16, 16, 'SUCCESS', '192.168.1.23',
             'Bulk download of 16 HR policy documents', dt(1, 20, 15)),
            ('emily_hr', 'LOGIN_SUCCESS', 'Corporate Workspace Portal', 0, 0, 'SUCCESS', '172.16.40.88',
             'Early pre-dawn session login at 04:10 UTC', dt(0, 4, 10)),

            # --- 4 High-Risk Activities ---
            ('mark_sales', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Merger_Acquisition_Strategy.pdf', 1, 0, 'BLOCKED', '192.168.1.13',
             'Attempted unauthorized access to executive M&A strategy document', dt(1, 16, 40)),
            ('priya_eng', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Confidential_Executive_Payroll.xlsx', 1, 1, 'BLOCKED', '192.168.1.21',
             'Blocked download attempt on restricted executive payroll spreadsheet', dt(1, 22, 10)),
            ('rohan_fin', 'FILE_DOWNLOAD', 'Ledger_Exports_Full.zip', 35, 35, 'SUCCESS', '103.42.88.19',
             'Off-hours download of 35 financial ledger files at 01:30 AM', dt(0, 1, 30)),
            ('david_intern', 'LOGIN_FAILED', 'Authentication Portal', 0, 0, 'FAILED', '185.220.101.74',
             'Repeated failed login attempts from external IP', dt(0, 2, 15)),

            # --- 2 Critical-Risk Incidents ---
            ('david_intern', 'UNAUTHORIZED_ACCESS_ATTEMPT', 'Production_Database_Backup.sql', 110, 110, 'BLOCKED', '185.220.101.74',
             'Critical off-hours unauthorized exfiltration attempt on production DB dump (110 files)', dt(0, 2, 22)),
            ('mark_sales', 'FILE_DOWNLOAD', 'Global_Customer_CRM_Dump.zip', 150, 150, 'SUCCESS', '198.51.100.77',
             'Critical mass data download of 150 customer files at 02:50 AM', dt(0, 2, 50)),
        ]

        # Set failed_attempts for david_intern before brute-force event
        if 'david_intern' in users_map:
            users_map['david_intern'].failed_attempts = 4
            db.session.commit()

        print(f"[*] Inserting {len(events)} new activities through the ML + Risk + Alert pipeline...")
        created_alerts = []
        for idx, (uname, act_type, res_name, fcount, dcount, status, ip, details, ts) in enumerate(events, 1):
            user = users_map[uname]
            res = log_activity(
                user_id=user.id,
                activity_type=act_type,
                resource_name=res_name,
                file_count=fcount,
                download_count=dcount,
                login_status=status,
                ip_address=ip,
                details=details,
                is_simulated=True,
                timestamp=ts
            )
            risk = res['risk']
            alert = res['alert']
            if alert:
                created_alerts.append(alert)
            print(f"  [{idx:02d}/20] {uname:12s} | {act_type:27s} | Risk={risk['risk_score']:5.1f} [{risk['risk_category']:8s}] | Alert={'YES' if alert else 'NO'}")

        # Recalibrate profiles for new users
        for uname, _, _, _ in NEW_USERS:
            update_user_baseline(users_map[uname].id)

        # Add investigation records for a couple of the newly created alerts
        admin_user = users_map.get('admin')
        if admin_user and created_alerts:
            if len(created_alerts) >= 1:
                acknowledge_alert(
                    created_alerts[0].id,
                    admin_user,
                    notes="Escalated to department lead; reviewing remote access justification."
                )
            if len(created_alerts) >= 2:
                resolve_alert(
                    created_alerts[1].id,
                    admin_user,
                    action_taken='User Warned',
                    notes="Confirmed unauthorized file click; formal policy reminder issued to employee."
                )

        print("\n[+] Database Summary After Update:")
        print(f"    Total Users:           {User.query.count()}")
        print(f"    Total Activities:      {ActivityLog.query.count()}")
        print(f"    Total Anomalies:       {AnomalyResult.query.filter_by(is_anomaly=True).count()}")
        print(f"    Total Risk Records:    {RiskAssessment.query.count()}")
        print(f"    Total Security Alerts: {SecurityAlert.query.count()}")
        print(f"    Total Investigations:  {IncidentInvestigation.query.count()}")

if __name__ == '__main__':
    add_more_data()
