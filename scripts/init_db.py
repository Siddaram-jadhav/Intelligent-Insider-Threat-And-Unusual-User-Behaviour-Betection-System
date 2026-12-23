import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.extensions import db
from app.models import (
    User, ActivityLog, UserBehaviourProfile,
    AnomalyResult, RiskAssessment, SecurityAlert, IncidentInvestigation
)

def init_database():
    app = create_app()
    with app.app_context():
        print(f"[*] Initializing database schema on: {app.config['SQLALCHEMY_DATABASE_URI']}")
        db.create_all()
        print("[+] All database tables verified and created successfully:")
        print("    - users")
        print("    - activity_logs")
        print("    - user_behaviour_profiles")
        print("    - anomaly_results")
        print("    - risk_assessments")
        print("    - security_alerts")
        print("    - incident_investigations")

        # Create default administrator if none exists
        admin = User.query.filter_by(username='admin').first()
        if not admin:
            admin = User(
                username='admin',
                email='admin@soc.cybersecurity.org',
                role='admin',
                status='active',
                department='Cyber Security Operations Center'
            )
            admin.set_password('Admin@12345')
            db.session.add(admin)
            db.session.commit()
            print("[+] Default administrator account initialized:")
            print("    Username: admin")
            print("    Password: Admin@12345")
            print("    Role: admin")
        else:
            print("[*] Administrator account 'admin' already present.")

if __name__ == '__main__':
    init_database()
