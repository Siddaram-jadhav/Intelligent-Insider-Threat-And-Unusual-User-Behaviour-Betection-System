import unittest
from datetime import datetime, timezone, timedelta
from app import create_app
from app.extensions import db
from app.models import (
    User, ActivityLog, UserBehaviourProfile,
    AnomalyResult, RiskAssessment, SecurityAlert, IncidentInvestigation
)
from app.services.activity_monitor import log_activity
from app.services.behaviour_profiling import get_or_create_profile, update_user_baseline
from app.services.anomaly_detection import train_isolation_forest_model, get_ml_model
from app.services.risk_scoring import calculate_risk_score

class SystemTestSuite(unittest.TestCase):
    def setUp(self):
        """Set up in-memory testing environment."""
        self.app = create_app('testing')
        self.app_context = self.app.app_context()
        self.app_context.push()
        db.create_all()

        # Create test admin
        self.admin = User(
            username='admin_test',
            email='admin@test.org',
            role='admin',
            status='active',
            department='SOC'
        )
        self.admin.set_password('AdminTest@123')
        db.session.add(self.admin)

        # Create test normal user
        self.user = User(
            username='user_test',
            email='user@test.org',
            role='user',
            status='active',
            department='Engineering'
        )
        self.user.set_password('UserTest@123')
        db.session.add(self.user)
        db.session.commit()

        # Initialize profile
        self.profile = get_or_create_profile(self.user.id)
        # Train baseline model
        train_isolation_forest_model()

    def tearDown(self):
        db.session.remove()
        db.drop_all()
        self.app_context.pop()

    def test_authentication_and_password_hashing(self):
        """Verify Werkzeug password hashing and authentication checks."""
        self.assertTrue(self.user.check_password('UserTest@123'))
        self.assertFalse(self.user.check_password('WrongPassword'))
        self.assertTrue(self.admin.is_admin)
        self.assertFalse(self.user.is_admin)

    def test_role_based_route_protection(self):
        """Verify that normal users cannot access administrative endpoints."""
        client = self.app.test_client()

        # 1. Unauthenticated access to admin dashboard should redirect to login
        res = client.get('/admin/dashboard')
        self.assertEqual(res.status_code, 302)
        self.assertIn('/auth/login', res.headers['Location'])

        # 2. Login as normal user
        with client.session_transaction() as sess:
            sess['user_id'] = self.user.id
            sess['username'] = self.user.username
            sess['role'] = 'user'

        # Normal user attempting to access admin dashboard should return 403 Forbidden
        res_admin = client.get('/admin/dashboard')
        self.assertEqual(res_admin.status_code, 403)

        # Normal user accessing personal dashboard should return 200 OK
        res_user = client.get('/user/dashboard')
        self.assertEqual(res_user.status_code, 200)

    def test_scenario_1_normal_user_activity(self):
        """Scenario 1: Normal working hours file access should produce Low risk."""
        normal_time = datetime.now(timezone.utc).replace(hour=11, minute=0)
        res = log_activity(
            user_id=self.user.id,
            activity_type='FILE_ACCESS',
            resource_name='Engineering_Architecture_Design.txt',
            file_count=2,
            download_count=0,
            login_status='SUCCESS',
            timestamp=normal_time
        )
        self.assertEqual(res['risk']['risk_category'], 'Low')
        self.assertLessEqual(res['risk']['risk_score'], 25.0)

    def test_scenario_3_excessive_downloads(self):
        """Scenario 3: Massive file download should trigger high risk & alert."""
        res = log_activity(
            user_id=self.user.id,
            activity_type='FILE_DOWNLOAD',
            resource_name='Batch_Archive.zip',
            file_count=100,
            download_count=100,
            login_status='SUCCESS'
        )
        self.assertGreaterEqual(res['risk']['risk_score'], 50.0)
        self.assertIn(res['risk']['risk_category'], ['High', 'Critical'])
        self.assertIsNotNone(res['alert'])

    def test_scenario_4_repeated_failed_logins(self):
        """Scenario 4: Sequential failed logins should trigger rule check and alert."""
        self.user.failed_attempts = 4
        db.session.commit()
        res = log_activity(
            user_id=self.user.id,
            activity_type='LOGIN_FAILED',
            login_status='FAILED',
            resource_name='Authentication Portal'
        )
        self.assertGreaterEqual(res['risk']['risk_score'], 30.0)
        self.assertTrue(any('failed authentication' in r.lower() or 'brute' in r.lower() for r in res['risk']['reasons']))

    def test_scenario_5_unauthorized_access(self):
        """Scenario 5: Unauthorized access attempt should immediately trigger an alert."""
        res = log_activity(
            user_id=self.user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            login_status='BLOCKED',
            resource_name='Confidential_Executive_Payroll.xlsx'
        )
        self.assertIsNotNone(res['alert'])
        self.assertEqual(res['alert'].activity_id, res['activity'].id)

    def test_scenario_6_combined_threat(self):
        """Scenario 6: Midnight login + 140 downloads + unauthorized access should yield Critical risk."""
        midnight_time = datetime.now(timezone.utc).replace(hour=2, minute=15)
        res = log_activity(
            user_id=self.user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            resource_name='Production_Database_Backup.sql',
            file_count=140,
            download_count=140,
            login_status='BLOCKED',
            timestamp=midnight_time
        )
        self.assertEqual(res['risk']['risk_category'], 'Critical')
        self.assertGreaterEqual(res['risk']['risk_score'], 76.0)
        self.assertIsNotNone(res['alert'])

    def test_user_workspace_isolation_and_document_changes(self):
        """Normal users can work/edit files without seeing threat info; admin monitors silently."""
        client = self.app.test_client()

        # Login page should not expose admin credentials
        login_page = client.get('/auth/login')
        self.assertEqual(login_page.status_code, 200)
        self.assertNotIn(b'Admin@12345', login_page.data)

        with client.session_transaction() as sess:
            sess['user_id'] = self.user.id
            sess['username'] = self.user.username
            sess['role'] = 'user'
            sess['department'] = self.user.department

        # All admin/threat routes must return 403 for normal user
        for route in ['/admin/dashboard', '/alerts/', '/investigations/', '/reports/', '/activities/']:
            self.assertEqual(client.get(route).status_code, 403)

        # Normal user dashboard & files do not expose Isolation Forest or threat simulation UI
        files_page = client.get('/user/files')
        self.assertEqual(files_page.status_code, 200)
        self.assertNotIn(b'Isolation Forest', files_page.data)
        self.assertNotIn(b'Threat Scenario Simulation', files_page.data)

        # Create, edit, and delete a custom document
        res_create = client.post('/user/files/create', data={
            'filename': 'test_work_notes.txt',
            'content': 'Initial draft'
        }, follow_redirects=True)
        self.assertEqual(res_create.status_code, 200)
        self.assertIn(b'Initial draft', res_create.data)

        res_edit = client.post('/user/files/edit/test_work_notes.txt', data={
            'content': 'Updated project notes'
        }, follow_redirects=True)
        self.assertEqual(res_edit.status_code, 200)
        self.assertIn(b'Updated project notes', res_edit.data)

        res_delete = client.post('/user/files/delete/test_work_notes.txt', follow_redirects=True)
        self.assertEqual(res_delete.status_code, 200)

        # Restricted file access shows simple Access Denied to user, but silently creates SecurityAlert for admin
        res_restricted = client.get('/user/files/access/Confidential_Executive_Payroll.xlsx', follow_redirects=True)
        self.assertEqual(res_restricted.status_code, 200)
        self.assertIn(b'Access Denied', res_restricted.data)
        self.assertNotIn(b'SOC Administrator', res_restricted.data)
        self.assertGreaterEqual(SecurityAlert.query.filter_by(user_id=self.user.id).count(), 1)

        # Profile update logs PROFILE_UPDATE
        res_prof = client.post('/user/profile', data={
            'email': 'updated_user@test.org',
            'department': 'IT Operations'
        }, follow_redirects=True)
        self.assertEqual(res_prof.status_code, 200)
        self.assertIsNotNone(ActivityLog.query.filter_by(user_id=self.user.id, activity_type='PROFILE_UPDATE').first())

        # Normal user UI must not include admin alarm script or latest-alert endpoint
        self.assertNotIn(b'admin_alarm.js', files_page.data)
        self.assertEqual(client.get('/admin/api/latest-alert').status_code, 403)

    def test_admin_alarm_and_notification_endpoints(self):
        """Admin receives latest-alert JSON and alarm UI; settings endpoints work."""
        client = self.app.test_client()
        # Generate an anomaly alert
        log_activity(
            user_id=self.user.id,
            activity_type='UNAUTHORIZED_ACCESS_ATTEMPT',
            login_status='BLOCKED',
            resource_name='Confidential_Executive_Payroll.xlsx'
        )

        with client.session_transaction() as sess:
            sess['user_id'] = self.admin.id
            sess['username'] = self.admin.username
            sess['role'] = 'admin'

        dash = client.get('/admin/dashboard')
        self.assertEqual(dash.status_code, 200)
        self.assertIn(b'admin_alarm.js', dash.data)
        self.assertIn(b'adminAlarmToggle', dash.data)

        latest = client.get('/admin/api/latest-alert')
        self.assertEqual(latest.status_code, 200)
        payload = latest.get_json()
        self.assertGreater(payload['latest_alert_id'], 0)
        self.assertIsNotNone(payload['event'])
        self.assertEqual(payload['event']['username'], self.user.username)

        # Normal non-restricted file access must NOT create a SecurityAlert
        prev_alert_id = payload['latest_alert_id']
        log_activity(
            user_id=self.user.id,
            activity_type='FILE_ACCESS',
            resource_name='Q4_Sales_Report.csv',
            file_count=1,
            download_count=0,
            login_status='SUCCESS',
            timestamp=datetime.now(timezone.utc).replace(hour=11, minute=30)
        )
        latest_after_normal = client.get('/admin/api/latest-alert').get_json()
        self.assertEqual(latest_after_normal['latest_alert_id'], prev_alert_id)

        settings_page = client.get('/admin/settings')
        self.assertEqual(settings_page.status_code, 200)
        self.assertIn(b'Test Alarm', settings_page.data)

    def test_pwa_mobile_app_endpoints_and_shell(self):
        """Verify PWA mobile app is enabled ONLY for Admin, not for Employees or login page."""
        client = self.app.test_client()

        man = client.get('/manifest.json')
        self.assertEqual(man.status_code, 200)
        self.assertIn(b'"display": "standalone"', man.data)
        self.assertIn(b'"start_url": "/admin/dashboard"', man.data)

        sw = client.get('/sw.js')
        self.assertEqual(sw.status_code, 200)
        self.assertEqual(sw.headers.get('Service-Worker-Allowed'), '/')

        off = client.get('/offline')
        self.assertEqual(off.status_code, 200)

        # Public login page must NOT expose PWA install or manifest
        login_page = client.get('/auth/login')
        self.assertNotIn(b'/manifest.json', login_page.data)
        self.assertNotIn(b'/sw.js', login_page.data)
        self.assertNotIn(b'pwa-install-trigger', login_page.data)

        # Employee session must NOT expose mobile app shell or install button
        with client.session_transaction() as sess:
            sess['user_id'] = self.user.id
            sess['username'] = self.user.username
            sess['role'] = 'user'
        user_dash = client.get('/user/dashboard')
        self.assertEqual(user_dash.status_code, 200)
        self.assertNotIn(b'mobile-bottom-nav', user_dash.data)
        self.assertNotIn(b'/manifest.json', user_dash.data)
        self.assertNotIn(b'pwa-install-trigger', user_dash.data)

        # Admin session MUST include mobile app shell, manifest, service worker, and install button
        with client.session_transaction() as sess:
            sess['user_id'] = self.admin.id
            sess['username'] = self.admin.username
            sess['role'] = 'admin'
        admin_dash = client.get('/admin/dashboard')
        self.assertEqual(admin_dash.status_code, 200)
        self.assertIn(b'mobile-bottom-nav', admin_dash.data)
        self.assertIn(b'/manifest.json', admin_dash.data)
        self.assertIn(b'/sw.js', admin_dash.data)
        self.assertIn(b'pwa-install-trigger', admin_dash.data)

if __name__ == '__main__':
    unittest.main()
