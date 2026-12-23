import sys
import json
import argparse
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.models import ActivityLog, User
from app.services.anomaly_detection import detect_anomaly

def main():
    parser = argparse.ArgumentParser(description="Predict anomaly for an activity log ID")
    parser.add_argument("--activity-id", type=int, help="ActivityLog ID to predict")
    parser.add_argument("--latest-for-user", type=str, help="Username to evaluate latest activity for")
    args = parser.parse_args()

    app = create_app()
    with app.app_context():
        if args.activity_id:
            activity = ActivityLog.query.get(args.activity_id)
            if not activity:
                print(f"[!] Activity ID {args.activity_id} not found.")
                return
        elif args.latest_for_user:
            user = User.query.filter_by(username=args.latest_for_user).first()
            if not user:
                print(f"[!] User {args.latest_for_user} not found.")
                return
            activity = ActivityLog.query.filter_by(user_id=user.id).order_by(ActivityLog.timestamp.desc()).first()
            if not activity:
                print(f"[!] No activities recorded for user {args.latest_for_user}.")
                return
        else:
            # Pick latest activity in the database
            activity = ActivityLog.query.order_by(ActivityLog.timestamp.desc()).first()
            if not activity:
                print("[!] No activity logs found in database.")
                return

        print("=================================================================")
        print(f" ANOMALY PREDICTION FOR ACTIVITY #{activity.id}")
        print(f" User: {activity.user.username} | Type: {activity.activity_type} | Time: {activity.timestamp}")
        print("=================================================================")

        result = detect_anomaly(activity)
        print(f" ML Anomaly:           {result['is_ml_anomaly']}")
        print(f" Anomaly Degree:       {result['anomaly_score'] * 100:.2f}%")
        print(f" Raw Decision Score:   {result['raw_decision_score']:.4f}")
        print(f" Rule Violation:       {result['is_rule_violation']}")
        if result['rules_triggered']:
            print(" Rules Triggered:")
            for r in result['rules_triggered']:
                print(f"   - [{r['severity']}] {r['reason']}")
        print(" Extracted Features:")
        print(json.dumps(result['features'], indent=2))
        print("=================================================================")

if __name__ == '__main__':
    main()
