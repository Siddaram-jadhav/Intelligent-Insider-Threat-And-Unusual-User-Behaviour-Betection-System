import sys
from pathlib import Path

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.models import ActivityLog
from app.services.anomaly_detection import train_isolation_forest_model

def main():
    print("=================================================================")
    print(" ISOLATION FOREST ANOMALY DETECTION MODEL RETRAINING")
    print("=================================================================")
    app = create_app()
    with app.app_context():
        logs = ActivityLog.query.all()
        print(f"[*] Found {len(logs)} activity log records in database.")
        model, scaler = train_isolation_forest_model(logs=logs)
        print("[+] Model retraining completed successfully.")
        print(f"    - Serialized model: {PROJECT_ROOT / 'ml' / 'model' / 'isolation_forest.joblib'}")
        print(f"    - Serialized scaler: {PROJECT_ROOT / 'ml' / 'model' / 'scaler.joblib'}")

if __name__ == '__main__':
    main()
