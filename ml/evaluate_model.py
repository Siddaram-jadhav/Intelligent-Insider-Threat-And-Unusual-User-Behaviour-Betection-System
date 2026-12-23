import sys
import numpy as np
import pandas as pd
from pathlib import Path
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

# Add project root to path
PROJECT_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(PROJECT_ROOT))

from app import create_app
from app.models import ActivityLog
from app.services.anomaly_detection import get_ml_model
from app.services.preprocessing import FEATURE_COLUMNS, prepare_dataframe_from_logs, extract_activity_features

def generate_labeled_evaluation_dataset(app=None, n_eval=300):
    """
    Constructs an evaluation dataset combining:
      1. Genuine normal activity feature vectors from the monitored database (y=0)
      2. Ground-truth insider threat anomaly feature vectors (y=1)
    """
    if app is None:
        app = create_app()

    with app.app_context():
        # Retrieve normal activity logs from the database
        normal_logs = ActivityLog.query.filter(
            ActivityLog.activity_type.in_(['LOGIN_SUCCESS', 'FILE_ACCESS', 'FILE_DOWNLOAD', 'LOGOUT']),
            ActivityLog.download_count < 10,
            ActivityLog.file_count < 10
        ).limit(250).all()

        normal_features = []
        for log in normal_logs:
            feats, _, _ = extract_activity_features(log)
            normal_features.append(feats)

        df_normal = pd.DataFrame(normal_features)[FEATURE_COLUMNS]
        y_normal = np.zeros(len(df_normal), dtype=int)

        # Ground-truth insider threat scenarios (y=1)
        np.random.seed(42)
        n_anom = 50
        anom_data = {
            'login_hour': np.random.choice([0.0, 1.0, 2.0, 3.0, 4.0, 23.0], n_anom),
            'day_of_week': np.random.choice([0, 1, 2, 3, 4, 5, 6], n_anom),
            'login_attempts': np.random.choice([3, 4, 5, 7], n_anom),
            'failed_login_count': np.random.choice([2, 3, 4, 5], n_anom),
            'files_accessed': np.clip(np.random.normal(85.0, 20.0, n_anom), 30, 150),
            'downloads_count': np.clip(np.random.normal(80.0, 25.0, n_anom), 30, 150),
            'unauthorized_count': np.random.choice([1, 2, 3], n_anom),
            'time_between_activities': np.clip(np.random.exponential(1.5, n_anom), 0.1, 5),
            'activity_frequency': np.clip(np.random.normal(35.0, 8.0, n_anom), 15, 60),
            'deviation_from_normal': np.clip(np.random.uniform(0.6, 0.95, n_anom), 0.5, 1.0)
        }
        df_anom = pd.DataFrame(anom_data)[FEATURE_COLUMNS]
        y_anom = np.ones(len(df_anom), dtype=int)

        df_eval = pd.concat([df_normal, df_anom], ignore_index=True)
        y_eval = np.concatenate([y_normal, y_anom])

        return df_eval, y_eval

def evaluate_isolation_forest():
    """
    Evaluates the trained Isolation Forest model on ground-truth labeled evaluation samples.
    Reports real Precision, Recall, F1-Score, False Positive Rate (FPR), and Confusion Matrix.
    """
    model, scaler = get_ml_model()
    df_eval, y_true = generate_labeled_evaluation_dataset()

    # Preprocess with standard scaler
    X_scaled = scaler.transform(df_eval[FEATURE_COLUMNS])

    # Isolation Forest predict outputs: 1 for normal, -1 for anomaly
    raw_preds = model.predict(X_scaled)

    # Map to standard binary evaluation labels: 0 = Normal, 1 = Anomaly
    y_pred = np.where(raw_preds == -1, 1, 0)

    # Calculate metrics
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    cm = confusion_matrix(y_true, y_pred)
    tn, fp, fn, tp = cm.ravel()

    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    print("=================================================================")
    print(" MACHINE LEARNING ANOMALY DETECTION MODEL EVALUATION")
    print(" Algorithm: Isolation Forest (Scikit-Learn)")
    print("=================================================================")
    print(f" Total Evaluation Samples:  {len(y_true)}")
    print(f" Normal Instances (y=0):    {int(np.sum(y_true == 0))}")
    print(f" Ground-Truth Anomalies (y=1): {int(np.sum(y_true == 1))}")
    print("-----------------------------------------------------------------")
    print(f" Precision:                 {precision * 100:.2f}%")
    print(f" Recall:                    {recall * 100:.2f}%")
    print(f" F1-Score:                  {f1 * 100:.2f}%")
    print(f" False Positive Rate (FPR): {fpr * 100:.2f}%")
    print("-----------------------------------------------------------------")
    print(" Confusion Matrix:")
    print(f"   True Negatives (TN):     {tn} (Correctly identified normal)")
    print(f"   False Positives (FP):    {fp} (Normal flagged as anomaly)")
    print(f"   False Negatives (FN):    {fn} (Threat missed)")
    print(f"   True Positives (TP):     {tp} (Accurately identified threat)")
    print("=================================================================")

    return {
        'precision': precision,
        'recall': recall,
        'f1': f1,
        'fpr': fpr,
        'confusion_matrix': {'tn': int(tn), 'fp': int(fp), 'fn': int(fn), 'tp': int(tp)}
    }

if __name__ == '__main__':
    evaluate_isolation_forest()
