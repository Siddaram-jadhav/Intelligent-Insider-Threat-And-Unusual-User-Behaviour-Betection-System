import json
from app.extensions import db
from app.models import RiskAssessment

def calculate_risk_score(activity, anomaly_detection_result):
    """
    Computes a deterministic, explainable risk score from 0 to 100 based on:
      1. Machine Learning statistical anomaly score (up to 30 pts)
      2. Rule-based triggers (up to 45 pts)
      3. Behavioral baseline deviation (up to 25 pts)
    """
    reasons = []
    base_score = 0.0

    is_ml_anomaly = anomaly_detection_result['is_ml_anomaly']
    ml_anomaly_score = anomaly_detection_result['anomaly_score']
    rules_triggered = anomaly_detection_result['rules_triggered']
    features = anomaly_detection_result['features']
    deviation_meta = anomaly_detection_result['deviation_meta']
    deviation_from_normal = features.get('deviation_from_normal', 0.0)

    # 1. Machine Learning Contribution
    if is_ml_anomaly:
        ml_contribution = min(30.0, ml_anomaly_score * 35.0)
        base_score += ml_contribution
        reasons.append(f"Isolation Forest identified statistical anomaly (ML Anomaly Degree: {ml_anomaly_score:.2f})")
    elif ml_anomaly_score > 0.55:
        ml_contribution = (ml_anomaly_score - 0.5) * 20.0
        base_score += ml_contribution
        reasons.append(f"Slight statistical variance detected by Isolation Forest ({ml_anomaly_score:.2f})")

    # 2. Rule-Based Contribution
    rule_pts_total = 0.0
    for r in rules_triggered:
        rule_pts_total += r['points']
        reasons.append(f"Security Rule Triggered: {r['reason']}")
    base_score += min(55.0, rule_pts_total)

    # 3. Behavioral Baseline Deviation Contribution
    if deviation_from_normal > 0.2:
        dev_pts = min(25.0, deviation_from_normal * 30.0)
        base_score += dev_pts
        hour_info = deviation_meta.get('normal_hours')
        act_hour = deviation_meta.get('activity_hour')
        reasons.append(f"Behavioral baseline deviation ({deviation_from_normal*100:.1f}%): Active at {act_hour} (baseline: {hour_info})")

    # Final bounded risk score (0 to 100)
    final_score = float(max(0.0, min(100.0, round(base_score, 1))))

    # Risk Category mapping
    if final_score <= 25.0:
        category = 'Low'
    elif final_score <= 50.0:
        category = 'Medium'
    elif final_score <= 75.0:
        category = 'High'
    else:
        category = 'Critical'

    if not reasons:
        reasons.append("Activity conforms to normal baseline and expected business hours.")

    # Save or update database
    assessment = RiskAssessment.query.filter_by(activity_id=activity.id).first()
    if not assessment:
        assessment = RiskAssessment(
            activity_id=activity.id,
            user_id=activity.user_id,
            risk_score=final_score,
            risk_category=category,
            score_reasons_json=json.dumps(reasons)
        )
        db.session.add(assessment)
    else:
        assessment.risk_score = final_score
        assessment.risk_category = category
        assessment.score_reasons_json = json.dumps(reasons)
    db.session.commit()

    return {
        'risk_score': final_score,
        'risk_category': category,
        'reasons': reasons,
        'assessment_record': assessment
    }
