from app.extensions import db
from app.models import SecurityAlert, IncidentInvestigation

def evaluate_and_generate_alert(activity, risk_result):
    """
    Automatically creates a SecurityAlert if risk assessment meets threshold (Medium, High, or Critical).
    Prevents duplicate alerts for the same activity event.
    """
    risk_score = risk_result['risk_score']
    risk_category = risk_result['risk_category']
    reasons = risk_result['reasons']

    # Generate alert for Medium (>=35), High, and Critical events, or any explicit unauthorized attempt
    should_alert = (risk_score >= 35.0) or (activity.activity_type == 'UNAUTHORIZED_ACCESS_ATTEMPT')

    if not should_alert:
        return None

    # Check for duplicate alert on same activity
    existing = SecurityAlert.query.filter_by(activity_id=activity.id).first()
    if existing:
        return existing

    reason_text = " | ".join(reasons)
    description = f"{activity.activity_type.replace('_', ' ').title()}"
    if activity.resource_name:
        description += f" on '{activity.resource_name}'"
    if activity.download_count > 0:
        description += f" ({activity.download_count} downloads)"

    alert = SecurityAlert(
        activity_id=activity.id,
        user_id=activity.user_id,
        username=activity.user.username,
        activity_description=description,
        detection_reason=reason_text,
        risk_score=risk_score,
        risk_category=risk_category,
        timestamp=activity.timestamp,
        status='Active'
    )
    db.session.add(alert)
    db.session.commit()

    return alert

def acknowledge_alert(alert_id, admin_user, notes="Alert acknowledged by administrator."):
    """Updates alert status to Acknowledged and adds initial investigation trail."""
    alert = SecurityAlert.query.get_or_404(alert_id)
    alert.status = 'Acknowledged'

    inv = IncidentInvestigation.query.filter_by(alert_id=alert.id).first()
    if not inv:
        inv = IncidentInvestigation(
            alert_id=alert.id,
            user_id=alert.user_id,
            admin_id=admin_user.id,
            status='Under Investigation',
            action_taken='Acknowledged',
            investigation_notes=notes
        )
        db.session.add(inv)
    else:
        inv.admin_id = admin_user.id
        inv.investigation_notes += f"\n[{admin_user.username}] {notes}"

    db.session.commit()
    return alert

def resolve_alert(alert_id, admin_user, action_taken="Dismissed as Normal", notes="Investigation resolved."):
    """Marks alert as Resolved and records resolution action and investigation notes."""
    alert = SecurityAlert.query.get_or_404(alert_id)
    alert.status = 'Resolved'

    inv = IncidentInvestigation.query.filter_by(alert_id=alert.id).first()
    if not inv:
        inv = IncidentInvestigation(
            alert_id=alert.id,
            user_id=alert.user_id,
            admin_id=admin_user.id,
            status='Resolved',
            action_taken=action_taken,
            investigation_notes=notes
        )
        db.session.add(inv)
    else:
        inv.admin_id = admin_user.id
        inv.status = 'Resolved'
        inv.action_taken = action_taken
        inv.investigation_notes += f"\n[Resolution by {admin_user.username}] {notes}"

    db.session.commit()
    return alert
