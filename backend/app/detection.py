from datetime import timedelta

from sqlalchemy.orm import Session

from .models import Alert, DetectionRule, SecurityEvent, utcnow


def repeated_failed_login_alert(db: Session, event: SecurityEvent) -> Alert | None:
    if event.event_type != "authentication.failed" or not event.user_identity:
        return None

    rule = db.query(DetectionRule).filter(
        DetectionRule.organization_id == event.organization_id,
        DetectionRule.name == "Repeated Failed Login",
        DetectionRule.enabled.is_(True),
    ).first()
    if not rule:
        return None
    try:
        threshold = max(2, min(int(rule.config.get("threshold", 5)), 100))
        window_minutes = max(1, min(int(rule.config.get("window_minutes", 10)), 1440))
    except (TypeError, ValueError):
        return None

    cutoff = event.timestamp - timedelta(minutes=window_minutes)
    related_events = db.query(SecurityEvent).filter(
        SecurityEvent.organization_id == event.organization_id,
        SecurityEvent.user_identity == event.user_identity,
        SecurityEvent.event_type == "authentication.failed",
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.timestamp <= event.timestamp,
    ).order_by(SecurityEvent.timestamp.desc()).limit(threshold).all()
    if len(related_events) < threshold:
        return None

    existing_alert = db.query(Alert.id).filter(
        Alert.organization_id == event.organization_id,
        Alert.rule_id == rule.id,
        Alert.created_at >= utcnow() - timedelta(minutes=window_minutes),
        Alert.evidence["user_identity"].as_string() == event.user_identity,
    ).first()
    if existing_alert:
        return None

    related_events = list(reversed(related_events))
    asset_id = next((related.asset_id for related in reversed(related_events) if related.asset_id), None)
    return Alert(
        organization_id=event.organization_id,
        rule_id=rule.id,
        title="Repeated failed login",
        description=(
            f"Detection rule '{rule.name}' matched {threshold} failed authentication "
            f"events for this identity within {window_minutes} minutes."
        ),
        severity=rule.severity,
        confidence=0.5,
        asset_id=asset_id,
        evidence={
            "reason": f"At least {threshold} authentication.failed events in {window_minutes} minutes.",
            "event_ids": [related.id for related in related_events],
            "user_identity": event.user_identity,
            "threshold": threshold,
            "window_minutes": window_minutes,
            "confidence_note": "Uncalibrated heuristic; not a probability of compromise.",
        },
    )


def privilege_change_alert(db: Session, event: SecurityEvent) -> Alert | None:
    if event.event_type != "privilege.change":
        return None
    rule = db.query(DetectionRule).filter(
        DetectionRule.organization_id == event.organization_id,
        DetectionRule.name == "Privileged Access Change",
        DetectionRule.enabled.is_(True),
    ).first()
    if not rule:
        return None
    return Alert(
        organization_id=event.organization_id,
        rule_id=rule.id,
        title="Privileged access change",
        description=f"Detection rule '{rule.name}' matched a privilege-change event.",
        severity=rule.severity,
        confidence=0.5,
        asset_id=event.asset_id,
        evidence={
            "reason": "The event type is privilege.change.",
            "event_ids": [event.id],
            "user_identity": event.user_identity,
            "confidence_note": "Uncalibrated heuristic; not a probability of compromise.",
        },
    )
