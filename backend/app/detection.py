from collections import defaultdict
from datetime import timedelta
from typing import Iterable

from sqlalchemy.orm import Session

from .models import Alert, DetectionRule, SecurityEvent, Severity


def repeated_failed_login_alert(db: Session, event: SecurityEvent) -> Alert | None:
    if event.event_type != "authentication.failed":
        return None
    cutoff = event.timestamp - timedelta(minutes=10)
    count = db.query(SecurityEvent).filter(
        SecurityEvent.organization_id == event.organization_id,
        SecurityEvent.user_identity == event.user_identity,
        SecurityEvent.event_type == "authentication.failed",
        SecurityEvent.timestamp >= cutoff,
        SecurityEvent.timestamp <= event.timestamp,
    ).count()
    if count < 5:
        return None
    rule = db.query(DetectionRule).filter(
        DetectionRule.name == "Repeated Failed Login",
        DetectionRule.enabled.is_(True),
    ).first()
    return Alert(
        organization_id=event.organization_id,
        rule_id=rule.id if rule else None,
        title="Repeated failed login",
        description=f"{count} failed authentication events occurred within 10 minutes.",
        severity=Severity.high,
        confidence=min(0.99, 0.70 + count * 0.04),
        asset_id=event.asset_id,
        evidence={"event_ids": [str(event.id)], "failed_count": count, "window_minutes": 10},
    )


def privilege_change_alert(db: Session, event: SecurityEvent) -> Alert | None:
    if event.event_type != "privilege.change":
        return None
    return Alert(
        organization_id=event.organization_id,
        title="Privileged access change",
        description="A privileged role or permission changed.",
        severity=Severity.high,
        confidence=0.90,
        asset_id=event.asset_id,
        evidence={"event_ids": [str(event.id)], "payload": event.payload},
    )
