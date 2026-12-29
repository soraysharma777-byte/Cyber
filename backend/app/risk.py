from dataclasses import dataclass
from datetime import datetime, timezone

from .models import Incident, Severity


SEVERITY_POINTS = {
    Severity.low: 20,
    Severity.medium: 40,
    Severity.high: 65,
    Severity.critical: 85,
}
ASSET_CRITICALITY_ADJUSTMENT = {
    "low": -10,
    "medium": 0,
    "high": 10,
    "critical": 15,
}


@dataclass(frozen=True)
class RiskAssessment:
    score: int
    level: str
    explanation: str
    contributing_factors: list[dict]
    evidence_references: list[str]
    scored_at: str
    methodology: str = "transparent ordinal triage score; not a calibrated probability of compromise"


def assess_incident_risk(
    incident: Incident,
    *,
    alert_evidence: list[tuple[str, Severity, dict]],
    asset_criticalities: list[str],
) -> RiskAssessment:
    factors = []
    incident_points = SEVERITY_POINTS[incident.severity]
    alert_severity = max(
        (severity for _alert_id, severity, _evidence in alert_evidence),
        key=lambda severity: SEVERITY_POINTS[severity],
        default=incident.severity,
    )
    score = max(incident_points, SEVERITY_POINTS[alert_severity])
    factors.append({
        "factor": "severity baseline",
        "value": max((incident.severity.value, alert_severity.value),
                     key=lambda level: SEVERITY_POINTS[Severity(level)]),
        "points": score,
    })

    if asset_criticalities:
        highest = max(asset_criticalities, key=lambda level: ASSET_CRITICALITY_ADJUSTMENT.get(level, 0))
        adjustment = ASSET_CRITICALITY_ADJUSTMENT.get(highest, 0)
        score += adjustment
        factors.append({"factor": "highest related asset criticality", "value": highest, "points": adjustment})

    event_ids = sorted(set(incident.evidence_ids) | {
        event_id
        for _alert_id, _severity, evidence in alert_evidence
        for event_id in evidence.get("event_ids", [])
        if isinstance(event_id, str)
    })
    related_alert_points = min(max(len(alert_evidence) - 1, 0) * 5, 15)
    score += related_alert_points
    factors.append({
        "factor": "tenant-verified related alerts",
        "value": len(alert_evidence),
        "points": related_alert_points,
    })
    evidence_points = min(max(len(event_ids) - 1, 0) * 2, 10)
    score += evidence_points
    factors.append({"factor": "distinct referenced event records", "value": len(event_ids), "points": evidence_points})

    score = max(0, min(score, 100))
    level = "critical" if score >= 85 else "high" if score >= 65 else "medium" if score >= 35 else "low"
    return RiskAssessment(
        score=score,
        level=level,
        explanation="Score combines incident severity, highest related asset criticality, tenant-verified alert count, and distinct event evidence. It is an ordinal triage aid, not a calibrated probability.",
        contributing_factors=factors,
        evidence_references=event_ids,
        scored_at=datetime.now(timezone.utc).isoformat(),
    )
