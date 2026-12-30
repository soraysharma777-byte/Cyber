import csv
import hashlib
import io
import json
from datetime import timedelta

from fastapi import Depends, FastAPI, HTTPException, Query, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .ai import AGENTS, AIServiceError, analyze_with_ollama, get_ollama_status
from .config import get_settings
from .database import get_db, initialize_database
from .detection import privilege_change_alert, repeated_failed_login_alert
from .models import (
    Alert,
    AlertStatus,
    ApprovalStatus,
    Asset,
    AuditLog,
    DetectionRule,
    Incident,
    IncidentStatus,
    IncidentTimelineEntry,
    ResponseProposal,
    SecurityEvent,
    Severity,
    User,
    Integration,
    Policy,
    Vulnerability,
    Notification,
    utcnow,
)
from .rate_limit import LoginRateLimiter
from .privacy import redact_text, redact_value
from .schemas import (
    AssetCreate,
    AIAnalysisRequest,
    EventCreate,
    IncidentCreate,
    IncidentNote,
    IncidentUpdate,
    LoginRequest,
    ProposalCreate,
    ProposalDecision,
    RedactionPreviewRequest,
    DetectionRuleCreate,
    DetectionRuleUpdate,
    AlertUpdate,
    IntegrationCreate,
    PolicyCreate,
    PolicyUpdate,
    VulnerabilityCreate,
)
from .security import create_access_token, get_current_user, hash_password, require_role, verify_password
from .risk import assess_incident_risk

app = FastAPI(
    title="FROGÉ Cyber API",
    version="0.1.0",
    description="Defensive cybersecurity operations API. Restricted actions are simulation-only.",
)

settings = get_settings()
login_rate_limiter = LoginRateLimiter()
event_rate_limiter = LoginRateLimiter(attempts=120, window_seconds=60)
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins.split(","),
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Content-Security-Policy"] = "default-src 'self'; frame-ancestors 'none'"
    return response


def add_audit(db: Session, user: User, action: str, resource_type: str, resource_id: str,
              outcome: str, details: dict | None = None) -> None:
    db.add(AuditLog(
        organization_id=user.organization_id,
        actor_id=user.id,
        actor_role=user.role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        details=details or {},
    ))


@app.on_event("startup")
def startup() -> None:
    initialize_database()
    db = next(get_db())
    try:
        if settings.environment == "development" and not db.query(User).first():
            db.add_all([
                User(
                    organization_id="demo-org",
                    email="admin@froge.local",
                    password_hash=hash_password("demo-admin"),
                    name="Demo Administrator",
                    role="admin",
                ),
                User(
                    organization_id="demo-org",
                    email="analyst@froge.local",
                    password_hash=hash_password("demo-analyst"),
                    name="Demo Analyst",
                    role="analyst",
                ),
                User(
                    organization_id="demo-org",
                    email="approver@froge.local",
                    password_hash=hash_password("demo-approver"),
                    name="Demo Approver",
                    role="approver",
                ),
            ])
        if settings.environment == "development" and not db.query(Asset).first():
            db.add_all([
                Asset(organization_id="demo-org", name="FIN-WS-001", asset_type="endpoint",
                      criticality="high", authorized_for_response=True,
                      metadata_json={"synthetic": True, "department": "finance"}),
                Asset(organization_id="demo-org", name="BANK-DNS-01", asset_type="network",
                      criticality="critical", authorized_for_response=False,
                      metadata_json={"synthetic": True, "segment": "restricted"}),
            ])
        if settings.environment == "development" and not db.query(DetectionRule).first():
            db.add_all([
                DetectionRule(name="Repeated Failed Login",
                              organization_id="demo-org",
                              description="Five failed logins for one identity within ten minutes.",
                              rule_type="correlation", severity=Severity.high, enabled=True,
                              config={"threshold": 5, "window_minutes": 10}),
                DetectionRule(name="Privileged Access Change",
                              organization_id="demo-org",
                              description="A privilege or role change event was observed.",
                              rule_type="deterministic", severity=Severity.high, enabled=True,
                              config={"event_type": "privilege.change"}),
            ])
        db.commit()
    finally:
        db.close()


@app.get("/api/v1/health")
def health(db: Session = Depends(get_db)):
    db.execute(select(1))
    return {
        "status": "healthy",
        "database": "connected",
        "response_mode": settings.response_mode,
        "environment": settings.environment,
        "synthetic_data": settings.environment == "development",
    }


@app.post("/api/v1/auth/login")
def login(payload: LoginRequest, request: Request, db: Session = Depends(get_db)):
    client_id = request.client.host if request.client else "unknown"
    if not login_rate_limiter.try_acquire(client_id):
        raise HTTPException(status_code=429, detail="Too many failed login attempts; try again later")
    user = db.query(User).filter(User.email == payload.email).first()
    if not user or not verify_password(payload.password, user.password_hash):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid credentials")
    login_rate_limiter.clear(client_id)
    return {"access_token": create_access_token(user), "token_type": "bearer"}


@app.get("/api/v1/auth/me")
def me(user: User = Depends(get_current_user)):
    return {"id": user.id, "name": user.name, "email": user.email, "role": user.role,
            "organization_id": user.organization_id}


@app.get("/api/v1/assets")
def list_assets(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(Asset).filter(Asset.organization_id == user.organization_id).all()


@app.post("/api/v1/assets", status_code=status.HTTP_201_CREATED)
def create_asset(payload: AssetCreate, user: User = Depends(require_role("admin")),
                 db: Session = Depends(get_db)):
    asset = Asset(
        organization_id=user.organization_id,
        name=payload.name,
        asset_type=payload.asset_type,
        criticality=payload.criticality,
        authorized_for_response=payload.authorized_for_response,
        metadata_json=payload.metadata,
    )
    db.add(asset)
    db.flush()
    add_audit(db, user, "create", "asset", asset.id, "success", {"name": asset.name})
    db.commit()
    db.refresh(asset)
    return asset


@app.post("/api/v1/events", status_code=status.HTTP_201_CREATED)
def ingest_event(payload: EventCreate, user: User = Depends(get_current_user),
                 db: Session = Depends(get_db)):
    rate_key = f"{user.organization_id}:{user.id}"
    if not event_rate_limiter.try_acquire(rate_key):
        raise HTTPException(status_code=429, detail="Event ingestion rate limit exceeded")

    dedupe_source = json.dumps({
        "organization_id": user.organization_id,
        "source": payload.source,
        "event_type": payload.event_type,
        "timestamp": payload.timestamp.isoformat(),
        "severity": payload.severity,
        "asset_id": payload.asset_id,
        "user_identity": payload.user_identity,
        "payload": payload.payload,
    }, sort_keys=True, separators=(",", ":"))
    dedupe_key = hashlib.sha256(dedupe_source.encode()).hexdigest()
    existing = db.query(SecurityEvent).filter(
        SecurityEvent.organization_id == user.organization_id,
        SecurityEvent.dedupe_key == dedupe_key,
    ).first()
    if existing:
        add_audit(
            db, user, "ingest_duplicate", "security_event", existing.id, "accepted",
            {"source": payload.source, "event_type": payload.event_type},
        )
        db.commit()
        return {"accepted": True, "duplicate": True, "event_id": existing.id}
    if payload.asset_id:
        asset = db.get(Asset, payload.asset_id)
        if not asset or asset.organization_id != user.organization_id:
            raise HTTPException(status_code=403, detail="Asset is not authorized for this organization")
    event = SecurityEvent(
        organization_id=user.organization_id,
        source=payload.source,
        event_type=payload.event_type,
        timestamp=payload.timestamp,
        severity=payload.severity,
        correlation_id=payload.correlation_id,
        processing_status="processed",
        asset_id=payload.asset_id,
        user_identity=payload.user_identity,
        payload=payload.payload,
        dedupe_key=dedupe_key,
    )
    db.add(event)
    db.flush()
    alerts = []
    for detector in (repeated_failed_login_alert, privilege_change_alert):
        alert = detector(db, event)
        if alert:
            db.add(alert)
            alerts.append(alert)
    add_audit(db, user, "ingest", "security_event", event.id, "success",
              {"event_type": event.event_type, "source": event.source, "alert_count": len(alerts)})
    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        existing = db.query(SecurityEvent).filter(
            SecurityEvent.organization_id == user.organization_id,
            SecurityEvent.dedupe_key == dedupe_key,
        ).first()
        if not existing:
            raise
        add_audit(
            db, user, "ingest_duplicate", "security_event", existing.id, "accepted",
            {"source": payload.source, "event_type": payload.event_type},
        )
        db.commit()
        return {"accepted": True, "duplicate": True, "event_id": existing.id}
    db.refresh(event)
    return {"accepted": True, "duplicate": False, "event_id": event.id,
            "created_alert_ids": [a.id for a in alerts]}


@app.get("/api/v1/events")
def list_events(limit: int = Query(default=100, ge=1, le=500),
                user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(SecurityEvent).filter(SecurityEvent.organization_id == user.organization_id)\
        .order_by(SecurityEvent.received_at.desc()).limit(limit).all()


@app.get("/api/v1/alerts")
def list_alerts(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(Alert).filter(Alert.organization_id == user.organization_id)\
        .order_by(Alert.created_at.desc()).all()


@app.post("/api/v1/alerts/{alert_id}/resolve")
def resolve_alert(alert_id: str, status_value: str = "resolved",
                  user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    alert = db.get(Alert, alert_id)
    if not alert or alert.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")
    try:
        alert.status = AlertStatus(status_value)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid status")
    add_audit(db, user, "update", "alert", alert.id, "success", {"status": status_value})
    db.commit()
    return alert


@app.get("/api/v1/incidents")
def list_incidents(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(Incident).filter(Incident.organization_id == user.organization_id)\
        .order_by(Incident.created_at.desc()).all()


@app.post("/api/v1/incidents", status_code=status.HTTP_201_CREATED)
def create_incident(payload: IncidentCreate, user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    try:
        severity = Severity(payload.severity)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid severity")
    if payload.alert_ids:
        owned_alerts = db.query(Alert.id).filter(
            Alert.organization_id == user.organization_id,
            Alert.id.in_(payload.alert_ids),
        ).all()
        if {row.id for row in owned_alerts} != set(payload.alert_ids):
            raise HTTPException(status_code=404, detail="One or more alerts were not found")
    incident = Incident(
        organization_id=user.organization_id,
        title=payload.title,
        summary=payload.summary,
        severity=severity,
        owner_id=user.id,
        alert_ids=payload.alert_ids,
    )
    db.add(incident)
    db.flush()
    db.add(IncidentTimelineEntry(
        organization_id=user.organization_id,
        incident_id=incident.id,
        actor_id=user.id,
        action="created",
        details={"title": incident.title, "severity": incident.severity.value},
    ))
    add_audit(db, user, "create", "incident", incident.id, "success", {"title": incident.title})
    db.commit()
    db.refresh(incident)
    return incident


@app.get("/api/v1/incidents/{incident_id}")
def get_incident(incident_id: str, user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")
    return incident


@app.patch("/api/v1/incidents/{incident_id}")
def update_incident(
    incident_id: str,
    payload: IncidentUpdate,
    user: User = Depends(require_role("admin", "analyst", "responder")),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")

    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No incident changes were supplied")
    if "owner_id" in changes and changes["owner_id"] is not None:
        owner = db.get(User, changes["owner_id"])
        if not owner or owner.organization_id != user.organization_id:
            raise HTTPException(status_code=404, detail="Incident owner not found")
    if "alert_ids" in changes and changes["alert_ids"] is not None:
        owned_ids = {
            row.id for row in db.query(Alert.id).filter(
                Alert.organization_id == user.organization_id,
                Alert.id.in_(changes["alert_ids"]),
            ).all()
        }
        if owned_ids != set(changes["alert_ids"]):
            raise HTTPException(status_code=404, detail="One or more alerts were not found")
    if "evidence_ids" in changes and changes["evidence_ids"] is not None:
        owned_ids = {
            row.id for row in db.query(SecurityEvent.id).filter(
                SecurityEvent.organization_id == user.organization_id,
                SecurityEvent.id.in_(changes["evidence_ids"]),
            ).all()
        }
        if owned_ids != set(changes["evidence_ids"]):
            raise HTTPException(status_code=404, detail="One or more evidence events were not found")
    if changes.get("severity") is not None:
        changes["severity"] = Severity(changes["severity"])
    if changes.get("status") is not None:
        changes["status"] = IncidentStatus(changes["status"])

    for field, value in changes.items():
        setattr(incident, field, value)
    incident.updated_at = utcnow()
    db.add(IncidentTimelineEntry(
        organization_id=user.organization_id,
        incident_id=incident.id,
        actor_id=user.id,
        action="updated",
        details={
            key: value.value if isinstance(value, (Severity, IncidentStatus)) else value
            for key, value in changes.items()
        },
    ))
    add_audit(db, user, "update", "incident", incident.id, "success",
              {"changed_fields": list(changes)})
    db.commit()
    db.refresh(incident)
    return incident


@app.post("/api/v1/incidents/{incident_id}/notes", status_code=status.HTTP_201_CREATED)
def add_incident_note(
    incident_id: str,
    payload: IncidentNote,
    user: User = Depends(require_role("admin", "analyst", "responder")),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")
    entry = IncidentTimelineEntry(
        organization_id=user.organization_id,
        incident_id=incident.id,
        actor_id=user.id,
        action="analyst_note",
        details={"text": payload.text},
    )
    db.add(entry)
    db.flush()
    add_audit(db, user, "note", "incident", incident.id, "success", {"timeline_entry_id": entry.id})
    db.commit()
    db.refresh(entry)
    return entry


@app.get("/api/v1/incidents/{incident_id}/timeline")
def incident_timeline(
    incident_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")
    return db.query(IncidentTimelineEntry).filter(
        IncidentTimelineEntry.organization_id == user.organization_id,
        IncidentTimelineEntry.incident_id == incident.id,
    ).order_by(IncidentTimelineEntry.created_at.asc()).all()


@app.get("/api/v1/incidents/{incident_id}/risk")
def incident_risk(
    incident_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    incident = db.get(Incident, incident_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")
    alerts = db.query(Alert).filter(
        Alert.organization_id == user.organization_id,
        Alert.id.in_(incident.alert_ids),
    ).all() if incident.alert_ids else []
    asset_ids = {alert.asset_id for alert in alerts if alert.asset_id}
    assets = db.query(Asset).filter(
        Asset.organization_id == user.organization_id,
        Asset.id.in_(asset_ids),
    ).all() if asset_ids else []
    assessment = assess_incident_risk(
        incident,
        alert_evidence=[(alert.id, alert.severity, alert.evidence) for alert in alerts],
        asset_criticalities=[asset.criticality for asset in assets],
    )
    return assessment.__dict__


@app.get("/api/v1/approvals")
def list_approvals(user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(ResponseProposal).filter(ResponseProposal.organization_id == user.organization_id)\
        .order_by(ResponseProposal.created_at.desc()).all()


@app.post("/api/v1/approvals", status_code=status.HTTP_201_CREATED)
def propose_action(payload: ProposalCreate, user: User = Depends(get_current_user),
                   db: Session = Depends(get_db)):
    incident = db.get(Incident, payload.incident_id)
    asset = db.get(Asset, payload.asset_id)
    if not incident or incident.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Incident not found")
    if not asset or asset.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Asset not found")
    if not asset.authorized_for_response:
        raise HTTPException(status_code=403, detail="Asset is not authorized for defensive response")
    try:
        risk_level = Severity(payload.risk_level)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid risk level")
    allowed_actions = {"revoke_test_session", "isolate_test_endpoint", "restrict_test_firewall",
                       "disable_test_account", "escalate_incident", "send_authorized_notification"}
    if payload.action not in allowed_actions:
        raise HTTPException(status_code=400, detail="Action is not allowlisted")
    event_ids = set(payload.evidence_event_ids)
    owned_event_ids = {
        row.id for row in db.query(SecurityEvent.id).filter(
            SecurityEvent.organization_id == user.organization_id,
            SecurityEvent.id.in_(event_ids),
        ).all()
    }
    if owned_event_ids != event_ids:
        raise HTTPException(status_code=404, detail="One or more evidence events were not found")
    proposal = ResponseProposal(
        organization_id=user.organization_id,
        incident_id=incident.id,
        asset_id=asset.id,
        action=payload.action,
        explanation=payload.explanation,
        evidence={"event_ids": sorted(event_ids)},
        risk_level=risk_level,
        expires_at=utcnow() + timedelta(minutes=payload.expires_minutes),
        proposed_by=user.id,
    )
    db.add(proposal)
    db.flush()
    add_audit(db, user, "propose", "response", proposal.id, "success",
              {"action": payload.action, "asset_id": asset.id})
    db.commit()
    db.refresh(proposal)
    return proposal


@app.post("/api/v1/approvals/{proposal_id}/approve")
def approve_action(proposal_id: str, decision: ProposalDecision,
                   user: User = Depends(require_role("admin", "approver")),
                   db: Session = Depends(get_db)):
    proposal = db.get(ResponseProposal, proposal_id)
    if not proposal or proposal.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if proposal.status != ApprovalStatus.proposed:
        raise HTTPException(status_code=409, detail="Proposal is no longer pending")
    now = utcnow()
    if proposal.expires_at <= now:
        proposal.status = ApprovalStatus.expired
        db.commit()
        raise HTTPException(status_code=410, detail="Proposal expired")
    if proposal.proposed_by == user.id:
        raise HTTPException(status_code=403, detail="The proposer cannot approve their own action")
    result = db.execute(
        update(ResponseProposal)
        .where(
            ResponseProposal.id == proposal.id,
            ResponseProposal.organization_id == user.organization_id,
            ResponseProposal.status == ApprovalStatus.proposed,
            ResponseProposal.expires_at > now,
        )
        .values(status=ApprovalStatus.approved, approved_by=user.id)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Proposal is no longer pending")
    add_audit(db, user, "approve", "response", proposal.id, "success", {"reason": decision.reason})
    db.commit()
    db.refresh(proposal)
    return proposal


@app.post("/api/v1/approvals/{proposal_id}/reject")
def reject_action(proposal_id: str, decision: ProposalDecision,
                  user: User = Depends(require_role("admin", "approver")),
                  db: Session = Depends(get_db)):
    proposal = db.get(ResponseProposal, proposal_id)
    if not proposal or proposal.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if proposal.status != ApprovalStatus.proposed:
        raise HTTPException(status_code=409, detail="Proposal is no longer pending")
    result = db.execute(
        update(ResponseProposal)
        .where(
            ResponseProposal.id == proposal.id,
            ResponseProposal.organization_id == user.organization_id,
            ResponseProposal.status == ApprovalStatus.proposed,
            ResponseProposal.expires_at > utcnow(),
        )
        .values(status=ApprovalStatus.rejected)
        .execution_options(synchronize_session=False)
    )
    if result.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Proposal is no longer pending")
    add_audit(db, user, "reject", "response", proposal.id, "success", {"reason": decision.reason})
    db.commit()
    db.refresh(proposal)
    return proposal


@app.post("/api/v1/approvals/{proposal_id}/execute")
def execute_action(proposal_id: str,
                   user: User = Depends(require_role("admin", "responder")),
                   db: Session = Depends(get_db)):
    proposal = db.get(ResponseProposal, proposal_id)
    if not proposal or proposal.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Approval request not found")
    if proposal.status != ApprovalStatus.approved:
        raise HTTPException(status_code=409, detail="A pending approval is required")
    if proposal.approved_by == user.id:
        raise HTTPException(status_code=403, detail="The approver cannot execute their own approval")
    now = utcnow()
    if proposal.expires_at <= now:
        proposal.status = ApprovalStatus.expired
        db.commit()
        raise HTTPException(status_code=410, detail="Approval expired")
    asset = db.get(Asset, proposal.asset_id)
    if not asset or not asset.authorized_for_response:
        raise HTTPException(status_code=403, detail="Execution target is no longer authorized")
    if settings.response_mode != "simulation":
        raise HTTPException(status_code=403, detail="Restricted execution is disabled outside simulation mode")
    result = {
        "mode": "simulation",
        "action": proposal.action,
        "target": asset.name,
        "status": "simulated",
        "verified": False,
        "verification_status": "not_applicable_simulation",
        "executed_at": now.isoformat(),
        "rollback_supported": False,
        "rollback_status": "not_implemented",
        "note": "No real-world defensive action was executed.",
    }
    updated = db.execute(
        update(ResponseProposal)
        .where(
            ResponseProposal.id == proposal.id,
            ResponseProposal.organization_id == user.organization_id,
            ResponseProposal.status == ApprovalStatus.approved,
            ResponseProposal.expires_at > now,
        )
        .values(status=ApprovalStatus.executed, execution_result=result)
        .execution_options(synchronize_session=False)
    )
    if updated.rowcount != 1:
        db.rollback()
        raise HTTPException(status_code=409, detail="Approval is no longer executable")
    add_audit(db, user, "execute", "response", proposal.id, "success", result)
    db.commit()
    db.refresh(proposal)
    return proposal


@app.get("/api/v1/ai/status")
async def ai_status(user: User = Depends(get_current_user)):
    provider = await get_ollama_status()
    return {
        "provider": provider.configured_provider,
        "available": provider.available,
        "detail": provider.detail,
        "model_name": provider.model_name,
        "model_version": provider.model_version,
        "endpoint_host": provider.endpoint_host,
        "trust_scope": provider.trust_scope,
        "external_fallback": False,
        "registered_agents": len(AGENTS),
    }


@app.get("/api/v1/ai/agents")
def ai_agents(user: User = Depends(get_current_user)):
    return AGENTS


@app.post("/api/v1/privacy/redact")
def preview_redaction(
    payload: RedactionPreviewRequest,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    redacted_text, categories = redact_text(payload.text)
    add_audit(
        db,
        user,
        "preview_redaction",
        "privacy",
        "text-preview",
        "success",
        {"redaction_counts": categories},
    )
    db.commit()
    return {"redacted_text": redacted_text, "redaction_counts": categories}


@app.post("/api/v1/ai/analyse")
async def ai_analyse(payload: AIAnalysisRequest,
                     user: User = Depends(get_current_user),
                     db: Session = Depends(get_db)):
    redacted_evidence, redaction_counts = redact_value(
        [item.model_dump(mode="json") for item in payload.evidence]
    )
    redacted_prompt, prompt_counts = redact_text(payload.prompt)
    redaction_counts.update({
        key: redaction_counts.get(key, 0) + count
        for key, count in prompt_counts.items()
    })
    sanitized_payload = AIAnalysisRequest(
        prompt=redacted_prompt,
        evidence=redacted_evidence,
    )
    try:
        report = await analyze_with_ollama(sanitized_payload)
    except AIServiceError as exc:
        add_audit(
            db,
            user,
            "analyse",
            "security_evidence",
            "submitted-evidence",
            "failure",
            {
                "error": str(exc),
                "evidence_count": len(payload.evidence),
                "redaction_counts": redaction_counts,
            },
        )
        db.commit()
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    add_audit(
        db,
        user,
        "analyse",
        "security_evidence",
        "submitted-evidence",
        "success",
        {
            "analysis_mode": report.analysis_mode,
            "model_name": report.model_name,
            "evidence_count": len(payload.evidence),
            "redaction_counts": redaction_counts,
        },
    )
    db.commit()
    return report


@app.get("/api/v1/audit")
def audit(limit: int = Query(default=100, ge=1, le=500),
          user: User = Depends(get_current_user), db: Session = Depends(get_db)):
    return db.query(AuditLog).filter(AuditLog.organization_id == user.organization_id)\
        .order_by(AuditLog.created_at.desc()).limit(limit).all()


@app.get("/api/v1/detections")
def list_detection_rules(
    limit: int = Query(default=100, ge=1, le=500),
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(DetectionRule).filter(
        DetectionRule.organization_id == user.organization_id
    ).order_by(DetectionRule.name.asc()).limit(limit).all()


@app.post("/api/v1/detections", status_code=status.HTTP_201_CREATED)
def create_detection_rule(
    payload: DetectionRuleCreate,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    try:
        severity = Severity(payload.severity)
    except ValueError:
        raise HTTPException(status_code=400, detail="Invalid severity")
    rule = DetectionRule(
        organization_id=user.organization_id,
        name=payload.name,
        description=payload.description,
        rule_type=payload.rule_type,
        severity=severity,
        enabled=payload.enabled,
        config=payload.config,
    )
    db.add(rule)
    db.flush()
    add_audit(db, user, "create", "detection_rule", rule.id, "success",
              {"name": rule.name, "enabled": rule.enabled})
    db.commit()
    db.refresh(rule)
    return rule


@app.patch("/api/v1/detections/{rule_id}")
def update_detection_rule(
    rule_id: str,
    payload: DetectionRuleUpdate,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    rule = db.get(DetectionRule, rule_id)
    if not rule or rule.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Detection rule not found")
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No rule changes were supplied")
    if "severity" in changes:
        changes["severity"] = Severity(changes["severity"])
    for key, value in changes.items():
        setattr(rule, key, value)
    add_audit(db, user, "update", "detection_rule", rule.id, "success",
              {"changed_fields": list(changes)})
    db.commit()
    db.refresh(rule)
    return rule


@app.patch("/api/v1/alerts/{alert_id}")
def update_alert(
    alert_id: str,
    payload: AlertUpdate,
    user: User = Depends(require_role("admin", "analyst", "responder")),
    db: Session = Depends(get_db),
):
    alert = db.get(Alert, alert_id)
    if not alert or alert.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Alert not found")
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No alert changes were supplied")
    if "assigned_analyst_id" in changes:
        assignee = db.get(User, changes["assigned_analyst_id"])
        if not assignee or assignee.organization_id != user.organization_id:
            raise HTTPException(status_code=404, detail="Assigned analyst not found")
    if "status" in changes:
        try:
            alert.status = AlertStatus(changes["status"])
        except ValueError:
            raise HTTPException(status_code=400, detail="Invalid alert status")
        changes.pop("status")
    if "assigned_analyst_id" in changes:
        alert.assigned_analyst_id = changes.pop("assigned_analyst_id")
    if "resolution_notes" in changes:
        alert.resolution_notes = changes.pop("resolution_notes")
    add_audit(db, user, "update", "alert", alert.id, "success",
              {"changed_fields": list(payload.model_dump(exclude_unset=True).keys())})
    db.commit()
    db.refresh(alert)
    return alert


@app.get("/api/v1/integrations")
def list_integrations(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Integration).filter(
        Integration.organization_id == user.organization_id
    ).order_by(Integration.provider.asc()).all()


@app.post("/api/v1/integrations", status_code=status.HTTP_201_CREATED)
def create_integration(
    payload: IntegrationCreate,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    existing = db.query(Integration).filter(
        Integration.organization_id == user.organization_id,
        Integration.provider == payload.provider,
    ).first()
    if existing:
        raise HTTPException(status_code=409, detail="Integration provider already exists")
    integration = Integration(
        organization_id=user.organization_id,
        provider=payload.provider,
        enabled=payload.enabled,
        credential_ref=payload.credential_ref,
        capabilities=payload.capabilities,
        config=payload.config,
        status="configured" if payload.enabled else "not_connected",
    )
    db.add(integration)
    db.flush()
    add_audit(db, user, "configure", "integration", integration.id, "success",
              {"provider": integration.provider, "enabled": integration.enabled})
    db.commit()
    db.refresh(integration)
    return integration


@app.post("/api/v1/integrations/{integration_id}/test")
def test_integration(
    integration_id: str,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    integration = db.get(Integration, integration_id)
    if not integration or integration.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Integration not found")
    if not integration.enabled:
        result = "not_connected"
        detail = "The integration is disabled and no live connection is configured."
    elif not integration.credential_ref:
        result = "error"
        detail = "No approved credential reference is configured."
    else:
        result = "configured"
        detail = "Credentials are referenced, but no provider connectivity test has been implemented."
    integration.status = result
    integration.last_error = None if result == "configured" else detail
    add_audit(db, user, "test", "integration", integration.id, "success",
              {"provider": integration.provider, "status": result})
    db.commit()
    db.refresh(integration)
    return {"status": integration.status, "detail": detail}


@app.get("/api/v1/policies")
def list_policies(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Policy).filter(
        Policy.organization_id == user.organization_id
    ).order_by(Policy.updated_at.desc()).all()


@app.post("/api/v1/policies", status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: PolicyCreate,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    policy = Policy(
        organization_id=user.organization_id,
        name=payload.name,
        description=payload.description,
        status=payload.status,
        owner_id=user.id,
        config=payload.config,
    )
    db.add(policy)
    db.flush()
    add_audit(db, user, "create", "policy", policy.id, "success",
              {"name": policy.name, "status": policy.status})
    db.commit()
    db.refresh(policy)
    return policy


@app.patch("/api/v1/policies/{policy_id}")
def update_policy(
    policy_id: str,
    payload: PolicyUpdate,
    user: User = Depends(require_role("admin")),
    db: Session = Depends(get_db),
):
    policy = db.get(Policy, policy_id)
    if not policy or policy.organization_id != user.organization_id:
        raise HTTPException(status_code=404, detail="Policy not found")
    changes = payload.model_dump(exclude_unset=True)
    if not changes:
        raise HTTPException(status_code=400, detail="No policy changes were supplied")
    for key, value in changes.items():
        setattr(policy, key, value)
    policy.version += 1
    add_audit(db, user, "update", "policy", policy.id, "success",
              {"changed_fields": list(changes), "version": policy.version})
    db.commit()
    db.refresh(policy)
    return policy


@app.get("/api/v1/vulnerabilities")
def list_vulnerabilities(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Vulnerability).filter(
        Vulnerability.organization_id == user.organization_id
    ).order_by(Vulnerability.last_detected.desc()).all()


@app.post("/api/v1/vulnerabilities", status_code=status.HTTP_201_CREATED)
def create_vulnerability(
    payload: VulnerabilityCreate,
    user: User = Depends(require_role("admin", "analyst")),
    db: Session = Depends(get_db),
):
    if payload.asset_id:
        asset = db.get(Asset, payload.asset_id)
        if not asset or asset.organization_id != user.organization_id:
            raise HTTPException(status_code=404, detail="Asset not found")
    vulnerability = Vulnerability(
        organization_id=user.organization_id,
        asset_id=payload.asset_id,
        identifier=payload.identifier,
        title=payload.title,
        severity=Severity(payload.severity),
        source=payload.source,
        evidence=payload.evidence,
        remediation_notes=payload.remediation_notes,
    )
    db.add(vulnerability)
    db.flush()
    add_audit(db, user, "create", "vulnerability", vulnerability.id, "success",
              {"identifier": vulnerability.identifier, "severity": vulnerability.severity.value})
    db.commit()
    db.refresh(vulnerability)
    return vulnerability


@app.get("/api/v1/notifications")
def list_notifications(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    return db.query(Notification).filter(
        Notification.organization_id == user.organization_id,
        Notification.recipient_id == user.id,
    ).order_by(Notification.created_at.desc()).all()


@app.post("/api/v1/notifications/{notification_id}/read")
def read_notification(
    notification_id: str,
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    notification = db.get(Notification, notification_id)
    if not notification or notification.organization_id != user.organization_id or notification.recipient_id != user.id:
        raise HTTPException(status_code=404, detail="Notification not found")
    notification.status = "read"
    db.commit()
    db.refresh(notification)
    return notification


@app.get("/api/v1/team")
def list_team(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    users = db.query(User).filter(User.organization_id == user.organization_id).all()
    return [
        {"id": member.id, "name": member.name, "email": member.email,
         "role": member.role, "is_active": member.is_active}
        for member in users
    ]


@app.get("/api/v1/system/status")
def system_status(
    db: Session = Depends(get_db),
    user: User = Depends(get_current_user),
):
    db.execute(select(1))
    connected_integrations = db.query(Integration).filter(
        Integration.organization_id == user.organization_id,
        Integration.status == "configured",
        Integration.enabled.is_(True),
    ).count()
    return {
        "environment": settings.environment,
        "response_mode": settings.response_mode,
        "database": "connected",
        "event_queue": "not_configured",
        "worker": "not_configured",
        "connected_integrations": connected_integrations,
        "ai_provider": "ollama" if settings.ollama_model else "not_configured",
        "synthetic_data": settings.environment == "development",
    }


@app.get("/api/v1/reports/summary")
def report_summary(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    tenant_alerts = db.query(Alert).filter(Alert.organization_id == user.organization_id).all()
    tenant_incidents = db.query(Incident).filter(Incident.organization_id == user.organization_id).all()
    tenant_assets = db.query(Asset).filter(Asset.organization_id == user.organization_id).all()
    tenant_events = db.query(SecurityEvent).filter(SecurityEvent.organization_id == user.organization_id).count()
    pending = db.query(ResponseProposal).filter(
        ResponseProposal.organization_id == user.organization_id,
        ResponseProposal.status == ApprovalStatus.proposed,
    ).count()
    open_alerts = sum(alert.status not in {AlertStatus.resolved, AlertStatus.false_positive} for alert in tenant_alerts)
    critical_incidents = sum(incident.severity == Severity.critical for incident in tenant_incidents)
    return {
        "generated_from": "stored_records",
        "total_events": tenant_events,
        "registered_assets": len(tenant_assets),
        "open_alerts": open_alerts,
        "critical_alerts": sum(alert.severity == Severity.critical for alert in tenant_alerts),
        "active_incidents": sum(incident.status not in {IncidentStatus.resolved, IncidentStatus.closed, IncidentStatus.false_positive} for incident in tenant_incidents),
        "critical_incidents": critical_incidents,
        "pending_approvals": pending,
        "resolved_incidents": sum(incident.status in {IncidentStatus.resolved, IncidentStatus.closed} for incident in tenant_incidents),
    }


@app.get("/api/v1/reports/assets.csv")
def asset_report_csv(
    user: User = Depends(get_current_user),
    db: Session = Depends(get_db),
):
    assets = db.query(Asset).filter(Asset.organization_id == user.organization_id).order_by(Asset.name.asc()).all()
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["asset_id", "name", "asset_type", "criticality", "authorized_for_response", "state"])
    for asset in assets:
        writer.writerow([asset.id, asset.name, asset.asset_type, asset.criticality,
                         asset.authorized_for_response, asset.state])
    add_audit(db, user, "export", "report", "asset_inventory", "success",
              {"format": "csv", "row_count": len(assets)})
    db.commit()
    return Response(
        content=output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": 'attachment; filename="asset-inventory.csv"'},
    )
