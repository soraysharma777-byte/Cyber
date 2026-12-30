import json
import uuid
from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class LoginRequest(BaseModel):
    email: str = Field(min_length=3, max_length=320)
    password: str = Field(min_length=1, max_length=1024)


class TokenResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"


class UserResponse(BaseModel):
    id: str
    name: str
    email: str
    role: str
    organization_id: str


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=256)
    asset_type: str = Field(
        pattern="^(server|endpoint|workstation|application|network|network_device|test_environment)$"
    )
    criticality: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    authorized_for_response: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetResponse(BaseModel):
    id: str
    name: str
    asset_type: str
    criticality: str
    authorized_for_response: bool
    state: str


class EventCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source: str = Field(min_length=1, max_length=128)
    event_type: str = Field(min_length=1, max_length=128)
    timestamp: datetime
    severity: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    correlation_id: str = Field(default_factory=lambda: str(uuid.uuid4()), max_length=128)
    asset_id: str | None = Field(default=None, max_length=64)
    user_identity: str | None = Field(default=None, max_length=256)
    payload: dict[str, Any]

    @field_validator("timestamp")
    @classmethod
    def require_timezone_aware_timestamp(cls, value: datetime) -> datetime:
        if value.tzinfo is None or value.utcoffset() is None:
            raise ValueError("timestamp must include a timezone")
        return value.astimezone(timezone.utc).replace(tzinfo=None)

    @model_validator(mode="after")
    def limit_payload_size(self):
        if len(json.dumps(self.payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")) > 65536:
            raise ValueError("payload must be 64 KiB or smaller")
        return self


class AlertResponse(BaseModel):
    id: str
    title: str
    description: str
    severity: str
    confidence: float
    status: str
    asset_id: str | None
    evidence: dict[str, Any]
    created_at: datetime


class IncidentCreate(BaseModel):
    title: str = Field(min_length=1, max_length=300)
    summary: str = Field(min_length=1, max_length=10000)
    severity: str = "medium"
    alert_ids: list[str] = Field(default_factory=list)


class IncidentUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str | None = Field(default=None, min_length=1, max_length=300)
    summary: str | None = Field(default=None, min_length=1, max_length=10000)
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    status: str | None = Field(
        default=None,
        pattern="^(open|new|investigating|confirmed|contained|monitoring|resolved|closed|false_positive)$",
    )
    owner_id: str | None = Field(default=None, max_length=64)
    alert_ids: list[str] | None = Field(default=None, max_length=100)
    evidence_ids: list[str] | None = Field(default=None, max_length=100)

    @model_validator(mode="after")
    def disallow_null_nonnullable_updates(self):
        for field_name in ("title", "summary", "severity", "status", "alert_ids", "evidence_ids"):
            if field_name in self.model_fields_set and getattr(self, field_name) is None:
                raise ValueError(f"{field_name} cannot be null")
        return self


class IncidentNote(BaseModel):
    text: str = Field(min_length=1, max_length=10000)


class ProposalCreate(BaseModel):
    incident_id: str = Field(min_length=1, max_length=64)
    asset_id: str = Field(min_length=1, max_length=64)
    action: str = Field(min_length=1, max_length=80)
    explanation: str = Field(min_length=1, max_length=4000)
    evidence_event_ids: list[str] = Field(min_length=1, max_length=50)
    risk_level: str = Field(default="medium", pattern="^(low|medium|high|critical)$")
    expires_minutes: int = Field(default=30, ge=5, le=1440)


class ProposalDecision(BaseModel):
    reason: str = ""


class AnalysisEvidence(BaseModel):
    id: str = Field(min_length=1, max_length=128)
    type: str = Field(min_length=1, max_length=128)
    timestamp: datetime | None = None
    details: dict[str, Any] = Field(default_factory=dict)


class AIAnalysisRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    prompt: str = Field(default="Assess the supplied alert using only the provided evidence.", max_length=4000)
    evidence: list[AnalysisEvidence] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def limit_analysis_size(self):
        if len(self.model_dump_json().encode("utf-8")) > 65536:
            raise ValueError("analysis request must be 64 KiB or smaller")
        return self


class RedactionPreviewRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    text: str = Field(min_length=1, max_length=20000)


class DetectionRuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    rule_type: str = Field(min_length=1, max_length=64)
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    enabled: bool = True
    config: dict[str, Any] = Field(default_factory=dict)


class DetectionRuleUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, min_length=1, max_length=4000)
    severity: str | None = Field(default=None, pattern="^(low|medium|high|critical)$")
    enabled: bool | None = None
    config: dict[str, Any] | None = None


class AlertUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: str | None = Field(
        default=None,
        pattern="^(new|acknowledged|investigating|escalated|resolved|false_positive)$",
    )
    assigned_analyst_id: str | None = Field(default=None, max_length=64)
    resolution_notes: str | None = Field(default=None, max_length=10000)


class IntegrationCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider: str = Field(min_length=1, max_length=64)
    enabled: bool = False
    credential_ref: str | None = Field(default=None, max_length=256)
    capabilities: list[str] = Field(default_factory=list, max_length=30)
    config: dict[str, Any] = Field(default_factory=dict)


class PolicyCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=200)
    description: str = Field(min_length=1, max_length=4000)
    status: str = Field(default="draft", pattern="^(draft|active|disabled)$")
    config: dict[str, Any] = Field(default_factory=dict)


class PolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str | None = Field(default=None, min_length=1, max_length=200)
    description: str | None = Field(default=None, min_length=1, max_length=4000)
    status: str | None = Field(default=None, pattern="^(draft|active|disabled)$")
    config: dict[str, Any] | None = None


class VulnerabilityCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    identifier: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=300)
    severity: str = Field(pattern="^(low|medium|high|critical)$")
    source: str = Field(min_length=1, max_length=128)
    asset_id: str | None = Field(default=None, max_length=64)
    evidence: dict[str, Any] = Field(default_factory=dict)
    remediation_notes: str = Field(default="", max_length=10000)


class EvidenceObservation(BaseModel):
    evidence_id: str
    observation: str = Field(min_length=1, max_length=1000)


class AIAnalysisReport(BaseModel):
    summary: str = Field(min_length=1, max_length=2000)
    observed_evidence: list[EvidenceObservation] = Field(max_length=50)
    possible_explanation: str = Field(max_length=2000)
    confidence: float = Field(ge=0, le=1)
    confidence_note: str = Field(min_length=1, max_length=1000)
    severity_recommendation: str = Field(pattern="^(low|medium|high|critical|unknown)$")
    missing_evidence: list[str] = Field(max_length=30)
    investigation_suggestions: list[str] = Field(max_length=30)
    recommended_response: list[str] = Field(max_length=20)
    potential_business_impact: str = Field(max_length=2000)
    rollback_considerations: list[str] = Field(max_length=20)
    analysis_mode: str = Field(pattern="^(local_model|deterministic_fallback)$")
    model_name: str | None = None
