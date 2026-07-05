"""Pydantic models for the CrowdStrike-Saviynt integration pipeline."""

from __future__ import annotations
from pydantic import BaseModel, Field
from typing import Optional
from enum import Enum


# ── Enums ────────────────────────────────────────────────────────────────────

class Severity(str, Enum):
    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFORMATIONAL = "Informational"


class ResponseTier(str, Enum):
    T1 = "T1"
    T2 = "T2"
    T3 = "T3"
    T4 = "T4"


class GuardrailStatus(str, Enum):
    PASSED = "passed"
    BLOCKED = "blocked"


# ── Mock CrowdStrike Alert ───────────────────────────────────────────────────

class CrowdStrikeAlert(BaseModel):
    alert_id: str
    detection_name: str
    technique_id: str  # MITRE ATT&CK
    technique_name: str
    tactic: str
    severity: Severity
    source_account_name: str
    source_hostname: str
    source_ip: str
    timestamp: str
    description: str
    # Extra context for scoring
    is_lateral_movement: bool = False
    is_privilege_escalation: bool = False
    confidence: float = 0.9  # CrowdStrike detection confidence


# ── CDM (Canonical Data Model) ────────────────────────────────────────────────

class CDMAlert(BaseModel):
    """Normalized alert after ingest."""
    alert_id: str
    source: str = "CrowdStrike"
    detection_name: str
    mitre_technique: str
    mitre_tactic: str
    severity: Severity
    identity_hint: str  # username extracted from alert
    hostname: str
    ip_address: str
    timestamp: str
    description: str
    raw_confidence: float
    is_lateral_movement: bool
    is_privilege_escalation: bool


# ── Correlation Result ───────────────────────────────────────────────────────

class CorrelationResult(BaseModel):
    matched: bool
    match_path: str = ""  # e.g. "Path 1: Username exact match"
    saviynt_user: Optional[dict] = None
    paths_tried: list[str] = Field(default_factory=list)


# ── Enrichment Result ────────────────────────────────────────────────────────

class EnrichmentResult(BaseModel):
    user_display_name: str = ""
    user_status: str = ""
    job_title: str = ""
    department: str = ""
    manager: str = ""
    user_type: str = ""  # Employee, Contractor, etc.
    accounts: list[dict] = Field(default_factory=list)
    entitlements: list[dict] = Field(default_factory=list)
    roles: list[dict] = Field(default_factory=list)
    total_accounts: int = 0
    total_entitlements: int = 0
    is_privileged: bool = False
    risk_indicators: list[str] = Field(default_factory=list)


# ── Score Breakdown ──────────────────────────────────────────────────────────

class ScoreBreakdown(BaseModel):
    """6-component composite risk score. Theoretical max 205, capped at 100."""
    severity_x_confidence: float = Field(description="CS Severity x Confidence (0-95)")
    entity_risk_bonus: float = Field(description="Entity Risk Bonus (0-20)")
    blast_radius_score: float = Field(description="Blast Radius Score (0-30)")
    privilege_bonus: float = Field(description="Privilege Bonus (0-20)")
    repeat_offender_bonus: float = Field(description="Repeat Offender Bonus (0-15)")
    risk_factor_bonus: float = Field(description="Risk Factor Bonus (0-25)")
    raw_total: float = Field(description="Sum before cap (0-205)")
    composite_score: float = Field(description="Capped composite (0-100)")
    tier: ResponseTier


# ── Rule Result ──────────────────────────────────────────────────────────────

class RuleResult(BaseModel):
    rule_id: str  # R-01 through R-12
    rule_name: str
    condition_summary: str
    matched: bool
    tier: ResponseTier
    action_description: str


# ── Guardrail Check ──────────────────────────────────────────────────────────

class GuardrailCheck(BaseModel):
    guardrail_id: str
    name: str
    status: GuardrailStatus
    detail: str


class GuardrailsResult(BaseModel):
    all_passed: bool
    checks: list[GuardrailCheck] = Field(default_factory=list)
    blocked_by: Optional[str] = None


# ── Dry-Run Action ───────────────────────────────────────────────────────────

class DryRunAction(BaseModel):
    action_type: str  # e.g. "suspendAccount", "revokeRole", "triggerMFA"
    saviynt_endpoint: str
    http_method: str = "POST"
    payload: dict = Field(default_factory=dict)
    description: str
    tier: ResponseTier
    is_dry_run: bool = True


# ── Full Pipeline Result ─────────────────────────────────────────────────────

class PipelineStepResult(BaseModel):
    step_number: int
    step_name: str
    status: str = "success"
    data: dict = Field(default_factory=dict)


class PipelineResult(BaseModel):
    scenario_id: str
    steps: list[PipelineStepResult] = Field(default_factory=list)


# ── Scenario Metadata ────────────────────────────────────────────────────────

class Scenario(BaseModel):
    id: str  # e.g. "uc1_1"
    use_case: str  # "UC1", "UC2", etc.
    title: str
    description: str
    expected_score: int
    expected_rule: str
    expected_tier: ResponseTier
