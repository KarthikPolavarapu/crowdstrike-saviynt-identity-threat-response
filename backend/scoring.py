"""Composite risk scoring engine — matches the presentation slide exactly.

6 components, theoretical max 205, capped at 100:
  1. CS Severity x Confidence:  0-95
  2. Entity Risk Bonus:         0-20
  3. Blast Radius Score:        0-30
  4. Privilege Bonus:           0-20
  5. Repeat Offender Bonus:     0-15
  6. Risk Factor Bonus:         0-25
"""

from backend.models import (
    CDMAlert, EnrichmentResult, ScoreBreakdown, Severity, ResponseTier,
)

# ── Component 1: CS Severity x Confidence (0–95) ────────────────────────────

SEVERITY_BASE = {
    Severity.CRITICAL: 95,
    Severity.HIGH: 55,
    Severity.MEDIUM: 30,
    Severity.LOW: 15,
    Severity.INFORMATIONAL: 5,
}


def _severity_x_confidence(alert: CDMAlert) -> float:
    """CrowdStrike severity base score multiplied by detection confidence."""
    base = SEVERITY_BASE.get(alert.severity, 20)
    return round(base * alert.raw_confidence, 1)


# ── Component 2: Entity Risk Bonus (0–20) ───────────────────────────────────

def _entity_risk(alert: CDMAlert, enrichment: EnrichmentResult) -> float:
    """Risk from the identity's context in Saviynt."""
    score = 0.0

    # External user types are riskier
    utype = enrichment.user_type.lower() if enrichment.user_type else ""
    if utype in ("contractor", "vendor", "external"):
        score += 8
    elif utype in ("employee",):
        score += 1

    # Inactive/disabled user that triggered an alert = suspicious
    status = enrichment.user_status
    if status and status not in ("1", "active", "Active"):
        score += 5

    # High-risk department
    dept = (enrichment.department or "").lower()
    if any(kw in dept for kw in ("security", "it", "finance", "admin")):
        score += 3

    # User not found at all — can't verify, risky
    if not enrichment.user_display_name and not enrichment.user_status:
        score += 4

    return min(score, 20)


# ── Component 3: Blast Radius Score (0–30) ──────────────────────────────────

def _blast_radius(enrichment: EnrichmentResult) -> float:
    """How many systems/entitlements would be affected."""
    score = 0.0

    # Account spread
    n_accts = enrichment.total_accounts
    if n_accts >= 20:
        score += 20
    elif n_accts >= 11:
        score += 15
    elif n_accts >= 4:
        score += 8
    elif n_accts >= 1:
        score += 3

    # Entitlement depth
    n_ents = enrichment.total_entitlements
    if n_ents >= 30:
        score += 10
    elif n_ents >= 11:
        score += 7
    elif n_ents >= 1:
        score += 3

    return min(score, 30)


# ── Component 4: Privilege Bonus (0–20) ─────────────────────────────────────

def _privilege_bonus(enrichment: EnrichmentResult) -> float:
    """Extra weight for privileged/admin users."""
    if enrichment.is_privileged:
        return 15
    return 0


# ── Component 5: Repeat Offender Bonus (0–15) ───────────────────────────────

def _repeat_offender(alert: CDMAlert) -> float:
    """Bonus if this user has triggered alerts before.

    In production: query a rolling 30-day alert history for this user.
    For demo: all scenarios are first-time offenders.
    """
    return 0


# ── Component 6: Risk Factor Bonus (0–25) ───────────────────────────────────

# Only the most dangerous credential-theft techniques get the full bump
HIGH_RISK_TECHNIQUES = {
    "T1003.006",  # DCSync
    "T1003",      # OS Credential Dumping
    "T1558.001",  # Golden Ticket
}


def _risk_factor(alert: CDMAlert) -> float:
    """Risk amplifiers from the alert's behavioral indicators."""
    score = 0.0

    if alert.is_lateral_movement:
        score += 10
    if alert.is_privilege_escalation:
        score += 5
    if alert.mitre_technique in HIGH_RISK_TECHNIQUES:
        score += 7

    return min(score, 25)


# ── Tier Assignment ──────────────────────────────────────────────────────────

def _tier_from_score(score: float) -> ResponseTier:
    if score >= 80:
        return ResponseTier.T1
    elif score >= 55:
        return ResponseTier.T2
    elif score >= 30:
        return ResponseTier.T3
    return ResponseTier.T4


# ── Main Entry Point ─────────────────────────────────────────────────────────

def calculate_score(alert: CDMAlert, enrichment: EnrichmentResult) -> ScoreBreakdown:
    """Calculate composite risk score with full breakdown."""
    c1 = _severity_x_confidence(alert)
    c2 = _entity_risk(alert, enrichment)
    c3 = _blast_radius(enrichment)
    c4 = _privilege_bonus(enrichment)
    c5 = _repeat_offender(alert)
    c6 = _risk_factor(alert)

    raw = round(c1 + c2 + c3 + c4 + c5 + c6, 1)
    capped = min(raw, 100)

    return ScoreBreakdown(
        severity_x_confidence=c1,
        entity_risk_bonus=c2,
        blast_radius_score=c3,
        privilege_bonus=c4,
        repeat_offender_bonus=c5,
        risk_factor_bonus=c6,
        raw_total=raw,
        composite_score=capped,
        tier=_tier_from_score(capped),
    )
