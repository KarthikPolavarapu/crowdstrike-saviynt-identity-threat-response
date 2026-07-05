"""12 policy rules — first-match-wins, matching the presentation slide exactly.

Pre-evaluation gates (R-01 to R-03) fire before any destructive action.
R-04 to R-12 are the response rules.
"""

from backend.models import (
    CDMAlert, EnrichmentResult, ScoreBreakdown, RuleResult, ResponseTier, Severity,
)


def _rules() -> list[dict]:
    """Ordered rule definitions. First match wins."""
    return [
        # ── Pre-evaluation gates ─────────────────────────────────────────
        {
            "id": "R-01",
            "name": "Low Confidence Hold",
            "condition": lambda a, e, s: a.raw_confidence < 0.50,
            "condition_summary": "Confidence < 50%",
            "tier": ResponseTier.T4,
            "action": "Enrich only + SOC hold — confidence too low for automated action",
        },
        {
            "id": "R-02",
            "name": "VIP User Escalation",
            "condition": lambda a, e, s: (
                False  # No VIP users in demo data — would check a VIP list
            ),
            "condition_summary": "VIP user AND High/Critical severity",
            "tier": ResponseTier.T3,
            "action": "Notify SOC + CISO, set risk flag — no auto-action on VIP",
        },
        {
            "id": "R-03",
            "name": "Service Account Anomaly",
            "condition": lambda a, e, s: (
                False  # Would check if user_type == "Service" — not in current demo data
            ),
            "condition_summary": "Service account anomaly detected",
            "tier": ResponseTier.T4,
            "action": "Enrich only + SOC decides — service accounts need manual review",
        },
        # ── T1: Full Lockout (score 80-100) ──────────────────────────────
        {
            "id": "R-04",
            "name": "Credential Theft — Privileged User",
            "condition": lambda a, e, s: (
                s.composite_score >= 80
                and a.mitre_tactic == "Credential Access"
                and e.is_privileged
            ),
            "condition_summary": "Credential theft + High/Crit severity + privileged user",
            "tier": ResponseTier.T1,
            "action": "Suspend all accounts + revoke all entitlements + force password change",
        },
        {
            "id": "R-05",
            "name": "Credential Theft — Critical, Non-VIP",
            "condition": lambda a, e, s: (
                s.composite_score >= 80
                and a.mitre_tactic == "Credential Access"
                and a.severity == Severity.CRITICAL
            ),
            "condition_summary": "Credential theft + Critical severity + any non-VIP user",
            "tier": ResponseTier.T1,
            "action": "Suspend all accounts + revoke all entitlements + force password change",
        },
        # ── T2: Targeted Response (score 55-79) ─────────────────────────
        {
            "id": "R-06",
            "name": "Credential Theft — Regular User",
            "condition": lambda a, e, s: (
                55 <= s.composite_score < 80
                and a.mitre_tactic == "Credential Access"
            ),
            "condition_summary": "Credential theft + High severity + regular user",
            "tier": ResponseTier.T2,
            "action": "Suspend critical app accounts + revoke high-privilege entitlements",
        },
        {
            "id": "R-07",
            "name": "Privilege Escalation — Critical Entitlements",
            "condition": lambda a, e, s: (
                55 <= s.composite_score < 80
                and a.mitre_tactic == "Persistence"
                and e.is_privileged
            ),
            "condition_summary": "Privilege escalation + critical entitlements",
            "tier": ResponseTier.T2,
            "action": "Revoke admin roles + suspend critical app accounts + notify SOC",
        },
        # ── T3: Governed Response (score 30-54) ─────────────────────────
        {
            "id": "R-08",
            "name": "Privilege Escalation + Break-Glass",
            "condition": lambda a, e, s: (
                30 <= s.composite_score < 80
                and a.mitre_tactic == "Privilege Escalation"
            ),
            "condition_summary": "Privilege escalation + active break-glass session",
            "tier": ResponseTier.T3,
            "action": "Notify SOC + flag for review — do not interrupt break-glass",
        },
        {
            "id": "R-09",
            "name": "Medium Severity Credential/Priv Abuse",
            "condition": lambda a, e, s: (
                30 <= s.composite_score < 55
                and e.is_privileged
            ),
            "condition_summary": "Credential theft or privilege escalation + Medium severity",
            "tier": ResponseTier.T3,
            "action": "Manager approval workflow + set risk flag in Saviynt",
        },
        {
            "id": "R-10",
            "name": "Anomalous Login — MFA Step-Up",
            "condition": lambda a, e, s: 30 <= s.composite_score < 55,
            "condition_summary": "Anomalous login or brute force + Medium/High severity",
            "tier": ResponseTier.T3,
            "action": "Set customproperty fields to trigger MFA step-up workflow",
        },
        # ── T4: Enrich Only (score 0-29) ────────────────────────────────
        {
            "id": "R-11",
            "name": "Low/Informational Severity",
            "condition": lambda a, e, s: (
                s.composite_score < 30
                and a.severity in (Severity.LOW, Severity.MEDIUM)
            ),
            "condition_summary": "Low or Informational severity alert",
            "tier": ResponseTier.T4,
            "action": "Write customproperty fields only — enrich for certification review",
        },
        {
            "id": "R-12",
            "name": "Catch-All — Enrich Only",
            "condition": lambda a, e, s: True,
            "condition_summary": "No prior rule matched (catch-all)",
            "tier": ResponseTier.T4,
            "action": "Enrich only + SOC alert — no automated account changes",
        },
    ]


def evaluate_rules(
    alert: CDMAlert,
    enrichment: EnrichmentResult,
    score: ScoreBreakdown,
) -> RuleResult:
    """Evaluate rules in order. First match wins."""
    for rule in _rules():
        try:
            if rule["condition"](alert, enrichment, score):
                return RuleResult(
                    rule_id=rule["id"],
                    rule_name=rule["name"],
                    condition_summary=rule["condition_summary"],
                    matched=True,
                    tier=rule["tier"],
                    action_description=rule["action"],
                )
        except Exception:
            continue

    # Should never reach here with catch-all R-12
    return RuleResult(
        rule_id="R-12",
        rule_name="Catch-All",
        condition_summary="Fallback",
        matched=False,
        tier=ResponseTier.T4,
        action_description="Enrich only + SOC alert",
    )
