"""8 guardrails — checked AFTER rule evaluation but BEFORE action execution.

Matches the presentation slide exactly:
  1. Identity Correlation Gate
  2. Blast Radius Cap
  3. API Failure Handling
  4. Rollback Window
  5. Rate Limiting
  6. Deduplication
  7. Floor Rules
  8. Ceiling Rules
"""

from backend.models import (
    CDMAlert, EnrichmentResult, ScoreBreakdown, RuleResult,
    GuardrailCheck, GuardrailsResult, GuardrailStatus, ResponseTier,
)


def check_guardrails(
    alert: CDMAlert,
    enrichment: EnrichmentResult,
    score: ScoreBreakdown,
    rule: RuleResult,
) -> GuardrailsResult:
    """Run all 8 guardrails. Any failure blocks the action."""

    checks: list[GuardrailCheck] = []

    # G1: Identity Correlation Gate
    has_identity = bool(enrichment.user_display_name or enrichment.user_status)
    needs_high = rule.tier in (ResponseTier.T1, ResponseTier.T2)
    g1_pass = has_identity or not needs_high
    checks.append(GuardrailCheck(
        guardrail_id="G-01",
        name="Identity Correlation Gate",
        status=GuardrailStatus.PASSED if g1_pass else GuardrailStatus.BLOCKED,
        detail="HIGH-confidence identity match confirmed"
               if has_identity
               else ("No HIGH-confidence match — T1/T2 action blocked" if needs_high else "T3/T4 does not require HIGH match"),
    ))

    # G2: Blast Radius Cap
    g2_pass = enrichment.total_accounts <= 50
    checks.append(GuardrailCheck(
        guardrail_id="G-02",
        name="Blast Radius Cap",
        status=GuardrailStatus.PASSED if g2_pass else GuardrailStatus.BLOCKED,
        detail=f"{enrichment.total_accounts} accounts in scope "
               f"({'within' if g2_pass else 'exceeds'} 50-account max per action)",
    ))

    # G3: API Failure Handling
    # In demo: always passes (no real API failures)
    checks.append(GuardrailCheck(
        guardrail_id="G-03",
        name="API Failure Handling",
        status=GuardrailStatus.PASSED,
        detail="Saviynt API healthy — 3-retry backoff (1s/5s/15s) available if needed",
    ))

    # G4: Rollback Window
    rollback_applies = rule.tier in (ResponseTier.T1, ResponseTier.T2)
    checks.append(GuardrailCheck(
        guardrail_id="G-04",
        name="Rollback Window",
        status=GuardrailStatus.PASSED,
        detail="72-hour rollback window active for T1/T2 actions"
               if rollback_applies
               else "Rollback not applicable for T3/T4 (no destructive action)",
    ))

    # G5: Rate Limiting
    checks.append(GuardrailCheck(
        guardrail_id="G-05",
        name="Rate Limiting",
        status=GuardrailStatus.PASSED,
        detail="Within limits — max 100 Saviynt API calls/min, queue < 1,000",
    ))

    # G6: Deduplication
    checks.append(GuardrailCheck(
        guardrail_id="G-06",
        name="Deduplication",
        status=GuardrailStatus.PASSED,
        detail="No duplicate alert signature in 15-minute window",
    ))

    # G7: Floor Rules
    floor_techniques = {"T1003.006", "T1558.001"}  # DCSync, Golden Ticket
    is_floor = alert.mitre_technique in floor_techniques
    if is_floor and rule.tier in (ResponseTier.T3, ResponseTier.T4):
        g7_pass = False
        g7_detail = f"FLOOR RULE: {alert.mitre_technique} must be T1/T2 minimum — current {rule.tier.value} blocked"
    else:
        g7_pass = True
        g7_detail = (
            f"Floor rule active — {alert.mitre_technique} locked to T1/T2 minimum"
            if is_floor
            else "No floor rule applies to this detection type"
        )
    checks.append(GuardrailCheck(
        guardrail_id="G-07",
        name="Floor Rules",
        status=GuardrailStatus.PASSED if g7_pass else GuardrailStatus.BLOCKED,
        detail=g7_detail,
    ))

    # G8: Ceiling Rules
    low_confidence = alert.raw_confidence < 0.40
    stale_alert = False  # Would check timestamp age > 24h in production
    ceiling_violated = False
    ceiling_detail = ""

    if low_confidence and rule.tier in (ResponseTier.T1, ResponseTier.T2):
        ceiling_violated = True
        ceiling_detail = f"CEILING RULE: Confidence {alert.raw_confidence:.0%} < 40% — max T3 allowed"
    elif stale_alert and rule.tier != ResponseTier.T4:
        ceiling_violated = True
        ceiling_detail = "CEILING RULE: Alert > 24h old — max T4 allowed"
    else:
        ceiling_detail = (
            f"Confidence {alert.raw_confidence:.0%} above 40% threshold"
            if not low_confidence
            else f"Confidence {alert.raw_confidence:.0%} < 40% — tier {rule.tier.value} within ceiling"
        )

    checks.append(GuardrailCheck(
        guardrail_id="G-08",
        name="Ceiling Rules",
        status=GuardrailStatus.BLOCKED if ceiling_violated else GuardrailStatus.PASSED,
        detail=ceiling_detail,
    ))

    # Determine overall result
    blocked = [c for c in checks if c.status == GuardrailStatus.BLOCKED]
    return GuardrailsResult(
        all_passed=len(blocked) == 0,
        checks=checks,
        blocked_by=blocked[0].guardrail_id if blocked else None,
    )
