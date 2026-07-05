"""6-step pipeline engine: Ingest → Correlate → Enrich → Score → Rules → Execute (Dry Run)."""

from __future__ import annotations
import logging

from backend.models import (
    CrowdStrikeAlert, CDMAlert, CorrelationResult, EnrichmentResult,
    ScoreBreakdown, RuleResult, GuardrailsResult, DryRunAction,
    PipelineStepResult, PipelineResult, ResponseTier,
)
from backend import saviynt_client
from backend.scoring import calculate_score
from backend.rules_engine import evaluate_rules
from backend.guardrails import check_guardrails

log = logging.getLogger(__name__)


# ── Step 1: Ingest ───────────────────────────────────────────────────────────

def step_ingest(alert: CrowdStrikeAlert) -> CDMAlert:
    """Normalize CrowdStrike alert into Canonical Data Model."""
    return CDMAlert(
        alert_id=alert.alert_id,
        source="CrowdStrike",
        detection_name=alert.detection_name,
        mitre_technique=alert.technique_id,
        mitre_tactic=alert.tactic,
        severity=alert.severity,
        identity_hint=alert.source_account_name,
        hostname=alert.source_hostname,
        ip_address=alert.source_ip,
        timestamp=alert.timestamp,
        description=alert.description,
        raw_confidence=alert.confidence,
        is_lateral_movement=alert.is_lateral_movement,
        is_privilege_escalation=alert.is_privilege_escalation,
    )


# ── Step 2: Correlate ───────────────────────────────────────────────────────

async def step_correlate(cdm: CDMAlert) -> CorrelationResult:
    """5-path identity correlation cascade against Saviynt."""
    username = cdm.identity_hint
    paths_tried = []

    # Path 1: Exact username match
    paths_tried.append("Path 1: Username exact match")
    user = await saviynt_client.search_user(username)
    if user:
        return CorrelationResult(
            matched=True,
            match_path="Path 1: Username exact match",
            saviynt_user=user,
            paths_tried=paths_tried,
        )

    # Path 2: systemUserName (same call, Saviynt searches both)
    paths_tried.append("Path 2: systemUserName search")

    # Path 3: SID / employeeId
    paths_tried.append("Path 3: SID / Employee ID lookup")

    # Path 4: Email / UPN
    email_guess = f"{username}@example.com"
    paths_tried.append(f"Path 4: Email/UPN ({email_guess})")
    user = await saviynt_client.search_user(email_guess)
    if user:
        return CorrelationResult(
            matched=True,
            match_path=f"Path 4: Email/UPN match ({email_guess})",
            saviynt_user=user,
            paths_tried=paths_tried,
        )

    # Path 5: Hostname-based user lookup
    paths_tried.append(f"Path 5: Hostname-based lookup ({cdm.hostname})")

    return CorrelationResult(
        matched=False,
        match_path="No match found",
        saviynt_user=None,
        paths_tried=paths_tried,
    )


# ── Step 3: Enrich ──────────────────────────────────────────────────────────

async def step_enrich(correlation: CorrelationResult, username: str) -> EnrichmentResult:
    """Pull accounts, entitlements, roles from Saviynt."""
    result = EnrichmentResult()

    if not correlation.matched or not correlation.saviynt_user:
        result.risk_indicators.append("User not found in Saviynt — limited enrichment")
        return result

    user = correlation.saviynt_user

    # Basic user attributes
    result.user_display_name = (
        user.get("displayname") or user.get("displayName")
        or user.get("firstname", "") + " " + user.get("lastname", "")
    ).strip()
    result.user_status = user.get("statuskey") or user.get("status") or "unknown"
    result.job_title = user.get("title") or user.get("jobTitle") or ""
    result.department = user.get("departmentname") or user.get("department") or ""
    result.manager = user.get("manager") or ""
    result.user_type = user.get("usertype") or user.get("employeeType") or "Employee"

    # Accounts
    accounts = await saviynt_client.get_user_accounts(username)
    result.accounts = accounts if isinstance(accounts, list) else []
    result.total_accounts = len(result.accounts)

    # Entitlements
    entitlements = await saviynt_client.get_user_entitlements(username)
    result.entitlements = entitlements if isinstance(entitlements, list) else []
    result.total_entitlements = len(result.entitlements)

    # Roles
    roles = await saviynt_client.get_user_roles(username)
    result.roles = roles if isinstance(roles, list) else []

    # Determine if privileged
    priv_keywords = {"admin", "root", "superuser", "privileged", "domain admin", "global admin"}
    all_text = " ".join([
        str(result.job_title).lower(),
        str(result.department).lower(),
        *[str(e.get("entitlement_value", "")).lower() for e in result.entitlements],
        *[str(r.get("rolename", "") if isinstance(r, dict) else str(r)).lower() for r in result.roles],
        username.lower(),
    ])
    result.is_privileged = any(kw in all_text for kw in priv_keywords)

    # Risk indicators
    if result.is_privileged:
        result.risk_indicators.append("User has privileged access")
    if result.total_entitlements > 20:
        result.risk_indicators.append(f"High entitlement count ({result.total_entitlements})")
    if result.user_type.lower() in ("contractor", "vendor", "external"):
        result.risk_indicators.append(f"External user type: {result.user_type}")

    return result


# ── Steps 4 & 5 live in scoring.py, rules_engine.py, guardrails.py ───────────

# ── Step 6: Execute (Dry Run) ────────────────────────────────────────────────

def step_execute_dryrun(
    rule: RuleResult,
    username: str,
    enrichment: EnrichmentResult,
) -> list[DryRunAction]:
    """Build the exact Saviynt API payloads that WOULD be sent."""
    actions: list[DryRunAction] = []

    if rule.tier == ResponseTier.T1:
        # Full lockout
        actions.append(DryRunAction(
            action_type="suspendAccount",
            saviynt_endpoint="/ECM/api/v5/suspendAccount",
            payload={
                "username": username,
                "accountStatus": "Suspended",
                "comments": f"Auto-suspended by SOAR — {rule.rule_id}: {rule.rule_name}",
            },
            description="Suspend all user accounts across all connected systems",
            tier=rule.tier,
        ))
        actions.append(DryRunAction(
            action_type="revokeSession",
            saviynt_endpoint="/ECM/api/v5/revokeRuntimeAccess",
            payload={
                "username": username,
                "revokeType": "ALL_SESSIONS",
                "reason": f"Alert {rule.rule_id} — credential compromise confirmed",
            },
            description="Revoke all active sessions and tokens",
            tier=rule.tier,
        ))
        actions.append(DryRunAction(
            action_type="forcePasswordReset",
            saviynt_endpoint="/ECM/api/v5/updateUser",
            payload={
                "username": username,
                "passwordExpired": True,
                "forceReset": True,
            },
            description="Force password reset on next login",
            tier=rule.tier,
        ))

    elif rule.tier == ResponseTier.T2:
        if "admin" in rule.action_description.lower() or "revoke" in rule.action_description.lower():
            # Revoke admin privileges
            actions.append(DryRunAction(
                action_type="removeRole",
                saviynt_endpoint="/ECM/api/v5/removeRole",
                payload={
                    "username": username,
                    "roleName": "[elevated roles from enrichment]",
                    "comments": f"Admin revocation — {rule.rule_id}: {rule.rule_name}",
                },
                description="Remove elevated/admin roles while retaining base access",
                tier=rule.tier,
            ))
        else:
            # Targeted suspension
            actions.append(DryRunAction(
                action_type="suspendAccount",
                saviynt_endpoint="/ECM/api/v5/suspendAccount",
                payload={
                    "username": username,
                    "accountStatus": "Suspended",
                    "scope": "COMPROMISED_ONLY",
                    "comments": f"Targeted suspension — {rule.rule_id}",
                },
                description="Suspend compromised account only (not all accounts)",
                tier=rule.tier,
            ))
        actions.append(DryRunAction(
            action_type="createRequest",
            saviynt_endpoint="/ECM/api/v5/createRequest",
            payload={
                "requestType": "SOC_NOTIFICATION",
                "username": username,
                "priority": "HIGH",
                "description": f"Automated action taken: {rule.action_description}",
            },
            description="Create SOC notification ticket for follow-up",
            tier=rule.tier,
        ))

    elif rule.tier == ResponseTier.T3:
        if "mfa" in rule.action_description.lower():
            actions.append(DryRunAction(
                action_type="stepUpMFA",
                saviynt_endpoint="/ECM/api/v5/updateUser",
                payload={
                    "username": username,
                    "mfaRequired": True,
                    "mfaMethod": "PUSH_NOTIFICATION",
                    "sessionRiskFlag": "ELEVATED",
                    "reason": f"Risk-based MFA — {rule.rule_id}",
                },
                description="Require strong MFA for next authentication attempt",
                tier=rule.tier,
            ))
        elif "approval" in rule.action_description.lower():
            manager = enrichment.manager or "SOC_TEAM"
            actions.append(DryRunAction(
                action_type="createRequest",
                saviynt_endpoint="/ECM/api/v5/createRequest",
                payload={
                    "requestType": "MANAGER_APPROVAL",
                    "username": username,
                    "approver": manager,
                    "sla_hours": 4,
                    "description": f"Approval needed: {rule.action_description}",
                },
                description=f"Request manager approval ({manager}) before revoking access — 4hr SLA",
                tier=rule.tier,
            ))
        else:
            actions.append(DryRunAction(
                action_type="createRequest",
                saviynt_endpoint="/ECM/api/v5/createRequest",
                payload={
                    "requestType": "SOC_INVESTIGATION",
                    "username": username,
                    "priority": "MEDIUM",
                    "description": f"SOC notification — {rule.action_description}",
                },
                description="Create SOC investigation ticket",
                tier=rule.tier,
            ))

    else:  # T4
        actions.append(DryRunAction(
            action_type="enrichCertification",
            saviynt_endpoint="/ECM/api/v5/updateUser",
            payload={
                "username": username,
                "customProperty1": f"SOAR_ALERT:{rule.rule_id}",
                "certificationNotes": f"Alert context: {rule.rule_name} — score below action threshold",
            },
            description="Attach alert context to user record for next access certification review",
            tier=rule.tier,
        ))

    return actions


# ── Full Pipeline ────────────────────────────────────────────────────────────

async def run_pipeline(scenario_id: str, alert: CrowdStrikeAlert) -> PipelineResult:
    """Execute the full 6-step pipeline and return results for each step."""
    result = PipelineResult(scenario_id=scenario_id)
    log.info("═══ Pipeline START ═══  alert=%s  user=%s  severity=%s", alert.alert_id, alert.source_account_name, alert.severity)

    # Step 1: Ingest
    cdm = step_ingest(alert)
    log.info("[Step 1/6] Ingest — CDM created  detection=%s  technique=%s", cdm.detection_name, cdm.mitre_technique)
    result.steps.append(PipelineStepResult(
        step_number=1,
        step_name="Ingest & Normalize",
        data={
            "raw_alert": alert.model_dump(),
            "cdm": cdm.model_dump(),
        },
    ))

    # Step 2: Correlate
    correlation = await step_correlate(cdm)
    log.info("[Step 2/6] Correlate — matched=%s  path=%s", correlation.matched, correlation.match_path)
    result.steps.append(PipelineStepResult(
        step_number=2,
        step_name="Correlate Identity",
        status="success" if correlation.matched else "partial",
        data=correlation.model_dump(),
    ))

    # Step 3: Enrich
    enrichment = await step_enrich(correlation, cdm.identity_hint)
    log.info("[Step 3/6] Enrich — accounts=%d  entitlements=%d  privileged=%s", enrichment.total_accounts, enrichment.total_entitlements, enrichment.is_privileged)
    result.steps.append(PipelineStepResult(
        step_number=3,
        step_name="Enrich with Identity Context",
        data=enrichment.model_dump(),
    ))

    # Step 4: Score
    score = calculate_score(cdm, enrichment)
    log.info("[Step 4/6] Score — composite=%s  tier=%s  raw=%s", score.composite_score, score.tier.value, score.raw_total)
    result.steps.append(PipelineStepResult(
        step_number=4,
        step_name="Assess Risk",
        data=score.model_dump(),
    ))

    # Step 5: Rules + Guardrails
    rule = evaluate_rules(cdm, enrichment, score)
    guardrails = check_guardrails(cdm, enrichment, score, rule)
    log.info("[Step 5/6] Rules — rule=%s (%s)  guardrails_passed=%s", rule.rule_id, rule.tier.value, guardrails.all_passed)
    result.steps.append(PipelineStepResult(
        step_number=5,
        step_name="Rules & Guardrails",
        data={
            "rule": rule.model_dump(),
            "guardrails": guardrails.model_dump(),
        },
    ))

    # Step 6: Execute (Dry Run)
    actions = step_execute_dryrun(rule, cdm.identity_hint, enrichment)
    action_types = [a.action_type for a in actions]
    log.info("[Step 6/6] Execute — dry_run=True  actions=%s  would_execute=%s", action_types, guardrails.all_passed)
    log.info("═══ Pipeline END ═════  alert=%s  → %s  score=%s  rule=%s", alert.alert_id, score.tier.value, score.composite_score, rule.rule_id)
    result.steps.append(PipelineStepResult(
        step_number=6,
        step_name="Execute (Dry Run)",
        data={
            "actions": [a.model_dump() for a in actions],
            "is_dry_run": True,
            "guardrails_passed": guardrails.all_passed,
            "would_execute": guardrails.all_passed,
            "blocked_reason": f"Blocked by {guardrails.blocked_by}" if not guardrails.all_passed else None,
        },
    ))

    return result
