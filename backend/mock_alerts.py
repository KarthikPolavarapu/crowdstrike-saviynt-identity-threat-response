"""8 pre-built CrowdStrike alert payloads (2 per UC).

Usernames will be patched at runtime if real Saviynt users are found.
Default usernames are common demo accounts.
"""

from backend.models import CrowdStrikeAlert, Severity, Scenario, ResponseTier

# ── UC1: Compromised Credentials → Global Access Suspension ──────────────────

UC1_1_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC1-001",
    detection_name="DCSync Attack Detected",
    technique_id="T1003.006",
    technique_name="OS Credential Dumping: DCSync",
    tactic="Credential Access",
    severity=Severity.CRITICAL,
    source_account_name="admin",
    source_hostname="DC01.corp.local",
    source_ip="10.0.1.50",
    timestamp="2026-03-31T02:14:33Z",
    description="Replication request from non-domain-controller host detected. "
                "Source account 'admin' issued DRS GetNCChanges to extract password hashes. "
                "High confidence credential theft in progress.",
    is_lateral_movement=True,
    is_privilege_escalation=True,
    confidence=0.97,
)

UC1_2_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC1-002",
    detection_name="Brute Force Success",
    technique_id="T1110.001",
    technique_name="Brute Force: Password Guessing",
    tactic="Credential Access",
    severity=Severity.HIGH,
    source_account_name="Sav_Testuser1",
    source_hostname="WS-LOBBY-03",
    source_ip="192.168.5.22",
    timestamp="2026-03-31T08:45:12Z",
    description="427 failed login attempts followed by successful authentication for 'Sav_Testuser1' (Carl Harrison). "
                "Source IP associated with guest WiFi segment. Likely credential compromise.",
    is_lateral_movement=False,
    is_privilege_escalation=False,
    confidence=0.88,
)

# ── UC2: Privileged Access Abuse → Admin Rights Revocation ───────────────────

UC2_1_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC2-001",
    detection_name="After-Hours Admin Bulk Changes",
    technique_id="T1098",
    technique_name="Account Manipulation",
    tactic="Persistence",
    severity=Severity.HIGH,
    source_account_name="admin",
    source_hostname="MGMT-SRV-01",
    source_ip="10.0.2.15",
    timestamp="2026-03-31T03:22:47Z",
    description="Admin account performed 847 permission changes across 12 systems between 02:00-03:30. "
                "Activity pattern inconsistent with change management windows. "
                "Potential insider threat or compromised admin session.",
    is_lateral_movement=False,
    is_privilege_escalation=True,
    confidence=0.82,
)

UC2_2_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC2-002",
    detection_name="Privilege Escalation via Service Account",
    technique_id="T1078.002",
    technique_name="Valid Accounts: Domain Accounts",
    tactic="Privilege Escalation",
    severity=Severity.MEDIUM,
    source_account_name="Dhruv.Sharma",
    source_hostname="BKP-SRV-02",
    source_ip="10.0.3.44",
    timestamp="2026-03-31T14:11:05Z",
    description="Account 'Dhruv.Sharma' used interactively to access management console. "
                "Account granted temporary break-glass elevation 2 hours ago. "
                "Usage pattern suggests human operator, not automated process.",
    is_lateral_movement=False,
    is_privilege_escalation=True,
    confidence=0.71,
)

# ── UC3: Risk-Based Auth → Dynamic MFA ───────────────────────────────────────

UC3_1_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC3-001",
    detection_name="Impossible Travel Detected",
    technique_id="T1078",
    technique_name="Valid Accounts",
    tactic="Initial Access",
    severity=Severity.MEDIUM,
    source_account_name="Sav_Testuser1",
    source_hostname="REMOTE-VPN",
    source_ip="185.220.101.33",
    timestamp="2026-03-31T11:30:00Z",
    description="User 'Sav_Testuser1' (Carl Harrison) authenticated from New York (10:15 UTC) then from Bucharest (11:30 UTC). "
                "75-minute gap insufficient for physical travel. Possible credential sharing or theft.",
    is_lateral_movement=False,
    is_privilege_escalation=False,
    confidence=0.65,
)

UC3_2_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC3-002",
    detection_name="Anonymizing VPN Login",
    technique_id="T1090.003",
    technique_name="Proxy: Multi-hop Proxy",
    tactic="Command and Control",
    severity=Severity.LOW,
    source_account_name="admin",
    source_hostname="VPN-GW-01",
    source_ip="104.244.76.13",
    timestamp="2026-03-31T09:05:22Z",
    description="Login from IP associated with known anonymizing VPN provider (TOR exit node). "
                "User 'admin' normally authenticates from corporate IP range. "
                "Anomalous but not confirmed malicious.",
    is_lateral_movement=False,
    is_privilege_escalation=False,
    confidence=0.55,
)

# ── UC4: Enriched Access Certification ───────────────────────────────────────

UC4_1_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC4-001",
    detection_name="Low Severity Policy Violation",
    technique_id="T1204",
    technique_name="User Execution",
    tactic="Execution",
    severity=Severity.LOW,
    source_account_name="Abel Tuter",
    source_hostname="WS-FIN-07",
    source_ip="10.0.10.88",
    timestamp="2026-03-31T15:20:00Z",
    description="User downloaded and executed unsigned binary from external source. "
                "File scanned clean by AV. Low confidence threat, flagged for policy review "
                "ahead of upcoming quarterly access certification.",
    is_lateral_movement=False,
    is_privilege_escalation=False,
    confidence=0.35,
)

UC4_2_ALERT = CrowdStrikeAlert(
    alert_id="CS-2026-UC4-002",
    detection_name="Informational: Shared Account Activity",
    technique_id="T1078.001",
    technique_name="Valid Accounts: Default Accounts",
    tactic="Defense Evasion",
    severity=Severity.INFORMATIONAL,
    source_account_name="Sav_Testuser10",
    source_hostname="PRINT-SRV-01",
    source_ip="10.0.4.12",
    timestamp="2026-03-31T06:00:00Z",
    description="Account 'Sav_Testuser10' (Christian Hernandez, inactive) logged in from unexpected host. "
                "Routine activity but logged for audit trail. "
                "Recommend inclusion in next certification cycle.",
    is_lateral_movement=False,
    is_privilege_escalation=False,
    confidence=0.25,
)

# ── Registry ─────────────────────────────────────────────────────────────────

ALERTS: dict[str, CrowdStrikeAlert] = {
    "uc1_1": UC1_1_ALERT,
    "uc1_2": UC1_2_ALERT,
    "uc2_1": UC2_1_ALERT,
    "uc2_2": UC2_2_ALERT,
    "uc3_1": UC3_1_ALERT,
    "uc3_2": UC3_2_ALERT,
    "uc4_1": UC4_1_ALERT,
    "uc4_2": UC4_2_ALERT,
}

SCENARIOS: list[Scenario] = [
    # Scores are dynamic — driven by live Saviynt enrichment data
    Scenario(
        id="uc1_1", use_case="UC1", title="DCSync Attack on Admin",
        description="Critical credential dumping attack targeting privileged admin account. "
                    "Full lockout expected.",
        expected_score=100, expected_rule="R-04", expected_tier=ResponseTier.T1,
    ),
    Scenario(
        id="uc1_2", use_case="UC1", title="Brute Force on Carl Harrison",
        description="Successful brute force login from guest WiFi targeting Carl Harrison (Operations Manager). "
                    "Targeted suspension expected.",
        expected_score=74, expected_rule="R-06", expected_tier=ResponseTier.T2,
    ),
    Scenario(
        id="uc2_1", use_case="UC2", title="After-Hours Admin Bulk Changes",
        description="Admin account making hundreds of permission changes at 3 AM. "
                    "Admin privileges revocation expected.",
        expected_score=72, expected_rule="R-07", expected_tier=ResponseTier.T2,
    ),
    Scenario(
        id="uc2_2", use_case="UC2", title="Privilege Escalation via Service Account",
        description="Service account used interactively during break-glass window. "
                    "SOC notification expected.",
        expected_score=33, expected_rule="R-08", expected_tier=ResponseTier.T3,
    ),
    Scenario(
        id="uc3_1", use_case="UC3", title="Impossible Travel Login",
        description="User logs in from two countries 75 minutes apart. "
                    "MFA step-up expected.",
        expected_score=46, expected_rule="R-10", expected_tier=ResponseTier.T3,
    ),
    Scenario(
        id="uc3_2", use_case="UC3", title="Login from Anonymizing VPN",
        description="Admin authenticates from TOR exit node. "
                    "Manager approval workflow expected.",
        expected_score=30, expected_rule="R-09", expected_tier=ResponseTier.T3,
    ),
    Scenario(
        id="uc4_1", use_case="UC4", title="Low-Severity Alert Before Certification",
        description="Minor policy violation ahead of quarterly review. "
                    "Enrich only — add context to certification.",
        expected_score=12, expected_rule="R-01", expected_tier=ResponseTier.T4,
    ),
    Scenario(
        id="uc4_2", use_case="UC4", title="Shared Account Informational Alert",
        description="Inactive user account logged from unexpected host. "
                    "Enrich only — flag for audit.",
        expected_score=28, expected_rule="R-01", expected_tier=ResponseTier.T4,
    ),
]
