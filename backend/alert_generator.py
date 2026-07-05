"""Dynamic random alert generator using data pools — zero hardcoded outcomes.

Every generated alert is unique and feeds into the same run_pipeline() that
handles the 8 pre-built scenarios, proving the pipeline is fully dynamic.
"""

from __future__ import annotations

import random
import uuid
from datetime import datetime, timezone, timedelta

from backend.models import CrowdStrikeAlert, Severity


# ── MITRE Technique Pool (18 techniques, 9 tactic categories) ───────────────

TECHNIQUE_POOL: list[dict] = [
    # Credential Access
    {"id": "T1003.006", "name": "OS Credential Dumping: DCSync", "tactic": "Credential Access",
     "detection": "DCSync Attack Detected", "desc": "Replication request from non-domain-controller host. Source account issued DRS GetNCChanges to extract password hashes.",
     "lateral": True, "priv_esc": True},
    {"id": "T1110.001", "name": "Brute Force: Password Guessing", "tactic": "Credential Access",
     "detection": "Brute Force Login Attempt", "desc": "Multiple failed login attempts followed by successful authentication. Source IP outside normal range.",
     "lateral": False, "priv_esc": False},
    {"id": "T1558.003", "name": "Steal or Forge Kerberos Tickets: Kerberoasting", "tactic": "Credential Access",
     "detection": "Kerberoasting Activity Detected", "desc": "Abnormal volume of TGS requests for service accounts with SPNs. Potential offline password cracking attempt.",
     "lateral": False, "priv_esc": False},
    # Persistence
    {"id": "T1098", "name": "Account Manipulation", "tactic": "Persistence",
     "detection": "Unauthorized Account Modification", "desc": "Account permissions modified outside of change management window. Bulk changes across multiple systems detected.",
     "lateral": False, "priv_esc": True},
    {"id": "T1136.001", "name": "Create Account: Local Account", "tactic": "Persistence",
     "detection": "Suspicious Local Account Creation", "desc": "New local administrator account created on critical server. Creation occurred outside business hours via remote session.",
     "lateral": False, "priv_esc": True},
    # Lateral Movement
    {"id": "T1021.001", "name": "Remote Services: Remote Desktop Protocol", "tactic": "Lateral Movement",
     "detection": "Anomalous RDP Session Detected", "desc": "RDP connection from unexpected source to high-value target. Session initiated from non-admin workstation.",
     "lateral": True, "priv_esc": False},
    {"id": "T1021.002", "name": "Remote Services: SMB/Windows Admin Shares", "tactic": "Lateral Movement",
     "detection": "SMB Lateral Movement Detected", "desc": "Administrative share access from non-standard host. PsExec-style remote execution pattern identified.",
     "lateral": True, "priv_esc": False},
    # Privilege Escalation
    {"id": "T1078.002", "name": "Valid Accounts: Domain Accounts", "tactic": "Privilege Escalation",
     "detection": "Domain Account Privilege Escalation", "desc": "Domain account used interactively to access management console. Usage pattern suggests unauthorized privilege elevation.",
     "lateral": False, "priv_esc": True},
    {"id": "T1548.002", "name": "Abuse Elevation Control: Bypass UAC", "tactic": "Privilege Escalation",
     "detection": "UAC Bypass Attempt Detected", "desc": "Process attempted to bypass User Account Control via known elevation technique. Fileless execution pattern observed.",
     "lateral": False, "priv_esc": True},
    # Initial Access
    {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access",
     "detection": "Impossible Travel Login", "desc": "Authentication from two geographically distant locations within timeframe insufficient for physical travel.",
     "lateral": False, "priv_esc": False},
    {"id": "T1566.001", "name": "Phishing: Spearphishing Attachment", "tactic": "Initial Access",
     "detection": "Spearphishing Attachment Opened", "desc": "User opened email attachment containing embedded macro. Payload initiated outbound connection to external C2 infrastructure.",
     "lateral": False, "priv_esc": False},
    # Execution
    {"id": "T1204", "name": "User Execution", "tactic": "Execution",
     "detection": "Suspicious Binary Execution", "desc": "User downloaded and executed unsigned binary from external source. File not recognized by endpoint protection signatures.",
     "lateral": False, "priv_esc": False},
    {"id": "T1059.001", "name": "Command and Scripting Interpreter: PowerShell", "tactic": "Execution",
     "detection": "Malicious PowerShell Execution", "desc": "Encoded PowerShell command executed with execution policy bypass. Command pattern matches known attack framework signatures.",
     "lateral": False, "priv_esc": False},
    # Defense Evasion
    {"id": "T1078.001", "name": "Valid Accounts: Default Accounts", "tactic": "Defense Evasion",
     "detection": "Default Account Activity", "desc": "Default or shared account authenticated from unexpected host. Activity logged for audit trail.",
     "lateral": False, "priv_esc": False},
    {"id": "T1070.001", "name": "Indicator Removal: Clear Windows Event Logs", "tactic": "Defense Evasion",
     "detection": "Event Log Clearing Detected", "desc": "Windows Security Event Log cleared on critical server. Action performed by non-standard account during active incident investigation.",
     "lateral": False, "priv_esc": True},
    # Command and Control
    {"id": "T1090.003", "name": "Proxy: Multi-hop Proxy", "tactic": "Command and Control",
     "detection": "Anonymizing Proxy Connection", "desc": "Connection from IP associated with known anonymizing VPN or TOR exit node. Anomalous for this account's normal behavior pattern.",
     "lateral": False, "priv_esc": False},
    {"id": "T1071.001", "name": "Application Layer Protocol: Web Protocols", "tactic": "Command and Control",
     "detection": "Suspicious HTTPS Beaconing", "desc": "Periodic HTTPS connections to low-reputation domain. Traffic pattern consistent with command-and-control beaconing activity.",
     "lateral": False, "priv_esc": False},
    # Collection
    {"id": "T1005", "name": "Data from Local System", "tactic": "Collection",
     "detection": "Mass File Access Detected", "desc": "Account accessed abnormal volume of files on shared drives. Access pattern inconsistent with normal job function.",
     "lateral": False, "priv_esc": False},
]


# ── Username Pool (60% known Saviynt / 40% unknown) ────────────────────────

KNOWN_USERS = ["admin", "Sav_Testuser1", "Sav_Testuser10", "Dhruv.Sharma", "Abel Tuter"]
UNKNOWN_USERS = ["jsmith_ext", "contractor.mike", "temp.analyst", "r.chen.vendor"]


# ── Hostname Pool ───────────────────────────────────────────────────────────

HOSTNAMES = [
    "DC01.corp.local", "DC02.corp.local", "WS-FIN-07", "WS-FIN-12",
    "WS-LOBBY-03", "WS-HR-05", "WS-DEV-09", "WS-DEV-14",
    "MGMT-SRV-01", "MGMT-SRV-02", "BKP-SRV-02", "BKP-SRV-04",
    "PRINT-SRV-01", "FILE-SRV-03", "APP-SRV-01", "APP-SRV-02",
    "SQL-SRV-01", "REMOTE-VPN", "VPN-GW-01", "EXCH-SRV-01",
]


# ── Severity Weights + Confidence Ranges ────────────────────────────────────

SEVERITY_WEIGHTS = [
    (Severity.CRITICAL, 0.10),
    (Severity.HIGH, 0.25),
    (Severity.MEDIUM, 0.35),
    (Severity.LOW, 0.25),
    (Severity.INFORMATIONAL, 0.05),
]

CONFIDENCE_RANGES: dict[Severity, tuple[float, float]] = {
    Severity.CRITICAL: (0.80, 0.98),
    Severity.HIGH: (0.65, 0.90),
    Severity.MEDIUM: (0.45, 0.75),
    Severity.LOW: (0.25, 0.55),
    Severity.INFORMATIONAL: (0.15, 0.40),
}


# ── Generator Functions ─────────────────────────────────────────────────────

def _pick_severity() -> Severity:
    """Weighted random severity selection."""
    sevs, weights = zip(*SEVERITY_WEIGHTS)
    return random.choices(sevs, weights=weights, k=1)[0]


def _pick_username() -> str:
    """60% chance known Saviynt user, 40% random unknown."""
    if random.random() < 0.60:
        return random.choice(KNOWN_USERS)
    return random.choice(UNKNOWN_USERS)


def _random_internal_ip() -> str:
    """Random 10.x.x.x internal IP."""
    return f"10.{random.randint(0, 255)}.{random.randint(1, 254)}.{random.randint(1, 254)}"


def _recent_timestamp() -> str:
    """ISO 8601 timestamp within the last 24 hours."""
    now = datetime.now(timezone.utc)
    delta = timedelta(seconds=random.randint(0, 86400))
    return (now - delta).strftime("%Y-%m-%dT%H:%M:%SZ")


def generate_alert() -> CrowdStrikeAlert:
    """Produce one random CrowdStrike alert from data pools."""
    technique = random.choice(TECHNIQUE_POOL)
    severity = _pick_severity()
    lo, hi = CONFIDENCE_RANGES[severity]
    confidence = round(random.uniform(lo, hi), 2)
    username = _pick_username()
    hostname = random.choice(HOSTNAMES)

    return CrowdStrikeAlert(
        alert_id=f"CS-{datetime.now(timezone.utc).strftime('%Y')}-GEN-{uuid.uuid4().hex[:6].upper()}",
        detection_name=technique["detection"],
        technique_id=technique["id"],
        technique_name=technique["name"],
        tactic=technique["tactic"],
        severity=severity,
        source_account_name=username,
        source_hostname=hostname,
        source_ip=_random_internal_ip(),
        timestamp=_recent_timestamp(),
        description=f"{technique['desc']} Account: '{username}' on host {hostname}.",
        is_lateral_movement=technique["lateral"],
        is_privilege_escalation=technique["priv_esc"],
        confidence=confidence,
    )


def generate_batch(n: int = 5) -> list[CrowdStrikeAlert]:
    """Produce n random alerts for the alert feed."""
    return [generate_alert() for _ in range(n)]
