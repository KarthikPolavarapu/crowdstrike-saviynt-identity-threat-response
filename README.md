# Bi-Directional Integration of CrowdStrike IdP & Saviynt

Closed-loop identity threat detection and response. CrowdStrike Falcon Identity Protection detects an identity threat, this integration scores it, matches it against deterministic policy rules, and drives an automated governance response in Saviynt IGA: account suspension, privileged access revocation, risk-based MFA enforcement, or risk-enriched access certification.

Built as a Northeastern University MS Cybersecurity capstone in collaboration with Kroll.

## The problem

Identity threat detection and identity governance live in different tools owned by different teams. When an identity threat fires, a SOC analyst reads the alert, opens a ticket, and someone on the IAM team eventually suspends the account or revokes access. That handoff is measured in hours. Attackers operate in minutes.

## What this does

```
CrowdStrike Falcon Identity Protection
        |  detections (MITRE ATT&CK mapped)
        v
  Ingestion + normalization        canonical alert model
        |
        v
  Risk scoring                     four tiers (T1 to T4) from severity,
        |                          privilege level, and asset criticality
        v
  Policy engine                    12 deterministic rules with guardrails,
        |                          safety gates, and false-positive handling
        v
  Response orchestration           6-step async pipeline against Saviynt REST APIs
        |
        v
  Saviynt IGA                      suspend, revoke, enforce MFA, trigger certification
        |
        v
  SOC analyst dashboard            real-time correlation, enrichment, action audit trail
```

Key design decisions:

- Deterministic, not ML. Response actions come from explicit policy rules so every automated action is explainable, auditable, and reversible. Guardrails and safety gates prevent runaway automation, for example suspending a break-glass admin account.
- Bi-directional. Saviynt identity context (privilege level, entitlements, certification state) enriches CrowdStrike alerts, and CrowdStrike risk signals drive Saviynt governance actions.
- Risk-tiered. A T4 detection on a privileged account triggers immediate suspension. A T1 anomaly on a standard user gets logged and enriched for the next access review.

## Components

| Path | What it is |
|---|---|
| `backend/pipeline.py` | 6-step async response pipeline (ingest, enrich, score, match policy, act, audit) |
| `backend/rules_engine.py` | 12 deterministic policy rules with guardrails and safety gates |
| `backend/scoring.py` | four-tier identity risk scoring |
| `backend/saviynt_client.py` | Saviynt REST API client (login, user lookup, account actions) |
| `backend/alert_generator.py`, `backend/mock_alerts.py` | simulated CrowdStrike IdP detections mapped to MITRE ATT&CK techniques |
| `frontend/soc.html` | SOC analyst console with live alert feed and response audit trail |
| `frontend/simulation.html` | attack simulation view for demoing the closed loop end to end |
| `docs/` | architecture diagram, data-flow diagram, animated data-flow walkthrough |

## Quick start

Requires Python 3.10+ and a Saviynt tenant (or run with simulated data only).

```bash
git clone https://github.com/KarthikPolavarapu/crowdstrike-saviynt-identity-threat-response.git
cd crowdstrike-saviynt-identity-threat-response
python -m venv venv && source venv/bin/activate
pip install -r requirements.txt

cp .env.example .env   # add your Saviynt tenant URL and credentials
./start_demo.sh
```

Then open:

- SOC console: http://localhost:8000/soc
- Attack simulation: http://localhost:8000/simulation

Without Saviynt credentials the app runs against simulated alert data, which is enough to see the full detection-to-response loop.

## Security notes

- All credentials are supplied via environment variables. Nothing is hardcoded.
- The Saviynt client is read-only except for the explicit response actions, which are logged with full context.
- All alert data in this repository is simulated. Hostnames, users, and detections are synthetic.

## License

MIT
