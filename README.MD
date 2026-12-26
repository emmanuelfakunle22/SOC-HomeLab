# Home SOC Lab — SIEM Deployment & Threat Detection

A self-built security operations lab: a Wazuh SIEM collecting telemetry
from Windows and Linux endpoints, with simulated attacks run from a
Parrot OS attacker and each attack documented as an incident report.
Built to practice the core SOC analyst workflow end to end — deploy
sensors, generate real attacker activity, hunt it in the SIEM, and
write it up.

---

## Architecture

![Lab network topology](network-topology.png)

---

## How it works

- **Wazuh 5.0** ingests and normalizes endpoint telemetry into the
  Wazuh Common Schema and surfaces it in the dashboard for hunting.
- **Windows endpoint** runs **Sysmon** (SwiftOnSecurity config) plus the
  Wazuh agent, forwarding the Sysmon operational channel and Windows
  Security log.
- **Linux endpoint** runs the Wazuh agent, forwarding `auth`/PAM events.
- **Attacks** are launched from **Parrot OS** and hunted in the SIEM,
  then written up as incident reports mapped to MITRE ATT&CK.

---

## Scenarios

| # | Scenario | MITRE ATT&CK | Report |
|---|----------|--------------|--------|
| 1 | RDP brute force & login (Windows) | T1046, T1110, T1078 | [rdp-bruteforce.md](incident-reports/rdp-bruteforce.md) |
| 2 | Post-compromise persistence (Windows) | T1136.001, T1098, T1547.001, T1053.005 | [persistence.md](incident-reports/persistence.md) |
| 3 | Custom brute-force detection (Wazuh 5.0 Alerting) | T1110 | [custom-detection-bruteforce.md](incident-reports/custom-detection-bruteforce.md) |
| 4 | SSH brute force & compromise (Linux) | T1110.001, T1021.004, T1078 | [ssh-bruteforce.md](incident-reports/ssh-bruteforce.md) |

---

## Skills demonstrated

- SIEM deployment and agent enrollment (Windows + Linux)
- Endpoint telemetry with Sysmon and PAM/auth logging
- Attack simulation: network recon, credential brute force, persistence
- Threat hunting and log analysis in the Wazuh Common Schema
- **Detection engineering** — built a custom per-bucket OpenSearch
  Alerting monitor to close a correlation gap in Wazuh 5.0
- Incident documentation and MITRE ATT&CK mapping

---

## Key takeaways

- **Wazuh 5.0 does not natively correlate failed-login bursts into a
  brute-force alert** — confirmed on both Windows (RDP, event 4625) and
  Linux (SSH, PAM auth failures). Each failure logs only as a
  low-severity event.
- A single **custom per-bucket Alerting monitor** pattern closes this
  gap across both platforms — filter on the failed-auth event, group on
  a keyword field, and alert when the count crosses a threshold in a
  short window.
- The highest-fidelity signal of a successful brute force is a
  **successful login immediately following a failure burst from the same
  source IP**.

---

## Repository layout

```
soc-home-lab/
├── README.md
├── incident-reports/
│   ├── rdp-bruteforce.md
│   ├── persistence.md
│   ├── custom-detection-bruteforce.md
│   └── ssh-bruteforce.md
└── screenshots/
```

---

## Lab environment

| Role | Host | OS |
|------|------|-----|
| SIEM | Wazuh 5.0 all-in-one | Ubuntu Server |
| Victim | WIN-VICTIM1 | Windows 11 Pro |
| Victim | ubuntu-victim2 | Ubuntu 26.04 LTS |
| Attacker | Parrot OS | Parrot Security |

All hosts on an isolated VMware NAT network (192.168.225.0/24).
