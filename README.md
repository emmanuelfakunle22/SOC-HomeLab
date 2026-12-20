# Home SOC Lab — Wazuh SIEM with Detection Engineering

A home security operations center built to practice the core SOC analyst
workflow: collect endpoint telemetry, simulate real attacks, detect them, and
investigate the alerts the way an analyst would on the job.

---

## Overview

This lab deploys a [Wazuh](https://wazuh.com) 5.0 SIEM, enrolls a monitored
Windows endpoint with Sysmon telemetry, and uses a Parrot OS attacker to run
adversary techniques against it. Each attack is mapped to the
[MITRE ATT&CK](https://attack.mitre.org) framework, detected in the SIEM, and
documented in an incident report.

Everything runs locally in VMware Workstation on an isolated network.

---

## Architecture

| Host | Role | OS |
|---|---|---|
| Wazuh server | SIEM (indexer, manager, dashboard) | Ubuntu 26.04 |
| WIN-VICTIM1 | Monitored endpoint (victim) | Windows 11 Pro |
| Attacker | Adversary simulation | Parrot OS |

```
   Parrot OS  ──attacks──▶  Windows 11 (WIN-VICTIM1)
  (attacker)                 │
                             │ Wazuh agent + Sysmon
                             ▼
                      Wazuh server (Ubuntu)
                   indexer · manager · dashboard
```

All three VMs sit on an isolated NAT network, so no traffic touches the host
network.

---

## How it works

1. **Sysmon** on the Windows endpoint records detailed activity — process
   creation, network connections, registry and file changes.
2. The **Wazuh agent** forwards those logs, plus the Windows security log, to the
   Wazuh manager.
3. The **manager** evaluates each event against detection rules and raises alerts
   with a severity level and MITRE ATT&CK technique.
4. Alerts surface in the **dashboard**, where they are triaged and investigated.

---

## Skills demonstrated

- Deploying and configuring a SIEM (Wazuh indexer, manager, dashboard)
- Enrolling endpoints and forwarding Sysmon telemetry
- Adversary simulation (Nmap, Hydra) mapped to MITRE ATT&CK
- Alert triage, including distinguishing true positives from false positives
- Log analysis and attack-chain reconstruction across time zones
- Writing incident reports
- Troubleshooting (install failures, agent enrollment, log forwarding)

---

## Attack scenarios

| # | Scenario | MITRE techniques | Report |
|---|---|---|---|
| 1 | RDP brute force → account compromise | T1046, T1110, T1078 | [rdp-bruteforce.md](incident-reports/rdp-bruteforce.md) |

*(More scenarios in progress.)*

---

## Repository layout

```
soc-home-lab/
├── README.md
├── screenshots/
└── incident-reports/
    └── rdp-bruteforce.md
```

---

## Key takeaways

- **Detection isn't the same as a threat.** Several benign Windows actions fired
  "persistence" alerts; triaging them is as important as catching real attacks.
- **Correlation beats single events.** A burst of failed logons followed by a
  success from the same IP tells a story that no single log line does.
- **Gaps are findings too.** Scenario 1 exposed a missing brute-force correlation
  rule, which is a planned detection-engineering improvement.

---

## Custom detection engineering

Beyond using Wazuh's built-in detections, this lab includes a custom
brute-force alert built for Wazuh 5.0's new engine.

**The problem:** Wazuh 5.0 removed native rule correlation (the 4.x
`frequency`/`timeframe` XML approach no longer applies), so individual failed
logons were detected but never correlated into a single "brute force" alert.

**The solution:** a per-bucket OpenSearch Alerting monitor that counts failed
logons (`event.code: 4625`) per source over a 5-minute window and fires one
severity-1 alert, mapped to MITRE ATT&CK T1110.

**The debugging:** the monitor initially never fired despite the query matching
21 events. Ruled out clock skew with `timedatectl`, then a raw aggregation query
in Dev Tools revealed 21 hits but zero buckets — the monitor grouped on
`agent.name`, which is empty in Wazuh 5.0 (the value lives at
`wazuh.agent.name`). A composite aggregation drops any document missing a
group-by field, so the trigger had nothing to evaluate. Regrouping on a
populated field fixed it.

Full write-up: [custom-detection-bruteforce.md]

## Next steps

- [ ] Add a custom Wazuh rule that correlates repeated failed logons into one
      high-severity brute-force alert
- [ ] Persistence scenario (hidden admin account)
- [ ] Enroll a Linux endpoint and run an SSH brute-force scenario
