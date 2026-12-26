# Incident Report: RDP Brute-Force and Account Compromise

**Analyst:** Emmanuel Fakunle
**Date of investigation:** 2026-12-16
**Environment:** Home SOC lab (Wazuh 5.0 SIEM)
**Severity:** High — external credential access led to a successful remote login
**Status:** Closed (lab exercise)

---

## 1. Summary

An attacker host performed an RDP brute-force attack against a monitored
Windows 11 endpoint, cracked the password of a local account, and used it to
establish a remote interactive session. Wazuh detected the failed logons, and
the full attack chain — reconnaissance, brute force, and successful login — was
reconstructed from the collected logs.

Because this was a controlled lab exercise, the "attacker" and "victim" are both
VMs I control. The goal was to validate that the SIEM detects each stage of a
realistic attack and to practice the triage workflow.

---

## 2. Environment

| Host | Role | IP |
|---|---|---|
| Wazuh server (Ubuntu 26.04) | SIEM — indexer, manager, dashboard | 192.168.225.130 |
| WIN-VICTIM1 (Windows 11 Pro) | Monitored endpoint (victim) | 192.168.225.132 |
| Parrot OS | Attacker | 192.168.225.129 |

All hosts run in VMware Workstation on an isolated NAT network. The Windows
endpoint runs the Wazuh agent with Sysmon (SwiftOnSecurity configuration)
forwarding telemetry to the SIEM.

**Note on timestamps:** The attacker tools report time in **UTC**; the Wazuh
dashboard displays the endpoint's local time, which was offset by roughly two
hours during this exercise. Times below are labeled accordingly. For example,
the brute force at 23:20 UTC appears at 15:20 in the dashboard.

---

## 3. Timeline

| Time (dashboard) | Event | Evidence |
|---|---|---|
| 14:49:18 | Local account `labuser` created and added to Remote Desktop Users | Event ID 4720 |
| ~15:13 | Attacker scans the endpoint, finds RDP (3389) open | Nmap |
| 15:20:24 | 7 failed logons for `labuser` from 192.168.225.129 | Event ID 4625 |
| 15:41:38 | Successful RemoteInteractive logon as `labuser` from 192.168.225.129 | Event ID 4624 |
| 15:50:03 | `labuser` deleted (cleanup) | Account deletion alert |

---

## 4. Investigation

### 4.1 Reconnaissance (MITRE ATT&CK T1046 — Network Service Discovery)

The attacker scanned the endpoint and found the Remote Desktop port open:

```
nmap -Pn -p 3389 192.168.225.132
PORT     STATE SERVICE
3389/tcp open  ms-wbt-server
```

An open, internet-reachable RDP port is one of the most common initial-access
vectors for real intrusions.

*Screenshot: `01-nmap-recon.png`*

### 4.2 Brute force (MITRE ATT&CK T1110 — Brute Force)

The attacker ran Hydra against RDP with a small password list. The account's weak
password was cracked in 8 attempts:

```
hydra -l labuser -P passwords.txt rdp://192.168.225.132 -t 1 -V
[3389][rdp] host: 192.168.225.132   login: labuser   password: Summer2026!
1 of 1 target successfully completed, 1 valid password found
```

*Screenshot: `02-hydra-attack.png`*

### 4.3 Detection — failed logons

Wazuh recorded a burst of failed logons matching the attack, all from the
attacker's IP:

| Field | Value |
|---|---|
| Event ID | 4625 (failed logon) |
| Source IP | 192.168.225.129 (attacker) |
| Source host | parrot |
| Target account | labuser |
| Failure code | 0xc000006a |

The failure code **0xc000006a** is significant: it means the **username was valid
and only the password was wrong**. A nonexistent user would return 0xc0000064.
This tells an analyst the attacker already knew a real account name, which raises
the severity. The attacker's hostname (`parrot`) also leaked into the log, a
common way attacking machines identify themselves.

*Screenshot: `03-failed-logon-detail.png`*

### 4.4 Compromise (MITRE ATT&CK T1078 — Valid Accounts)

Using the cracked password, the attacker opened a remote desktop session. Wazuh
recorded the successful logon:

| Field | Value |
|---|---|
| Event ID | 4624 (successful logon) |
| Logon type | RemoteInteractive (type 10 — RDP) |
| Source IP | 192.168.225.129 (attacker) |
| Account | labuser |
| Outcome | success |

A successful RDP logon from the **same IP that just failed seven times** is the
confirmation that the brute force succeeded. In a real SOC this correlation would
trigger immediate escalation.

*Screenshot: `04-successful-rdp-login.png`*

---

## 5. Triage notes (false positives)

Two alerts looked suspicious but were determined to be benign. Documenting them
shows the difference between an alert firing and an actual threat:

- **"Application shim database installed (sdbinst.exe)"** — flagged as possible
  shim persistence (T1546.011), but `sdbinst.exe` ran from `C:\Windows\System32`
  as part of normal Windows activity. Benign.
- **"Registry Run key persistence set"** — flagged as autostart persistence
  (T1547.001), but the registry SID belonged to `labuser` and the events coincided
  with the account's first interactive logon. This was Windows building the user
  profile, not an attacker. Benign.

---

## 6. Impact

An attacker with network access to the endpoint gained an interactive session as
a standard user. From that position, an attacker could enumerate the system,
attempt privilege escalation, and move laterally. The weak password and exposed
RDP service were the enabling conditions.

---

## 7. Recommendations

- **Do not expose RDP** to untrusted networks; place it behind a VPN or require
  Network Level Authentication with an allowlist.
- **Enforce strong passwords** and an account lockout policy so repeated failures
  lock the account.
- **Enable MFA** for remote access.
- **Alert on brute-force patterns** — multiple 4625 events from one source IP
  followed by a 4624 from that same IP — and escalate automatically.
- **Monitor logon type 10** from unexpected source addresses.

---

## 8. Detection coverage

| Stage | MITRE technique | Detected |
|---|---|---|
| Port scan | T1046 Network Service Discovery | Via attacker tooling (not endpoint-visible) |
| Brute force | T1110 Brute Force | Yes — 4625 failures |
| Valid account use | T1078 Valid Accounts | Yes — 4624 RemoteInteractive |

**Gap identified:** Windows did not lock the account, and no single correlated
"brute force detected" rule fired on the 4625 burst — the failures were visible
individually. A custom Wazuh rule that groups repeated 4625s from one source into
one high-severity alert would improve detection. This is a planned next step.
