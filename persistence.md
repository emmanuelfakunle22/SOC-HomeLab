# Incident Report: Post-Compromise Persistence

**Analyst:** Emmanuel Fakunle
**Date of investigation:** 2026-12-19
**Environment:** Home SOC lab (Wazuh 5.0 SIEM)
**Severity:** High — attacker established multiple persistence mechanisms, including a privileged backdoor account
**Status:** Closed (lab exercise)

---

## 1. Summary

Following the account compromise in
[Scenario 1](rdp-bruteforce.md), the attacker established persistence on the
Windows endpoint using three independent techniques: a hidden local
administrator account, a registry Run key, and a scheduled task. All three were
detected by Wazuh through Windows security logs and Sysmon telemetry.

Each mechanism used a legitimate-sounding name to blend in. The investigation
focused on separating these true positives from the routine Windows noise that
looks similar.

---

## 2. Environment

| Host | Role | IP |
|---|---|---|
| Wazuh server (Ubuntu 26.04) | SIEM | 192.168.225.130 |
| WIN-VICTIM1 (Windows 11 Pro) | Monitored endpoint | 192.168.225.132 |

The attack was executed locally on the endpoint, simulating an attacker who
already has access (the outcome of Scenario 1).

**Note on timestamps:** The Wazuh dashboard displays the endpoint's local time,
which was offset from the analyst's local time by roughly two hours during this
exercise.

---

## 3. Timeline

| Time (dashboard) | Event | Evidence |
|---|---|---|
| 05:30:54 | Hidden admin account `svc_update` created | Event ID 4720 |
| 05:30:54 | `svc_update` added to Administrators | Event ID 4732 |
| 05:30:54 | Run key `Updater` set to `C:\Windows\Temp\evil.exe` | Sysmon Event ID 13 |
| 05:31:04 | Scheduled task `WindowsUpdateCheck` created | Sysmon Event ID 1 |

---

## 4. Investigation

### 4.1 Hidden administrator account (MITRE T1136.001 + T1098)

The attacker created a local account named `svc_update` — chosen to resemble a
service account — and added it to the Administrators group.

**Account creation (Event ID 4720):**

| Field | Value |
|---|---|
| New account | svc_update |
| Created by | emman |
| Host | WindowVictim1 |

*Screenshot: `persist-01-account-created.png`*

**Privilege grant (Event ID 4732):**

| Field | Value |
|---|---|
| Group | Administrators (S-1-5-32-544) |
| Member added | svc_update |
| Added by | emman |

*Screenshot: `persist-02-added-to-admins.png`*

> **Triage note:** A first 4732 event fired at the same moment showing the account
> added to the **Users** group (S-1-5-32-545). That is automatic at account
> creation and is not meaningful. The event ID alone is not enough — the target
> group determines whether a 4732 is routine or a privilege escalation. Alerting
> should filter 4732 to privileged groups (Administrators, Remote Desktop Users,
> etc.) to avoid drowning in noise.

### 4.2 Registry Run key (MITRE T1547.001)

The attacker set a Run key so a payload executes at every user logon. Sysmon
captured it:

| Field | Value |
|---|---|
| Event | Sysmon ID 13 (registry value set) |
| Registry path | `HKLM\...\CurrentVersion\Run\Updater` |
| Value data | `C:\Windows\Temp\evil.exe` |
| Set by process | `C:\Windows\System32\reg.exe` |

The Sysmon rule tagged this as a Run key persistence technique.

*Screenshot: `persist-03-runkey.png`*

> **Triage note:** In Scenario 1, a nearly identical Run key event was a **false
> positive** (Windows creating a user profile at first logon). This one is a
> **true positive**. The difference is entirely in the data: the value points at
> `C:\Windows\Temp\evil.exe`, not a legitimate Windows path. The same alert can
> mean opposite things depending on what the value contains.

### 4.3 Scheduled task (MITRE T1053.005)

The attacker created a scheduled task that runs at every logon as SYSTEM. Sysmon
process-creation telemetry captured the full command line:

```
schtasks /create /tn WindowsUpdateCheck /tr C:\Windows\Temp\evil.exe /sc onlogon /ru SYSTEM /f
```

| Flag | Value | Meaning |
|---|---|---|
| `/tn` | WindowsUpdateCheck | Legitimate-sounding task name |
| `/tr` | C:\Windows\Temp\evil.exe | Payload to run (Temp = suspicious) |
| `/sc` | onlogon | Triggers at every logon (persistence) |
| `/ru` | SYSTEM | Runs with highest privilege |

The full command line is strong evidence because it shows the attacker's intent,
not just that a task was created.

*Screenshot: `persist-04-schtask.png`*

---

## 5. Common thread — hiding in plain sight

All three mechanisms used names that mimic Windows components: `svc_update`,
`Updater`, `WindowsUpdateCheck`. The consistent tells were:

- **Location** — payloads in `C:\Windows\Temp`, not `System32`.
- **Context** — new admin account and autostart entries appearing together, right
  after a compromise.
- **Privilege** — tasks and accounts running as SYSTEM or Administrator with no
  change-management record.

An attacker rarely relies on one persistence method; finding one should prompt a
hunt for the others.

---

## 6. Impact

The attacker secured durable, high-privilege access that would survive a password
reset or reboot. The hidden admin account alone is a full backdoor; the Run key
and scheduled task are redundant footholds that re-establish a payload on every
logon.

---

## 7. Recommendations

- **Audit local administrators** regularly and alert on any new member of the
  Administrators group.
- **Monitor autostart locations** (Run/RunOnce keys, scheduled tasks, Startup
  folder) for new entries, especially those pointing at Temp or user-writable
  paths.
- **Baseline scheduled tasks** and alert on new ones that run as SYSTEM at logon.
- **Treat `C:\Windows\Temp` and similar paths as high-risk** execution sources.
- **Correlate persistence with prior events** — these entries following a logon
  from a known-bad IP should raise severity automatically.

---

## 8. Detection coverage

| Technique | MITRE ID | Detected | Source |
|---|---|---|---|
| Create local account | T1136.001 | Yes | Event ID 4720 |
| Add to admin group | T1098 | Yes | Event ID 4732 |
| Registry Run key | T1547.001 | Yes | Sysmon ID 13 |
| Scheduled task | T1053.005 | Yes | Sysmon ID 1 |

All four persistence techniques were detected. The main gap is correlation: each
fired as an individual event rather than a single grouped "multiple persistence
mechanisms created" alert. Grouping these — and tying them back to the Scenario 1
compromise — is a planned detection-engineering improvement.
