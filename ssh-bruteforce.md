# Incident Report — SSH Brute Force & Account Compromise (Linux)

**Scenario 4 — Home SOC Lab**
**Analyst:** Emmanuel Fakunle
**Date of activity:** 2026-12-25
**Severity:** High (successful compromise)
**Status:** Closed — contained in lab

---

## 1. Summary

An external host conducted an SSH password-guessing attack against a
Linux server in the environment and successfully authenticated to a
local user account. Over roughly eight seconds the attacker submitted
nine credential pairs against the `emman` account; eight failed and the
ninth succeeded, giving the attacker an interactive SSH session on the
host.

The Wazuh agent on the target forwarded every authentication event, so
the full attack chain — the burst of failures followed by the
successful login — is visible in the SIEM. As with the earlier RDP
scenario, Wazuh 5.0 recorded each failed attempt as an individual
low-severity event but produced **no native correlated "brute force"
alert**, confirming the same detection gap exists on Linux.

---

## 2. Environment

| Role | Host | IP | Notes |
|------|------|----|-------|
| SIEM | Wazuh 5.0 (all-in-one) | 192.168.225.130 | Indexer + manager + dashboard |
| Victim | ubuntu-victim2 (Ubuntu 26.04 LTS) | 192.168.225.133 | Wazuh agent 003, OpenSSH server |
| Attacker | Parrot OS | 192.168.225.129 | Hydra v9.5 |

Network: VMware NAT, 192.168.225.0/24.

---

## 3. Timeline (UTC)

| Time | Event |
|------|-------|
| 20:56:54 | Hydra begins attack against `ssh://192.168.225.133` (account `emman`) |
| 20:56:55 – 20:57:02 | Eight failed authentication attempts logged (`pam_unix(sshd:auth): authentication failure`) |
| 20:57:02 | Ninth password (`2334`) accepted — successful authentication |
| 20:57:02 | Hydra reports `1 valid password found` and exits |

All events were forwarded to Wazuh in near real time (dashboard local
time 14:56–14:57 CST).

---

## 4. Investigation

### 4.1 Reconnaissance / access vector
The target was running OpenSSH on the default TCP port 22, reachable
from the attacker host. No account lockout policy was configured on the
local account, which allowed rapid, uninterrupted guessing.

### 4.2 Brute force — T1110.001 (Password Guessing)
Wazuh recorded a dense burst of **"Failed authentication attempt -
emman"** events (rule level *low*) within a two-second window,
interleaved with **"SSH connection closed before authentication"**
events — the signature of an automated tool opening and tearing down
connections as it cycles a wordlist.

Representative raw event (`event.original`):

```
Dec 25 20:56:55 emman-VMware-Virtual-Platform sshd-session[11474]:
pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0
tty=ssh ruser= rhost=192.168.225.129 user=emman
```

Key normalized fields:

| Field | Value |
|-------|-------|
| `event.action` | authentication-failure |
| `event.category` | authentication |
| `event.dataset` | system-auth |
| `event.outcome` | failure |
| `related.ip` | 192.168.225.129 |
| `process.name` | sshd-session |
| `user` | emman |

The `related.ip` field attributes every failure to the attacker at
**192.168.225.129**.

### 4.3 Compromise — T1021.004 (SSH) / T1078 (Valid Accounts)
Immediately following the failures, Wazuh logged **"Successful user
authentication - emman"** (level *informational*) from the same source
IP. This marks the transition from attempted access to a valid,
authenticated SSH session. The password that succeeded (`2334`) was a
weak four-character value, which is why the account fell on the ninth
guess.

Once authenticated, the attacker holds the privileges of `emman` and
can establish persistence, move laterally, or escalate — none of which
was performed in this lab run.

---

## 5. Triage notes

- **"SSH connection closed before authentication"** events are not a
  separate attack; they are the normal byproduct of Hydra's parallel
  connection handling (`-t 4`). They are useful corroboration that the
  failures came from an automated tool rather than a human typo.
- The successful login is only *informational* severity by default.
  In isolation it looks benign — its significance comes entirely from
  the preceding failure burst from the same `related.ip`. This is
  exactly why correlation matters (see §7).

---

## 6. Impact

- Confirmed compromise of a standard Linux user account via a weak
  password.
- Attacker obtained an interactive shell on the host.
- No lockout or rate limiting slowed the attack; compromise took under
  ten seconds.

---

## 7. Detection coverage & gap

**What Wazuh caught natively:** every individual failed authentication,
the attacker source IP, the targeted username, and the successful
login — all normalized and searchable.

**The gap:** a search for any correlated alert
(`wazuh.rule.title: *brute*`) returned **nothing**. Wazuh 5.0 does not
natively aggregate the failure burst into a single high-severity
"brute force" alert, so an analyst relying on severity alone would see
only *low* events and could miss the attack. This is the **same gap
identified in the RDP scenario**, now confirmed on Linux.

**Mitigation — reuse the custom Alerting monitor.** The per-bucket
OpenSearch Alerting monitor built in Scenario 3 generalizes directly to
SSH. Instead of filtering on `event.code: 4625` (Windows), filter on:

```
event.action: authentication-failure
```

group on a keyword field (e.g. `user.name` or `host.name`), and keep
the same threshold logic (`params._count > N` within a short window).
This produces a single actionable alert when a failure burst crosses
the threshold — closing the gap for both Windows and Linux with one
detection pattern.

---

## 8. Recommendations

1. **Enforce strong passwords / key-based auth.** Disable password
   authentication (`PasswordAuthentication no`) and require SSH keys.
2. **Deploy fail2ban** or equivalent to lock out an IP after repeated
   failures — compensates for the lack of native lockout.
3. **Restrict SSH exposure.** Limit port 22 to known management
   networks via host firewall / security groups.
4. **Deploy the correlated brute-force monitor** (§7) so failure bursts
   raise a high-severity alert rather than a trail of low events.
5. **Alert on successful logins that immediately follow a failure
   burst from the same source IP** — the highest-fidelity signal of a
   successful brute force.

---

## 9. MITRE ATT&CK mapping

| Technique | ID |
|-----------|-----|
| Brute Force: Password Guessing | T1110.001 |
| Remote Services: SSH | T1021.004 |
| Valid Accounts: Local Accounts | T1078.003 |

---

## Screenshots

| File | Shows |
|------|-------|
| `ssh-01-hydra-attack.png` | Hydra run: failed attempts and the valid password found |
| `ssh-02-wazuh-events.png` | Wazuh event burst: failures + successful authentication for `emman` |
| `ssh-03-event-detail.png` | Expanded failed-auth document: `related.ip` 192.168.225.129, raw PAM log line |
