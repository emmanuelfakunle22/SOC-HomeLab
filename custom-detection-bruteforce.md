# Detection Engineering: Custom RDP Brute-Force Alert (Wazuh 5.0)

**Analyst:** Emmanuel Fakunle
**Date:** 2026-12-19
**Environment:** Home SOC lab (Wazuh 5.0 SIEM)
**Goal:** Close a detection gap found in Scenario 1 — individual failed logons were visible, but no single alert identified the RDP brute force as one event.

---

## 1. The gap

In the [RDP brute-force scenario](rdp-bruteforce.md), Wazuh recorded each failed
logon (Event ID 4625) as its own finding, but never raised a single
"brute force detected" alert correlating them. Seven individual failures are
easy to miss; one high-severity alert that says "one source failed to log in
repeatedly" is what an analyst needs.

In Wazuh 4.x this is a few lines of XML (`frequency` / `timeframe` /
`if_matched_sid`). Wazuh 5.0 is different: the new rules engine stores rules as
documents in the Indexer and the rule format has no correlation. Brute-force
detection has to be built as the existing single-event finding **plus** an
OpenSearch Alerting monitor that counts those findings over time. The
single-event half already exists (the "Logon failed" finding), so the work was
building the counting layer.

---

## 2. The monitor

A **per-bucket** OpenSearch Alerting monitor:

| Setting | Value |
|---|---|
| Index | `wazuh-findings-v5-*` (system-activity data stream) |
| Schedule | Every 1 minute |
| Look-back window | Last 5 minutes |
| Filter | `event.code` is `4625` (failed logons only) |
| Group by | `source.domain` (the attacker's source) |
| Metric | Count of documents per bucket |
| Trigger | Count **> 2** → alert, severity 1 |

Each bucket is one attack source; the trigger fires when a single source
produces more than two failed logons inside the window. Mapped to
**MITRE ATT&CK T1110 (Brute Force)**.

*Screenshots: `custom-01-monitor-config.png`, `custom-02-alert-fired.png`,
`custom-03-alert-details.png`*

---

## 3. Debugging — why it didn't fire at first

The monitor was created correctly but produced no alerts, even though the
built-in query preview showed 7 matching hits. Working through it:

**Step 1 — Clock skew?** The monitor's window is `@timestamp` relative to the
server clock. Checked with `timedatectl`: the server was NTP-synced and its UTC
time was correct, and the event timestamps were correct real UTC. Not the cause.

**Step 2 — Raw aggregation query.** Ran the monitor's own aggregation directly in
Dev Tools against the findings index. The result was decisive:

```
"hits":   { "total": { "value": 21 } }      <- 21 failed-logon docs exist
"aggregations": { "test": { "buckets": [] } } <- but ZERO buckets
```

Twenty-one matching documents, but no buckets for the trigger to evaluate — so
it could never fire.

**Step 3 — Root cause.** Inspecting a document's `_source` showed the agent name
is stored at **`wazuh.agent.name`**, and there is **no `agent.name` field**. The
monitor grouped by `agent.name`. A composite aggregation only creates a bucket
for a document that has a value in **every** group-by field, so grouping on an
empty field silently dropped every document — zero buckets, no alert. The
monitor UI allowed grouping on the non-existent field without warning.

**Step 4 — Fix.** Removed `agent.name` and grouped on `source.domain` (populated
with the attacker's hostname, `parrot`). Re-ran the attack; the monitor fired a
single severity-1 alert.

---

## 4. Result

A re-run of the Hydra attack produced one consolidated alert instead of seven
scattered failures — the exact gap from Scenario 1, now closed. The alert bucket
identifies the attacking source and the failure count.

---

## 5. Lessons

- **Wazuh 5.0 removed native rule correlation.** Multi-event detections move to
  OpenSearch Alerting monitors — a shift from rule-writing to monitor-building.
- **Hits are not buckets.** A query preview showing matches does not mean the
  trigger has buckets to evaluate. Per-bucket triggers depend entirely on the
  group-by fields being populated.
- **Verify field paths against real data.** The agent name was at
  `wazuh.agent.name`, not `agent.name`. One wrong field path silently disabled
  the whole detection. Confirming the schema with a raw query is faster than
  guessing in the UI.
- **The threshold is tunable.** `> 2` suits this small lab; production would use
  a higher count to cut noise. The detection logic is unchanged either way.

---

## 6. Future work

- Group by an attacker IP field (stored as the `ip` type, which the monitor UI
  doesn't expose for grouping) via the Alerting API for IP-level precision.
- Add a notification channel so the alert pages an analyst.
- Build the equivalent SSH brute-force detection on a Linux endpoint.
