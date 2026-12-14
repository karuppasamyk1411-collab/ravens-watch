# Wazuh — Usage & Configuration Manual

**Server:** `192.168.56.50` · **Version:** 4.14.10 · **Dashboard:** https://192.168.56.50
**Documented:** 2026-12-02 · every path, field and setting below was read from the running system

---

## CONTENTS

| Part | Topic |
|---|---|
| 1 | How the system fits together |
| 2 | Using the dashboard |
| 3 | Searching alerts — field reference & queries |
| 4 | Using the API |
| 5 | Configuring the manager |
| 6 | Writing detection rules |
| 7 | Configuring agents centrally |
| 8 | Retention & disk management |
| 9 | Day-2 operations runbook |
| 10 | Common tasks, step by step |

---

# PART 1 — HOW IT FITS TOGETHER

## 1.1 The four components

```
┌──────────────┐   events    ┌──────────────┐  JSON lines  ┌──────────────┐
│   AGENTS     │────────────▶│   MANAGER    │─────────────▶│  FILEBEAT    │
│ (Windows/    │  1514/tcp   │ analysisd    │ alerts.json  │  shipper     │
│  Linux)      │             │ remoted      │ archives.json│              │
└──────────────┘             └──────────────┘              └──────┬───────┘
                                 │                                │ bulk
                                 │ API 55000                      ▼
                                 │                        ┌──────────────┐
                                 │                        │   INDEXER    │
                                 │                        │  (9200)      │
                                 │                        └──────┬───────┘
                                 │                                │
                                 ▼                                ▼
                          ┌──────────────────────────────────────────┐
                          │        DASHBOARD  (443)                  │
                          └──────────────────────────────────────────┘
```

| Component | What it does | Where it lives |
|---|---|---|
| **Agent** | Reads Windows event logs / Linux logs, ships them | every monitored host |
| **Manager** | Decodes, applies rules, writes alerts | `192.168.56.50` |
| **Filebeat** | Ships `alerts.json` / `archives.json` into the indexer | same host as manager |
| **Indexer** | Stores and searches alerts + raw events | `192.168.56.50:9200` |
| **Dashboard** | Web UI and visualisations | `192.168.56.50:443` |

## 1.2 The two data streams

This is the single most important thing to understand about this deployment.

| File | Contains | Rules applied? | Retention |
|---|---|---|---|
| `alerts.json` | Only events a **rule matched** | Yes | 90 days |
| `archives.json` | **Every** event received | No | 7 days |

Plaintext `logall` is **off**; JSON archiving (`logall_json`) is **on** — that is the correct
combination:
```xml
<logall>no</logall>
<logall_json>yes</logall_json>
```

**Why it matters:** if a technique produced no alert, the event is still in
`wazuh-archives-4.x-*`. That is how detection gaps were proven in this deployment —
"0 alerts" could be distinguished from "0 telemetry".

**Practical rule:** search *alerts* to see what the SIEM caught. Search *archives* to see
what actually happened on the host.

## 1.3 Ports

| Port | Service | Direction |
|---|---|---|
| 1514 | agent events | agents → manager |
| 1515 | agent enrolment | agents → manager |
| 55000 | manager API | you → manager |
| 9200 | indexer REST | you / Filebeat → indexer |
| 443 | dashboard | you → dashboard |

---

# PART 2 — USING THE DASHBOARD

## 2.1 Logging in

Open **https://192.168.56.50** — the certificate is self-signed, so accept the browser
warning once. Credentials are issued by your administrator.

## 2.2 The modules you will actually use

| Module | Purpose |
|---|---|
| **Agents management** | is each agent connected? when did it last report? |
| **Security events (Discover)** | raw alert search — the main tool |
| **Threat hunting** | saved hunts and indicators |
| **Vulnerability detection** | CVEs found by `syscollector` |
| **File integrity monitoring** | changed files (syscheck) |
| **SCA** | CIS benchmark results per host |
| **MITRE ATT&CK** | alerts mapped to techniques |

## 2.3 Discover — the workflow

1. Set the **time range** (top right). Default is last 15 min — widen it before
   concluding something is missing.
2. Add columns you care about:

| Column | Field |
|---|---|
| Agent | `agent.name` |
| Rule | `rule.id` |
| Level | `rule.level` |
| Description | `rule.description` |
| MITRE | `rule.mitre.technique` |
| Verdict | `ai_verdict` |

3. Use the **search bar** with KQL (Part 3).
4. Expand any row to see the full `data.win.system` and `data.win.eventdata` objects.

## 2.4 The `ai_verdict` column

Every alert from rules `100100–100399` carries a machine verdict:

| Field | Type | Meaning |
|---|---|---|
| `ai_verdict` | keyword | `TP` / `FP` / `UNKNOWN` / `ERROR` |
| `ai_reason` | keyword | why it was classified that way |
| `ai_confidence` | float | 0.0–1.0 |
| `ai_engine` | keyword | `rule-based-v3-ingest` |
| `ai_scored_at` | date | when it was scored |

Add `ai_verdict` as a Discover column once and it persists.

> **Treat it as triage, not truth.** It is a heuristic. `ai_confidence >= 0.8` is
> reasonably reliable; lower values are guesses. It is applied at index time by an ingest
> pipeline, so it is also present on historical alerts.

Because it is a `keyword` field, filter it exactly:
```
ai_verdict: "FP"
```

---

# PART 3 — SEARCHING ALERTS

## 3.1 Field reference

These are the fields that exist on Windows alerts in this deployment (verified from a live
document):

**System / provenance**
```
data.win.system.eventID          data.win.system.channel
data.win.system.systemTime       data.win.system.computer
data.win.system.providerName     data.win.system.eventRecordID
data.win.system.level            data.win.system.message
```

**Event payload**
```
data.win.eventdata.image            data.win.eventdata.user
data.win.eventdata.targetFilename   data.win.eventdata.processId
data.win.eventdata.creationUtcTime  data.win.eventdata.sourceImage
data.win.eventdata.subjectUserName  data.win.eventdata.serviceName
data.win.eventdata.commandLine      data.win.eventdata.ticketEncryptionType
```

**Rule**
```
rule.id          rule.level         rule.description
rule.groups      rule.firedtimes    rule.mitre.id
rule.mitre.technique               rule.mitre.tactic
```

**Agent / manager**
```
agent.name   agent.id   agent.ip   manager.name
```

**AI verdict**
```
ai_verdict   ai_reason   ai_confidence   ai_engine   ai_scored_at
```

> **Field-name trap that cost real time:** Windows 4688 process events use
> **`data.win.eventdata.newProcessName`**, not `image`. Sysmon EID 10 uses
> **`sourceImage`**. Check the actual document before trusting a field name.

## 3.2 Queries you will reuse

**All alerts from one host, high severity:**
```
agent.name: "kingslanding" and rule.level >= 10
```

**Only the custom detection rules:**
```
rule.id >= 100100 and rule.id <= 100399
```

**Suppress the known-noisy LDAP rule while hunting:**
```
rule.id >= 100100 and rule.id <= 100399 and not rule.id: 100353
```

**Machine-verdict false positives, to review tuning:**
```
rule.id >= 100100 and rule.id <= 100399 and ai_verdict: "FP"
```

**High-confidence true positives only:**
```
ai_verdict: "TP" and ai_confidence >= 0.8
```

**By MITRE technique:**
```
rule.mitre.id: "T1003.006"
```

**Specific Windows event:**
```
data.win.system.eventID: "4625"
```

**An agent that has gone quiet** — check Agents management first, then:
```
agent.name: "winterfell" and @timestamp >= now-1h
```

## 3.3 Using `rule.firedtimes`

Wazuh groups repeats: the same rule on the same host increments `rule.firedtimes` instead
of creating a new document. So **one document can represent many occurrences**. If you are
counting "how many times did this happen", sum `rule.firedtimes`, do not count rows.

## 3.4 Searching raw events

Point the index pattern at `wazuh-archives-4.x-*` (Stack Management → Index Patterns, or
the data-view selector). Then everything above still applies, but there is no `rule.id` —
these events never matched a rule.

This is how you answer *"did the host even generate the event?"*

---

# PART 4 — USING THE API

## 4.1 Authenticate

The manager API uses JWT. Get a token:

Export the credentials you set in 1.2.2 first, so no password is written into
shell history or into this document:

```bash
# set once per session — read from your secrets store, or type at the prompt
export WAZUH_API_USER=wazuh
read -rsp 'Wazuh API password: ' WAZUH_API_PASS; echo

TOKEN=$(curl -sk -X POST 'https://localhost:55000/security/user/authenticate?raw=true' \
  -u "$WAZUH_API_USER:$WAZUH_API_PASS")
unset WAZUH_API_PASS
```

Then use it:
```bash
curl -sk -H "Authorization: Bearer $TOKEN" https://localhost:55000/manager/info
```

Tokens expire (default 15 min). Re-run the first command.

## 4.2 Useful endpoints

```bash
# manager status
curl -sk -H "Authorization: Bearer $TOKEN" https://localhost:55000/manager/status

# all agents
curl -sk -H "Authorization: Bearer $TOKEN" https://localhost:55000/agents

# one agent
curl -sk -H "Authorization: Bearer $TOKEN" https://localhost:55000/agents?agents_list=001

# rules currently loaded
curl -sk -H "Authorization: Bearer $TOKEN" https://localhost:55000/rules?limit=5

# restart an agent remotely
curl -sk -X PUT -H "Authorization: Bearer $TOKEN" \
  https://localhost:55000/agents/001/restart
```

## 4.3 Querying the indexer directly

Sometimes easier than the API for data questions:

```bash
CRED=$(sudo cat /root/.wazuh_index_cred)

# cluster health
curl -sk -u "$CRED" https://localhost:9200/_cluster/health?pretty

# count alerts per rule, last 24h
curl -sk -u "$CRED" 'https://localhost:9200/wazuh-alerts-4.x-*/_search' \
  -H 'Content-Type: application/json' -d '{
  "size": 0,
  "query": {"range": {"timestamp": {"gte": "now-24h"}}},
  "aggs": {"r": {"terms": {"field": "rule.id", "size": 10}}}
}'
```

> Always use `"size": 0` with aggregations. And set `"track_total_hits": true` — without
> it, totals are capped at 10,000 and your counts will be wrong.

---

# PART 5 — CONFIGURING THE MANAGER

## 5.1 Files that matter

| File | Purpose |
|---|---|
| `/var/ossec/etc/ossec.conf` | main config: alerts, logging, cluster, syscheck |
| `/var/ossec/etc/internal_options.conf` | tuning: debug levels, memory limits |
| `/var/ossec/etc/rules/*.xml` | **your detection rules** |
| `/var/ossec/etc/decoders/*.xml` | custom decoders |
| `/var/ossec/etc/shared/default/agent.conf` | config pushed to agents |
| `/etc/wazuh-indexer/jvm.options` | indexer heap |
| `/etc/filebeat/filebeat.yml` | shipping + pipeline hook |

## 5.2 Current settings worth knowing

```xml
<!-- /var/ossec/etc/ossec.conf -->
<alerts>
  <log_alert_level>3</log_alert_level>     <!-- anything >= 3 is STORED as an alert -->
  <email_alert_level>12</email_alert_level>
</alerts>

<remote>
  <logall>no</logall>                      <!-- plaintext off: logall_json is the archive -->
  <logall_json>yes</logall_json>
  <log_alert_level>3</log_alert_level>
</remote>
```

```ini
# /var/ossec/etc/internal_options.conf
analysisd.debug=0                          # was 2 — produced 8.4 GB of logs
analysisd.rule_tree_memory_warning=25%
analysisd.rule_tree_memory_limit=40%       # was 0 (unbounded) — caused OOM kills
```

## 5.3 The "lower the level to suppress" trap

**Lowering a rule's level below 3 does NOT suppress it.** `log_alert_level` is 3, so a
level-3 alert is still written and still stored.

Measured on this system: `100353` was dropped from level 8 to level 3 and still produced
**15,540 alerts/hour**.

To reduce noise you must either:
- make the rule **match less** (tighter field conditions), or
- put a **frequency gate** on it (Part 6.5).

## 5.4 Changing config safely

```bash
# 1. back up
sudo cp -a /var/ossec/etc/ossec.conf /var/ossec/etc/ossec.conf.bak-$(date +%Y%m%dT%H%M%S)

# 2. edit

# 3. validate BEFORE restarting
sudo /var/ossec/bin/wazuh-analysisd -t

# 4. restart
sudo systemctl restart wazuh-manager

# 5. confirm it actually stayed up
sleep 60; sudo /var/ossec/bin/wazuh-control status | grep analysisd
```

> **`-t` passing does not guarantee it will stay up.** It returned exit 0 on a ruleset
> that was OOM-killing the daemon at startup. Always do step 5.

---

# PART 6 — WRITING DETECTION RULES

## 6.1 Where rules go

`/var/ossec/etc/rules/`. Current layout — **197 rules** across 13 files:

| File | Rules | Scope |
|---|---|---|
| `local_rules.xml` | 128 | core AD + Windows detections |
| `local_rules_hardening.xml` | 13 | log clear, ETW, WMI persistence, audit |
| `local_rules_evasion.xml` | 7 | timestomping, masquerading |
| `local_rules_phase10.xml` | 7 | PowerShell / script-block |
| `local_rules_phase11.xml` / `11b` | 2 / 3 | ADCS |
| `local_rules_phase12.xml` | 5 | Kerberos |
| `local_rules_phase13.xml` | 6 | LDAP search volume |
| `local_rules_phase14.xml` | 6 | Mimikatz / credential tooling |
| `local_rules_phase15.xml` / `15b` | 3 / 6 | NTLM / spray |
| `local_rules_adcs.xml` | 5 | ADCS key material, CA object and ACL changes |
| `local_rules_tunnel.xml` | 6 | tunnelling |

`local_rules_canary.xml` ships as `local_rules_canary.xml.disabled` (active-response path
test) and is **not** part of the 197 — a plain `cp rules/*.xml` skips it.

**ID range in use: `100101 – 100625`** across `rules/`. The optional
`deploy/rules/local_rules_advanced.xml` extends that to `100646`; pick a free ID above
`100646` to avoid a collision whichever set is deployed.

## 6.2 Rule anatomy

```xml
<group name="windows,ad_attack,">
  <rule id="100103" level="12">
    <if_group>windows_security</if_group>
    <field name="win.system.eventID">^4768$</field>
    <field name="win.eventdata.preAuthType">^0$</field>
    <description>AS-REP Roasting: TGT requested without pre-authentication for $(win.eventdata.targetUserName)</description>
    <mitre>
      <id>T1558.004</id>
    </mitre>
  </rule>
</group>
```

| Element | Meaning |
|---|---|
| `id` | unique, in your range |
| `level` | 0 = never alert, 1–15 = alert severity |
| `if_group` | parent group to match under (`windows`, `windows_security`, `sysmon_event_11`) |
| `field` | regex/PCRE2 match on a JSON field; `negate="yes"` inverts |
| `description` | supports `$(field)` interpolation |
| `mitre` | technique IDs, shown in the ATT&CK module |

## 6.3 Field naming inside rules

Rules use **`win.` prefixed** field names — the `data.` prefix is added by the decoder.
So in the index you see `data.win.system.eventID`, but in a rule you write
`win.system.eventID`.

## 6.4 Levels — how to choose

| Level | Use for |
|---|---|
| 0 | anchor / parent rules, never alerts |
| 3–5 | informational — enormous volume, avoid |
| 6–9 | low-signal detections |
| 10–12 | solid detections |
| 13–15 | high-confidence, high-impact |

## 6.5 Frequency gates — the correct pattern

`frequency`/`timeframe` **cannot be put on a rule that has no `if_matched_sid`**:

```
ERROR: Invalid use of frequency/context options. Missing if_matched on rule '100353'
```

The working pattern is a **level-0 parent** that counts, with the alerting rule chained
from it. This is exactly what `local_rules_phase13.xml` does:

```xml
<!-- level 0: counts events, never alerts -->
<rule id="100360" level="0" frequency="300" timeframe="300">
  <if_matched_sid>100349</if_matched_sid>
  <field name="win.system.eventID">^1644$</field>
  <description>PHASE13 gate: LDAP search burst (internal, never alerts)</description>
</rule>

<!-- fires once per burst -->
<rule id="100353" level="8">
  <if_matched_sid>100360</if_matched_sid>
  <field name="win.system.eventID">^1644$</field>
  <description>PHASE13: expensive or inefficient LDAP search on the DC</description>
</rule>
```

**Calibrate the threshold from data, not intuition.** Measure the background rate first:

```
background: 67–183 events per 5 min      ← gate must sit ABOVE this
attack:     549 events in one minute     ← gate must sit BELOW this
chosen:     300/300s
```

If you set the threshold below background you get the noise back; above the attack you
get nothing.

## 6.6 Testing a rule

```bash
# static validation of the whole ruleset
sudo /var/ossec/bin/wazuh-analysisd -t

# interactive: feed a real event and see which rules fire
sudo /var/ossec/bin/wazuh-logtest -q
# paste the raw JSON event, then check the "id:" lines
```

> `wazuh-logtest` needs the analysisd socket and blocks on stdin. For scripted checks,
> `-t` is the practical gate.

## 6.7 Rule-writing checklist

- [ ] ID is unused (`grep -r 'id="100123"' /var/ossec/etc/rules/`)
- [ ] Level is above 3, or the rule is deliberately an anchor
- [ ] Field names verified against a **real document**, not guessed
- [ ] `-t` exits 0
- [ ] After restart, `analysisd` is still running
- [ ] The rule actually fires on a real event (feed it through logtest, or wait)
- [ ] Noise measured afterwards, not assumed

---

# PART 7 — CONFIGURING AGENTS CENTRALLY

## 7.1 How central config works

Instead of editing `ossec.conf` on every host, put config in the agent group file:

```
/var/ossec/etc/shared/default/agent.conf
```

Currently a bare template:
```xml
<agent_config>
  <!-- Shared agent configuration here -->
</agent_config>
```

Anything inside `<agent_config>` is merged into every agent's config on its next check-in
(~every 10 min, or immediately after `agent_groups` update).

## 7.2 Push a setting to all agents

```xml
<agent_config>
  <syscheck>
    <frequency>43200</frequency>
    <directories check_all="yes">C:\Windows\System32\drivers\etc</directories>
  </syscheck>
</agent_config>
```

Then reload:
```bash
sudo /var/ossec/bin/agent_groups -S -i default   # re-push the 'default' group
```

## 7.3 Per-group config

```bash
sudo /var/ossec/bin/agent_groups -a -g servers        # create a group 'servers'
sudo /var/ossec/bin/agent_groups -a -i 001 -g servers  # assign agent 001
```

Then `/var/ossec/etc/shared/servers/agent.conf` applies only to that group.

Groups currently present: `default` only.

## 7.4 What the agent collects (Windows)

Channels configured on domain controllers:

```
Application
Security
System
Microsoft-Windows-Sysmon/Operational
Microsoft-Windows-PowerShell/Operational
Microsoft-Windows-Windows Defender/Operational
Directory Service
active-response\active-responses.log
```

Plus syscheck (file integrity), syscollector (packages/vulnerabilities) and SCA.

**Sysmon is installed separately** and must emit EIDs
1,2,3,5,6,7,8,9,10,11,12,13,15,17,18,19,20,21,22,23 — all of these were observed shipping
here.

---

# PART 8 — RETENTION & DISK

## 8.1 The two policies

| Policy | Delete at | Attached to |
|---|---|---|
| `wazuh-alerts-90d` | 90 days | 5 alert indices |
| `wazuh-archives-14d` | **7 days** | 2 archive indices |

The archives policy name still says `14d` but the transition is set to **7 days** — the
name was kept so the `ism_template` pattern (`wazuh-archives-*`) does not orphan.

## 8.2 Why 7 days for archives

At ~1 GB/day, 14 days ≈ 14 GB on a 61 GB disk. That is enough to cross the 95 %
flood-stage watermark, at which point the indexer makes indices **read-only** and alerts
stop being stored.

## 8.3 Protecting an index from deletion

Evidence or investigation data must be detached from the policy:

```bash
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" -X POST \
  'https://localhost:9200/_plugins/_ism/remove/wazuh-archives-4.x-2026.11.25'
```

Verify with:
```bash
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" \
  'https://localhost:9200/_plugins/_ism/explain/wazuh-archives-4.x-*?pretty'
```
`policy_id: null` means detached. Two indices are currently detached this way.

## 8.4 Checking disk

```bash
df -h /
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" \
  'https://localhost:9200/_cat/indices?h=index,docs.count,store.size&s=store.size:desc' | head -10
```

Watermarks: **85 %** low, **95 %** high, **97 %** flood stage (read-only).

Current: 40 GB used, 20 GB free (68 %).

## 8.5 Recovery if the cluster goes RED

A red index blocks **every** bulk write, so ingestion stops silently for all agents.

```bash
# find it
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" 'https://localhost:9200/_cat/indices?h=health,index' | grep red

# why
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" 'https://localhost:9200/_cluster/allocation/explain?pretty'
```

If the cause is a corrupt translog (`TranslogCorruptedException`), reallocate that shard
empty — this keeps the documents and discards only the corrupt log:

```bash
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" -X POST \
  'https://localhost:9200/_cluster/reroute' -H 'Content-Type: application/json' -d '{
  "commands": [{"allocate_empty_primary": {
    "index": "wazuh-archives-4.x-YYYY.MM.DD", "shard": 2,
    "node": "node-1", "accept_data_loss": true}}]}'
```

---

# PART 9 — DAY-2 OPERATIONS RUNBOOK

## 9.1 "Is my SIEM healthy?"

```bash
sudo /var/ossec/bin/wazuh-control status
systemctl is-active wazuh-indexer wazuh-manager wazuh-dashboard filebeat
free -m
df -h /
sudo /var/ossec/bin/agent_control -l
```

All four services `active`, agents `Active`, memory available > 500 MB, disk < 85 %.

## 9.2 "Are alerts arriving right now?"

```bash
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" \
  'https://localhost:9200/wazuh-alerts-4.x-*/_search' -H 'Content-Type: application/json' \
  -d '{"size":1,"sort":[{"timestamp":"desc"}],"_source":["timestamp","agent.name"]}'
```

The newest timestamp should be within the last couple of minutes.

## 9.3 "Agents are connected but no data" — the layered diagnosis

Work down in this order. Each layer hides the one below it.

```
1. Is the agent shipping?      archive should be growing
2. Is analysisd running?       wazuh-control status
3. Is Filebeat shipping?       offset advancing, no bulk errors
4. Is the cluster green?       red index blocks all writes
5. Is the index writable?      no read_only_allow_delete block
```

The failure that looks most like "agent broken" is actually **analysisd down** — agents log
`4101: Waiting for server reply (not started)` and retry forever. Nothing is wrong on the
agent.

## 9.4 Checking Filebeat lag

```bash
sudo stat -c %s /var/ossec/logs/alerts/alerts.json          # file size
sudo tail -n 400 /var/lib/filebeat/registry/filebeat/log.json | grep alerts.json | tail -1
sudo grep -c 'temporary bulk send failure' /var/log/filebeat/filebeat
```

A large gap between file size and offset, plus bulk failures, means writes are being
rejected — check the cluster health (9.5), not Filebeat.

## 9.5 Restart order

```bash
sudo systemctl stop  filebeat           # stop the shipper first
sudo systemctl stop  wazuh-manager
sudo systemctl start wazuh-indexer      # if also restarting the indexer
sudo systemctl start wazuh-manager
sudo systemctl start filebeat
```

Stopping the manager cleanly avoids `analysisd` being SIGKILLed mid-write — that is what
corrupted an archives translog in this deployment.

## 9.6 Monitoring noise

```bash
# top noisy rules, last 24h
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" \
  'https://localhost:9200/wazuh-alerts-4.x-*/_search' -H 'Content-Type: application/json' -d '{
  "size": 0, "track_total_hits": true,
  "query": {"bool": {"filter": [
    {"range": {"timestamp": {"gte": "now-24h"}}},
    {"range": {"rule.id": {"gte": "100100", "lte": "100399"}}}]}},
  "aggs": {"r": {"terms": {"field": "rule.id", "size": 10}}}}'
```

A rule producing thousands a day with no attacker present is noise. Fix it with a
frequency gate (6.5), not by lowering its level (5.3).

## 9.7 Memory pressure

```bash
free -m
ps -eo rss,comm --sort=-rss | head -5
sudo grep -ci 'killed process' <(sudo journalctl -k)
```

If `analysisd` is repeatedly killed, the rule tree is oversize. The limit in
`internal_options.conf` (`rule_tree_memory_limit=40%`) is the guard — it makes an
oversized rule fail at load time instead of at runtime.

---

# PART 10 — COMMON TASKS

## 10.1 Add a detection rule

```bash
# 1. pick a free ID
grep -rho 'id="1004[0-9][0-9]"' /var/ossec/etc/rules/ | sort -u | tail -3

# 2. write it into an existing file (keeps related rules together)
sudo nano /var/ossec/etc/rules/local_rules.xml

# 3. validate
sudo /var/ossec/bin/wazuh-analysisd -t

# 4. restart and confirm it survived
sudo systemctl restart wazuh-manager && sleep 60
sudo /var/ossec/bin/wazuh-control status | grep analysisd
```

## 10.2 Silence one noisy rule without deleting it

Give it a frequency gate (6.5). Do **not** lower the level below 3 — that does nothing.

## 10.3 Investigate "did this technique run?"

1. Search **alerts** for the rule → nothing? go to step 2.
2. Search **archives** (`wazuh-archives-4.x-*`) for the underlying event:

```
data.win.system.eventID: "4769" and data.win.eventdata.serviceName: "svc_account"
```

3. Event present in archives but no alert → **detection gap**: the telemetry exists and
   the rule does not match it. That is a rule to write.
4. Event absent from archives → **collection gap**: the host never sent it. That is an
   agent/channel problem, not a rule problem.

This distinction is the difference between writing a rule and wasting a week.

## 10.4 Add a new agent

```bash
sudo /var/ossec/bin/manage_agents      # A = add, note the ID and key
# on the agent, configure <client><server><address>192.168.56.50</address>
# then either auto-enrol:
sudo /var/ossec/bin/agent-auth -m 192.168.56.50
# or install the key:
sudo /var/ossec/bin/manage_agents -i
```

## 10.5 Export data for a report

```bash
curl -sk -u "$(sudo cat /root/.wazuh_index_cred)" \
  'https://localhost:9200/wazuh-alerts-4.x-*/_search?scroll=2m' \
  -H 'Content-Type: application/json' -d '{
  "size": 500,
  "query": {"bool": {"filter": [
    {"range": {"timestamp": {"gte": "2026-11-25T00:00:00Z", "lte": "2026-11-25T23:59:59Z"}}},
    {"range": {"rule.id": {"gte": "100100", "lte": "100399"}}}]}},
  "_source": ["timestamp","agent.name","rule.id","rule.level","rule.description","ai_verdict"]}'
```

In the dashboard, Discover → **Share → CSV Reports** does the same thing interactively.

---

# APPENDIX A — FILE & PATH INDEX

| Path | Contents |
|---|---|
| `/var/ossec/etc/rules/` | your detection rules (13 files, 197 rules) |
| `/var/ossec/etc/decoders/local_decoder.xml` | custom decoders |
| `/var/ossec/etc/ossec.conf` | main manager config |
| `/var/ossec/etc/internal_options.conf` | tuning limits |
| `/var/ossec/etc/shared/default/agent.conf` | central agent config |
| `/var/ossec/logs/alerts/alerts.json` | matched alerts |
| `/var/ossec/logs/archives/archives.json` | all raw events |
| `/var/ossec/logs/ossec.log` | manager log |
| `/etc/wazuh-indexer/jvm.options` | indexer heap |
| `/etc/filebeat/filebeat.yml` | shipping config |
| `/root/.wazuh_index_cred` | indexer credentials, root-only (see Appendix C) |
| `/etc/wazuh-dashboard/opensearch_dashboards.yml` | dashboard config |

# APPENDIX B — INDEX TEMPLATES

| Template | Pattern | Order |
|---|---|---|
| `wazuh` | `wazuh-alerts-4.x-*`, `wazuh-archives-4.x-*` | 0 |
| `wazuh-ai-verdict` | `wazuh-alerts-4.x-*` | **100** (AI fields) |
| `wazuh-states-*` | per-inventory streams | 1 |

`wazuh-ai-verdict` runs at order 100 so its field mappings (all `keyword` except
`ai_confidence` as `float`) win over the base template.

# APPENDIX C — CREDENTIALS

No passwords are stored in this repository. Each one is set during deployment;
see `ENGAGEMENT-DOCUMENTATION.md` §1.2 for the exact commands.

| Service | User | Used by | How to set / rotate |
|---|---|---|---|
| Dashboard | `admin` | you, in the browser | §1.2.1 (indexer user DB) |
| Indexer | `admin` | Filebeat, scripts via `/root/.wazuh_index_cred` | §1.2.1 |
| Manager API | `wazuh`, `wazuh-wui` | API calls | §1.2.2 (`wazuh-passwords-tool.sh`) |

**Handling rules**

- Keep `/root/.wazuh_index_cred` at mode `600`, owned by root.
- Never commit credentials, `.env` files, keystores or certificates. `.gitignore`
  already blocks `.env`, `*.pem`, `*.key`, `*.p12`, `*.pfx` and `*wazuh_index_cred*`.
- Prefer environment variables or a secrets manager over literals in scripts.
- Rotate after any suspected exposure — a private repository is still a copy.

Cert material lives under `/etc/wazuh-indexer/certs/`,
`/etc/filebeat/certs/`, `/etc/wazuh-dashboard/certs/`.
