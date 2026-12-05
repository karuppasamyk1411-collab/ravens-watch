# nightwatch-soc — Technical Post-Mortem and Engagement Report

**Estate:** GOAD (Game of Active Directory), `sevenkingdoms.local`, `192.168.56.0/24`
**SIEM:** Wazuh 4.14.10 (rc2 build), single-node manager + indexer, OpenSearch backend
**Engagement window:** 2026-11-17 to 2026-12-05
**Repository:** `github.com/karuppasamyk1411-collab/ravens-watch` (private) — `dev`, `staging`, `master`
**Final scoring commit:** `9941b22`

Every number in this document is traced to a command or query. Where a figure is a model or an
estimate rather than a measurement, it is labelled. Where an earlier claim was disproved, both the
claim and the correction are recorded — Sections 5 and 10 exist for that purpose.

---

## 1. Project Overview

### 1.1 What was built and why

A detection-engineering engagement against a live Wazuh deployment monitoring an Active Directory
lab. The objective was not to demonstrate that Wazuh works. It was to produce a **defensible
measurement of what Wazuh actually detects**, and to fix the rules and telemetry paths that
measurement proved were broken.

Four workstreams:

1. **Pipeline repair** — the lab was completely down at session start. Five independent faults were
   masking each other, and the visible symptom ("no alerts") read like a rule problem.
2. **Coverage scoring** — a structured AD attack campaign, 48 ground-truth rows, scored into a
   TP/FP/FN/TN matrix by a purpose-built tool (`wazuh_eval.py`).
3. **Rule remediation** — a rule firing 36,328 times with zero true positives, a rule that could
   never fire, a rule that never matched because of a field-prefix typo, and a rule that had
   silently vanished from the live file.
4. **Coverage closure** — ADCS key-material operations had no rule at all. They now have three,
   proven on a real CA private-key export.

### 1.2 Lab environment

| Host | IP | Agent name | Role | OS |
|---|---|---|---|---|
| Wazuh manager / indexer | `192.168.56.50` | — | v4.14.10, single node | Ubuntu 22.04 |
| KINGSLANDING | `192.168.56.10` | `kingslanding` | DC01 | Windows Server 2019 Datacenter |
| WINTERFELL | `192.168.56.11` | `winterfell` | DC02 | Windows Server 2019 |
| MEEREEN | `192.168.56.12` | `meereen` | DC03 | Windows Server 2016 |
| CASTELBLACK | `192.168.56.22` | `castelblack` | SRV02 | Windows Server 2019 |
| BRAAVOS | `192.168.56.23` | `braavos` | SRV03 | Windows Server 2016 |
| Attacker | `192.168.56.3` | — | impacket 0.13.1, certipy | Ubuntu 22.04 |

```mermaid
graph TB
    ATK["Attacker\n192.168.56.3\nUbuntu 22.04 · impacket 0.13.1"]

    subgraph GOAD ["sevenkingdoms.local  —  192.168.56.0/24"]
        DC1["KINGSLANDING\n192.168.56.10\nDC01 · Win Server 2019\nEnterprise Root CA"]
        DC2["WINTERFELL\n192.168.56.11\nDC02 · Win Server 2019"]
        DC3["MEEREEN\n192.168.56.12\nDC03 · Win Server 2016"]
        SRV1["CASTELBLACK\n192.168.56.22\nSRV02 · Win Server 2019"]
        SRV2["BRAAVOS\n192.168.56.23\nSRV03 · Win Server 2016"]
    end

    WAZUH["Wazuh Manager + Indexer\n192.168.56.50\nUbuntu 22.04 · Wazuh 4.14.10\nOpenSearch · 6 GB RAM"]

    ATK -->|"attack traffic"| DC1
    ATK -->|"attack traffic"| DC2
    ATK -.->|"lateral movement"| SRV1
    DC1 -->|"Wazuh agent · 8s lag"| WAZUH
    DC2 -->|"Wazuh agent"| WAZUH
    DC3 -->|"Wazuh agent"| WAZUH
    SRV1 -->|"Wazuh agent"| WAZUH
    SRV2 -->|"Wazuh agent"| WAZUH
```

**Domain facts:** `sevenkingdoms.local`, NetBIOS `SEVENKINGDOMS`,
SID `S-1-5-21-683171255-2908406007-4154336196`.

**Certification authority:** `SEVENKINGDOMS-CA`, `CAType 0x0` (**Enterprise Root CA**, not
Standalone — an early misreading of mine), 33 certificate templates in AD,
`EDITF_ATTRIBUTESUBJECTALTNAME2` not set (ESC6 closed), `/certsrv` reachable over HTTP with Windows
authentication enabled (ESC8 preconditions met).

**Memory:** the manager VM was raised 4096 to 6144 MB. `free -m` reports 5,921 MiB, confirming the
change took effect.

```mermaid
timeline
    title Engagement Timeline - 2026-11-17 to 2026-12-05
    section Pipeline repair
        2026-11-17 : Lab powered off at session start
                   : Five faults found masking each other
        2026-12-02 : Filebeat pipeline wired end to end
    section Campaign
        2026-11-24 : Attack campaign begins - 6 batteries
        2026-11-25 : 1,150 discrete actions complete
                   : wazuh_eval.py first score - 83.3 percent recall
    section Remediation
        2026-11-30 : 100148 gated - 36,328 down to 33 alerts
        2026-12-03 : 100353 gated - 0 alerts per hour
                   : 100131 restored to the live ruleset
                   : git filter-repo - credentials scrubbed
    section ADCS and final score
        2026-12-05 : CA key export confirmed TP (row 46)
                   : Forged ticket confirmed TP (row 48)
                   : Row 43 TN to FP on working telemetry
                   : Final score - 84.4 percent recall, 79.4 percent F1
```

### 1.3 Scope

**In scope**

- `kingslanding` (DC01) as the primary detection surface — all 48 ground-truth rows are
  `host=KINGSLANDING`.
- Windows Security channel, Sysmon, PowerShell 4104.
- Custom rule files in `/var/ossec/etc/rules/` — 14 files, 185 rules.
- Detection engineering: what fires, what does not, and why.

**Explicitly out of scope**

- Real malware. All attacks used marker files and signed Microsoft binaries; artefacts were removed
  and verified afterwards.
- The `E:\CyberSecurity\Obsidian_try_hack_me-notes\` GOAD notes tree — read for reference, never
  modified.
- Wireless/physical techniques — the three targets are VMware VMs with no wireless adapter, recorded
  as `[N/A — no target]`.
- Building a network-layer sensor. Wazuh is host-based; an inbound port scan of a DC is undetectable
  by design and this engagement does not claim otherwise.

### 1.4 Tools used

| Tool | Purpose in this engagement |
|---|---|
| **Wazuh 4.14.10** | manager, analysisd, remoted, Filebeat shipper |
| **OpenSearch** | alert + archive index store; every measurement came from a query against it |
| **Sysmon** | process, network, image-load, registry, pipe, WMI telemetry |
| **impacket** | DCSync, Kerberoast, AS-REP, secretsdump, psexec/wmiexec/atexec/smbexec |
| **certutil** | the Windows-native equivalent of `certipy backup-ca` (no Kali VM existed — 5.14) |
| **crackmapexec** | SMB/LDAP enumeration and spray |
| **wazuh_eval.py** | purpose-built confusion-matrix scorer (Section 8) |
| **sqlite3** | agent registry queries (`global.db`) |
| **git filter-repo** | scrubbing credential literals from history before first push |

### 1.5 The result in one paragraph

A lab that was fully powered off and had a dead ruleset was brought back to a working detection
platform; a 48-row attack campaign was scored against it at **84.4% recall and 75.0% precision**;
four rules that were either noise generators, dead, or silently absent were fixed; ADCS key-material
theft — previously completely blind — now has three rules proven to fire on a real CA private-key
export; and the disk that had reached 99% full (causing OpenSearch to reject every bulk write for over
an hour) was brought to 71%. The single most important output is not any individual rule but the
measurement discipline: ten claims made during this engagement were disproved by later measurement,
and each is recorded in Section 10 rather than quietly edited.

---

## 2. Environment Setup

### 2.1 Wazuh 4.14 installation and configuration

The manager is a single node — cluster `<disabled>yes</disabled>`. Indexer heap was raised 512 MB to
1 GB in `jvm.options` after repeated OOM kills.

Key values that shape every verdict in this document:

```xml
<alerts>
  <log_alert_level>3</log_alert_level>     <!-- rules below level 3 are NOT written -->
  <email_alert_level>12</email_alert_level>
</alerts>

<remote>
  <logall>yes</logall>                     <!-- plaintext archive: later set to no -->
  <logall_json>yes</logall_json>           <!-- JSON archive: kept -->
</remote>
```

`log_alert_level=3` matters more than it looks: it means **lowering a rule's level below 3 does not
suppress it**. A level-3 alert is still written. This was measured, not assumed — see 5.8.

### 2.2 OpenSearch credential resets

Four independent layers had to be repaired before the manager could authenticate to its own indexer.
Each failure looked identical from the outside (HTTP 401 / circuit breaker):

| Layer | Problem | Fix |
|---|---|---|
| Internal user DB | `wazuh-passwords-tool.sh` failed — it passes the node cert, but `admin_dn` requires `CN=admin`; a circuit breaker then blocked config reads | used `certs/admin.pem`; reset the `internal_users.yml` hash with Python `scrypt`, raised `maxmem` |
| Dashboard | stale `wazuh-wui` password, then heap pressure, then a stale TLS session | synced `wazuh.yml` line 225; restarted the dashboard |
| Manager to indexer | four layers: `clientcert_auth_domain.http_enabled`; a missing role mapping; empty cluster permissions; a `_index_template` needing cluster scope + the reserved `kibana_server` | enabled client cert; added `wazuh-server` to `manage_wazuh_index`; added cluster-monitor + template permissions; mapped `wazuh-server` to `kibana_server` |
| Filebeat write | `logstash` role had lost write access, giving `no permissions for [cluster:admin/ingest/pipeline/put]` | Filebeat keystore pinned to `admin` credentials |

Backups created for every change:

```
internal_users.yml.bak-adminreset-20261130-235825
config.yml.bak-clientcert-20261201-014933
roles_mapping.yml.bak-managewazuh2-20261201-015118
roles_mapping.yml.bak-kibanaserver-20261201-020920
roles.yml.bak-clustertmpl-20261201-020725
jvm.options.bak-heap
rbac.db.bak-pwreset-20261130-235450
```

**Known trade-off, still open:** mapping `wazuh-server` to `kibana_server` slightly over-grants. It is
scoped to `wazuh-*`, not `all_access`. Repairing the `logstash` role properly would let Filebeat drop
the `admin` credential — not done.

### 2.3 ISM policy and retention

The index state management policy `wazuh-archives-14d` deletes archive indices after 7 days (the name
is historical; the age was changed and the name kept so the `ism_template` would not orphan). Only
`2026.12.01` and `2026.12.02` carried the policy at the time of measurement.

**`2026.11.24` and `2026.11.25` are deliberately unattached (`policy_id: null`).** They hold the
campaign evidence and must never be deleted by a retention policy. This was reaffirmed when a proposed
disk cleanup would have destroyed them.

### 2.4 Sysmon — what actually ships

Measured across current plus rotated archive files. This baseline gates every later verdict.

```
EID  1 process create ....... SHIPS    EID 12 reg create/delete ... SHIPS
EID  2 file time changed .... SHIPS    EID 13 reg set value ....... SHIPS
EID  3 network connect ...... SHIPS    EID 15 FileCreateStreamHash  SHIPS (19)
EID  5 process terminated ... SHIPS    EID 17 pipe created ........ SHIPS
EID  6 driver loaded ........ SHIPS (102)  EID 18 pipe connected ... SHIPS
EID  7 image loaded ......... SHIPS    EID 19 WMI filter ......... SHIPS (26)
EID  8 CreateRemoteThread ... SHIPS (76)   EID 20 WMI consumer ... SHIPS (5)
EID  9 RawAccessRead ........ SHIPS    EID 21 WMI consumer to filter SHIPS (6)
EID 10 process access ....... SHIPS    EID 22 DNS query ........... SHIPS
EID 11 file create .......... SHIPS    EID 23 file delete ........ SHIPS
```

Sysmon is fully engaged, including EID 8, 15 and the WMI trio — the three that are usually missing.
This materially changes several technique verdicts, because a "no rule" verdict against telemetry that
does not exist is a very different finding from one against telemetry that does.

**The largest unused signal:** EID 7 (image load) ships **33,372 events/day** and **no rule consumes
it**. DLL side-loading is therefore entirely blind, and this is the highest-value rule in the estate
that does not exist.

### 2.5 Windows audit policy — measured

`auditpol /get` on `kingslanding`:

| Subcategory | Setting | Consequence |
|---|---|---|
| Logon / Special Logon | **Success and Failure** | 4624, 4625, 4648, 4672 covered |
| Process Creation | **Success and Failure** | 4688 |
| Directory Service Access | **Success and Failure** | 4662 — DCSync visible |
| Directory Service Changes | **Success and Failure** | 5136, 5137 |
| Directory Service Replication | **Success and Failure** | 4662 replication GUIDs |
| Account Management (all) | **Success and Failure** | 4720/4724/4728/4732/4741 |
| Kerberos Authentication Service | **Success and Failure** | 4768, 4771 |
| Kerberos Service Ticket Ops | **Success and Failure** | 4769, 4770 |
| Audit Policy Change | **Success and Failure** | 4719 |
| Authentication Policy Change | Success only | — |
| **Handle Manipulation** | **No Auditing** | sensitive-handle opens invisible |
| **SAM** | **No Auditing** | SAM-object access not logged |
| **Sensitive Privilege Use** | **No Auditing** | no 4673/4674 baseline |
| Other Logon/Logoff | **No Auditing** | no 4649/4778/4779 |

`Certification Services` is **Success and Failure** — an earlier claim that it was `No Auditing` was
asserted without measurement and is retracted in Section 7.

### 2.6 PowerShell logging — measured

| Control | State |
|---|---|
| **ScriptBlockLogging (4104)** | **ON** — 3,623 events shipped |
| ModuleLogging (4103) | **OFF** — only 7 stray events |
| Transcription | **OFF** |
| 4688 command line | shipping (330 events); cmdline capture not independently confirmed |

ScriptBlock logging being ON is what makes several execution-detection rules viable at all —
`100187`, `100188`, `100189`, `100313`, `100314`, `100316`, `100217` all chain off `if_sid 91802`.

### 2.7 The agent query filter bug

This is the single most consequential configuration defect found in the engagement. The DC agent's
`windows_eventchannel` block for the Security channel:

```xml
<localfile>
  <location>Security</location>
  <log_format>eventchannel</log_format>
  <query>Event/System[EventID != 5156 and EventID != 5447 and EventID != 4656 and
         EventID != 4658 and EventID != 4660 and EventID != 4670 and EventID != 4690 and
         EventID != 5152 and EventID != 5157]</query>
</localfile>
```

At the start of the engagement this list **also contained `EventID != 5140` and
`EventID != 5145`**. Share-access events were therefore never read off the DC, never shipped, and
never indexed.

**How it was found.** Not by reading the config — by three conflicting measurements:

1. A query for `5140` on `kingslanding` returned **0**, and the conclusion drawn was "this host
   produces no share-access events, ever."
2. `auditpol /get /subcategory:"File Share"` returned **Success and Failure**, and
   `Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140}` on the DC returned **1,751** events
   locally.
3. The daily alert history showed **1,941,879** x 5140 from `kingslanding` in the alerts index.

Local events existed, audit policy was correct, and the indexer held nearly two million of them. The
only thing that could reconcile those was the agent's own filter.

**Fix:** remove the two exclusions. Verified afterwards by generating a real share access and watching
it arrive — `kingslanding` 5140 went **0 to 27**, 5145 **0 to 72**, and later **720** events over two
days.

**Time-machine detail that matters:** the exclusion was introduced around 2026-11-20. The daily 5140
alert volume tells the story directly:

```
2026-11-17    239,572
2026-11-18  1,148,976
2026-11-19    554,508
2026-11-20     10,635     <- exclusion introduced here
...            ~700-2,300/day through 2026-12-03
```

So every test row with a window before 2026-11-20 was scored against a working data path, and every
row after it was scored against a broken one. **This is what invalidated row 43's original TN** (5.13).

---

## 3. Detection Rule Development

### 3.0 Inventory

Measured by enumerating `/var/ossec/etc/rules/` — **14 files, 185 rules**. An earlier claim of "170
rules across 3 files" was wrong because I grepped one file and stopped.

```
local_rules.xml               127 rules   65.1 KB
local_rules_hardening.xml      13 rules    6.1 KB
local_rules_evasion.xml         7 rules    5.0 KB
local_rules_phase10.xml         7 rules    2.7 KB
local_rules_phase11b.xml        3 rules    2.4 KB
local_rules_phase11.xml         2 rules    1.2 KB
local_rules_phase12.xml         5 rules    2.8 KB
local_rules_phase13.xml         6 rules    2.8 KB
local_rules_phase14.xml         1 rule      0.5 KB
local_rules_phase15b.xml        6 rules    2.6 KB
local_rules_phase15.xml         3 rules    2.4 KB
local_rules_tunnel.xml          6 rules    3.3 KB
local_rules_adcs.xml            5 rules    3.6 KB
local_rules_canary.xml.disabled  -         0.6 KB   (disabled, not loaded)
```

### 3.1 phase10 — PowerShell and credential-file access

| Rule | Lvl | Event | Detection |
|---|---|---|---|
| `100310` | 10 | 4663 | access to NTDS.dit or a registry hive file |
| `100311` | 10 | 4663 | access to a key-material file |
| `100312` | 13 | `if_sid 91802` | AMSI bypass in a script block |
| `100313` | 11 | `if_sid 91802` | PowerShell download / in-memory execution cradle |
| `100314` | 14 | `if_sid 91802` | credential-theft tooling named in a script block |
| `100315` | 12 | `if_sid 91802` | privileged group modification issued from a script block |
| `100316` | 10 | `if_sid 91802` | Defender or firewall tampering in a script block |

**Why this shape:** all seven either consume 4663 (handle-level object access) or chain off `91802`
(the stock Sysmon script-block decoder group). Text-matching inside a script block is the only way to
detect intent that never produces a distinct Windows event — an AMSI bypass and a credential dump look
identical at the process level.

**False positives:** none material. `100316` fired 5x in row 14 (Defender disabled) and is a genuine
match.

**Coverage note:** `100310`/`100311` depend on Handle Manipulation auditing, which is **No Auditing**
in this estate (2.5). They cannot fire here regardless of the object being touched — a rule-side gap
that is actually a collection gap.

### 3.2 phase11 / phase11b — certificate material, Kerberos failures

| Rule | Lvl | Event | Detection |
|---|---|---|---|
| `100320` | 13 | channel | certificate material written to a directory object |
| `100321` | 15 | 5136 | CA certificate material modified on an object |
| `100326` | 5 | 4771 | Kerberos pre-auth failed — wrong password |
| `100327` | 12 | 4769 | RC4 service ticket for a privileged service |
| `100330` | 16 | 1102 | audit log cleared |

**Why:** `100327` is the Kerberoast-and-escalate signal — RC4 specifically, on a privileged service,
which separates it from routine AES ticket traffic. `100330` duplicates `100142`/`100400` deliberately
at a different level so it appears in the 12+ mail band.

### 3.3 phase12 — Kerberos enumeration and forgery prep

| Rule | Lvl | Event | Detection |
|---|---|---|---|
| `100341` | 3 | 4768 | AS-REQ for a non-existent principal |
| `100340` | 10 | `if_matched 100341` | username enumeration — repeated non-existent AS-REQs |
| `100342` | 5 | 4771 | pre-auth failed, bad password |
| `100343` | 6 | 4771 | pre-auth failed, account state error |
| `100344` | 12 | 4769 | AES service ticket for krbtgt — forgery prep |

**Why:** `100341` is deliberately level 3 so it is stored (per `log_alert_level=3`) but never mails.
The useful detection is the *aggregation* — `100340` fires on the parent matching twice. `100344`
exists because a krbtgt service ticket is almost never legitimate.

**Measured:** `100340` fired 8x in row 1. `100344` fired in the row-48 forged-ticket window as part of
the chain.

### 3.4 phase13 — LDAP volume (the hardest design problem in the estate)

| Rule | Lvl | Event | Detection |
|---|---|---|---|
| `100349` | **0** | channel | anchor: `Directory Service` channel |
| `100350` | 6 | 2889 | unsigned (no sign/seal) LDAP bind |
| `100351` | 12 | `if_matched 100350` | repeated unsigned binds |
| `100360` | **0** | 1644 | **gate** — counts LDAP bursts, never alerts |
| `100353` | 8 | `if_matched 100360` | expensive / inefficient LDAP search |
| `100354` | 13 | `if_matched 100353` | LDAP search flood |

**Why the level-0 anchor:** Directory Service events do **not** enter the rule tree via the stock
`60000` Windows group. A level-0 anchor on `if_group windows` plus the channel field is the pattern
that works. Everything else chains from `100349`.

**Why the gate is a separate rule:** Wazuh requires `if_matched_sid` on any rule using
`frequency`/`timeframe`. The loader rejects it outright otherwise:

```
ERROR: Invalid use of frequency/context options. Missing if_matched on rule '100353'
```

So the gate cannot live on `100353`; it is an upstream level-0 parent that counts and never alerts.

**False-positive history — the dominant defect in the estate.** `100353` was level 3, ungated, and
fired per-event: measured **15,540 alerts/hour** with no attacker present (~78% of all DC custom-alert
volume). Two proposed fixes provably could not work:

- **"Lower the level so it stops alerting"** — it had already been dropped from level 8 to **level 3**,
  and still fired 15,540/hour, because `log_alert_level=3`.
- **"Put `frequency` on `100353` directly"** — rejected by the loader as above.

The fix that does work is the level-0 gate, threshold-calibrated from measurement (Section 6).

### 3.5 phase15 — golden ticket, the detectable half

| Rule | Lvl | Event | Detection |
|---|---|---|---|
| `100394` | 10 | 4624 | network Kerberos logon by a privileged built-in account |
| `100361` | 11 | 4769 | privileged account obtained a ticket for a **machine** service |
| `100362` | 14 | `if_matched 100394` | repeated privileged network Kerberos logons |

**Why this shape.** The measured fingerprint of a successful forged-TGT use was:

```
4769  serviceName=KINGSLANDING$  targetUserName=administrator@SEVENKINGDOMS
4624  user=administrator  logonType=3  authenticationPackageName=Kerberos
and NO 4768 for administrator anywhere in the window
```

The absent 4768 is the real tell, but *"no AS-REQ for this user"* is a **stateful negative that Wazuh
XML cannot express**. What can be matched is the logon. Volume measured over 3 hours: administrator
type-3 Kerberos = 13, krbtgt = 0 — so the rule is quiet by construction.

**Duplicate-ID bug.** This rule was originally `100360`, colliding with the phase13 LDAP gate. phase13
loads first, so the phase15 rule was **silently dead**, and its child
`<if_matched_sid>100360</if_matched_sid>` was chaining onto the **LDAP gate** — a completely unrelated
rule. Renamed to `100394` with its child reference updated. Proven by the row-48 result: `100394`
fired, `100362` fired 4x.

### 3.6 phase14 — the Mimikatz rule that never matched

```xml
<rule id="100620" level="15">
  <if_group>windows</if_group>
  <field name="data.win.system.eventID">^1$</field>
  <field name="data.win.eventdata.commandLine">mimikatz|sekurlsa|lsadump|kerberos::ptt|wce\.exe|pwdump</field>
  <description>CRITICAL: Mimikatz command line detected (T1003.001)</description>
</rule>
```

**Two defects.** First, the prefix is `data.win.*` while 8 of 9 other rule files use `win.*`. Proven by
alert count rather than by inspection:

| Rule | Prefix | Alerts |
|---|---|---|
| `100264` | `win.` | **15** |
| `100144` | `win.` | **33** |
| `100620` | `data.win.` | **0** |

It could never match anything. Second, the `commandLine` field has no `type="pcre2"`, so it is a
literal-substring match; the `|` characters are separators in Wazuh's OR syntax, which happens to work
here, but is fragile.

Fixed to `win.*`. Confirmed firing afterwards (`100620` x2 in the row-48 window).

### 3.7 phase15b — spray detection via aggregation

| Rule | Lvl | Detection |
|---|---|---|
| `100371` | 5 | NTLM validation failed — bad password |
| `100372` | 6 | NTLM validation for a non-existent account |
| `100370` | 5 | Kerberos pre-auth failed — bad password |
| `100375` | 5 | logon failure — bad username or password |
| `100373` | 12 | slow spray — 5 failures in 10 minutes |
| `100374` | 13 | sustained slow spray — 10 failures in 1 hour |

**Why:** the level-5 rules are the raw material; the level-12/13 aggregations are the detection.
`100374` scored row 2 and row 3 (TP at 13).

### 3.8 evasion — vendor path abuse

| Rule | Lvl | Detection |
|---|---|---|
| `100381` | 12 | shortcut written to a Startup folder |
| `100382` | 14 | interpreter planted a Startup shortcut |
| `100383` | 14 | executable launched via a Startup shortcut |
| `100384` | 13 | file written into the per-user Startup folder |
| `100385` | 13 | executable written into a trusted vendor update path |
| `100386` | 15 | **unsigned** binary executed from a trusted vendor path |
| `100387` | 15 | interpreter masquerading in a trusted vendor path |

**Why:** `100386`/`100387` are the ones that matter. Masquerading (T1036.005) produces no distinct
Windows event — the process is legitimately named, legitimately located, and only the signature or the
interposed interpreter gives it away.

**Measured gap:** battery 5 dropped 10 vendor masquerades with **valid Microsoft/Zoom/Slack/etc.
signatures** into vendor directories. `100151` caught the LOLBin executions; **no rule mentions the
vendor names**, and `100387` keys on an interpreter in a vendor path which the masquerades avoid by
being the vendor binary itself.

### 3.9 hardening — anti-forensics

| Rule | Lvl | Detection |
|---|---|---|
| `100400` | 13 | Security audit log cleared (T1070.001) |
| `100401` | 11 | Windows event log cleared |
| `100402` | 12 | event logging service shut down (1100) |
| `100403` | 10 | event log full (1104) |
| `100404` | 12 | ETW session stopped/deleted via logman |
| `100413` | 8 | ETW trace sessions enumerated via logman |
| `100405` | **14** | event channel disabled via wevtutil |
| `100406` | 12 | log cleared via wevtutil |
| `100407` | 10 | audit policy enumerated via auditpol |
| `100408` | 13 | ETW autologger disabled (Start=0) |
| `100409` | 13 | WMI event filter registered (fileless persistence) |
| `100410` | 13 | WMI event consumer registered |
| `100411` | **15** | WMI filter-to-consumer binding created — active fileless persistence |

**This file was missed entirely at first.** An earlier inventory was built from a rule-ID range
(`100100-100399`) rather than from the rule files, so `100400-100413` never appeared — and the
conclusion drawn was that log clearing and ETW tampering were blind spots. They are not. The ruleset
had been firing the whole time: **2,717 x `1004xx` alerts, 312 on a single day.**

**Cost of the error:** `100407` (auditpol enumeration) fired **2,648 times** and was a second noise
source nobody had counted.

### 3.10 tunnel — egress and reverse tunnels

| Rule | Lvl | Detection |
|---|---|---|
| `100388` | 12 | outbound SSH to `destinationIp:22` |
| `100389` | 13 | outbound SSH client started by a parent |
| `100390` | **15** | reverse SSH tunnel requested |
| `100391` | 10 | SSH port forward or proxy |
| `100392` | 14 | alternative tunnelling tool (chisel/ligolo) by command line |
| `100393` | 15 | tunnelling activity on a DC |

**Measured gap:** the DC reaches `192.168.56.3` on **port 22 only**, so every tunnel in battery 6 rode
SSH. `100388` should have caught them — `100390` never fired (row 31, PARTIAL).

### 3.11 adcs — see Section 7

### 3.12 Dedicated subsection — the rule-tree node limit

**What it is.** Wazuh compiles every rule's `<field>` regexes into a DFA and counts the nodes. Two
thresholds are derived from physical RAM and **enforced at load time**:

```
analysisd.rule_tree_memory_warning = 25%  ->  48,509,312 nodes
analysisd.rule_tree_memory_limit   = 40%  ->  77,614,899 nodes
```

(The brief for this document says "25% = 77,614,899". That conflates the two: 25% is the *warning*, 40%
is the *limit*. Measured values above.)

If the tree exceeds the limit, `analysisd` aborts during startup:

```
ERROR: (5108) Rule '100500' exceeds the rule tree node limit
       (77614899 nodes in the tree, 29558098 added by this rule)
       Ruleset loading aborted.
```

**Why a single rule can cost 29 million nodes.** Each `|` alternative in a `pcre2` field opens a new DFA
path. A rule matching eight alternatives on an unconstrained field costs roughly eight times a single
match, and the cost compounds across every other rule's paths. `100500` added **29,558,098 nodes by
itself — 38% of the entire hard limit**, from one `<rule>` element. The log shows it escalating as the
regex was widened across attempts:

```
28321106 added by this rule   (ERROR, 23:58:12)
29558098 added by this rule   (ERROR, 00:04:32)
```

**Which rules were attempted.** `100500` is the only one whose node cost was directly measured before
rejection, and it was **deleted** at 00:04:38 — six seconds after the last error. A separate batch of 14
rules (`100500/501/510/520/521/530/531/610/620/621/630/631/640/650`) was listed in a later handoff as
"blocked on the node limit, needs 8 GB". **13 of those 14 IDs do not exist in any rule file.** The 14th,
`100620`, exists and loads fine. That premise was inherited without checking and is retracted in 5.15.

**What actually worked around it:**

- `100500` deleted — this *was* the fix, not a workaround.
- A `.disabled` suffix on `local_rules_canary.xml` kept an experimental file out of the loader.
- `100131` was removed from the live ruleset for a period (see 5.11) — **not** for node reasons; its
  removal is unexplained and is treated as a regression, not a mitigation.

**Resolution and the honest limit.** Current state:

```
Total rules enabled: 49,343,879
warning threshold  : 48,509,312   -> 101.7% consumed  (warning fires)
hard limit         : 77,614,899   ->  63.6% consumed
Ruleset loading aborted: 0
```

```mermaid
pie title Rule Tree Node Budget — hard limit 77,614,899 nodes
    "Loaded rules (49,343,879)" : 49343879
    "Deleted rule 100500 would have added (29,558,098)" : 29558098
    "Remaining headroom (28,271,020)" : 28271020
```

The ruleset loads and runs at 5,921 MiB. **More RAM would not unblock anything, because nothing is
blocked.** The warning is a threshold notification, not a failure. What is genuinely constrained is the
*margin*: at 49.3M nodes against a 77.6M hard limit, a single pathological rule of `100500`'s class
would still trip it. The operational rule that follows is not "add RAM" but **run `wazuh-analysisd -t`
before every restart** — that is what caught the duplicate ID and the field-prefix bug, neither of
which is visible by reading the XML.

---

## 4. Attack Campaign

48 ground-truth rows: 32 malicious, 10 benign, 6 excluded. All rows are `host=KINGSLANDING`. Scored
with `--pad 120 --attacker-ip 192.168.56.3 --rules 100100-100699`.

The campaign itself (2026-11-24 23:30 to 2026-11-25 10:25 UTC): 6 batteries, ~1,150 discrete actions,
33 techniques, ~16,000 DC alerts of which 3,080 at level >= 10. Level distribution: lvl16 665, lvl15
456, lvl14 69, lvl13 994, lvl12 132, lvl11 662, lvl10 102; low-noise band lvl8 15,204 and lvl3 7,079.
All attacks benign — marker files, no payloads; artefacts removed and verified.

```mermaid
flowchart TD
    subgraph RECON ["Phase 1 - Reconnaissance and Initial Access"]
        R1["T1087.002 - Kerberos user enum\nGetNPUsers.py -no-pass\n100340 TP - row 1"]
        R2["T1087.002 - RID cycling SAMR\nlookupsid.py\n100374 TP - row 2"]
        R3["T1110.003 - Password spray\ncrackmapexec smb\n100374 TP - row 3"]
        R4["T1557.001 - LLMNR/NBT-NS bait\nresponder\n100231 TP - row 26"]
        R5["T1087.002 - net user /domain recon\nnet user /domain\nnone FN gap - row 17"]
        R6["T1087.002 - LDAP search flood\nldapsearch bulk\n100354 TP - row 24"]
    end

    subgraph PERSIST ["Phase 2 - Persistence"]
        P1["T1136.001 - User creation\n4720 x2\n100144 TP - row 4"]
        P2["T1053.005 - Scheduled task\n4698 x1\n100192 TP - row 9"]
        P3["T1543.003 - Service install\n4697 x1\n100195 TP - row 8"]
        P4["T1547.001 - Registry Run key\nSysmon 13\nEXCLUDED alert-anchored - row 7"]
    end

    subgraph PRIV ["Phase 3 - Privilege Escalation and Domain Dominance"]
        V1["T1098 - Added to Domain Admins\n4728 x1\n100140 TP lvl14 - row 5"]
        V2["T1098 - Password reset\n4724 x3\n100121 TP - row 6"]
        V3["T1098 - userAccountControl modify\n4738 x4\n100172 TP - row 20"]
        V4["T1098 - Privileged group dir write\n5136 x21\n100170 TP lvl16 - row 21"]
        V5["T1098 - GPO modification\n5136 x9\n100170 TP - row 22"]
        V6["T1098 - Roastable user create\n4738 x10\n100122+100144 TP - row 23"]
        V7["T1136.002 - Machine account create\n4741 x1\n100264 TP - row 19"]
    end

    subgraph CRED ["Phase 4 - Credential Access"]
        C1["T1003.006 - DCSync DRSUAPI\nsecretsdump.py\n100102 TP - row 10"]
        C2["T1558.004 - AS-REP roast\nGetNPUsers.py no-preauth\n100103 TP - row 11"]
        C3["T1558.003 - Kerberoast SPN\nGetUserSPNs.py AES\n100101 PARTIAL AES vs RC4 - row 12"]
        C4["T1003.001 - LSASS dump\nprocdump -ma lsass.exe\n100197 TP - row 25"]
        C5["T1003 - PS credential tooling\nscript block 4104\n100314 TP - row 33"]
    end

    subgraph EVADE ["Phase 5 - Defense Evasion and Anti-Forensics"]
        E1["T1562.001 - Defender disabled\nSet-MpPreference\n100316 TP - row 14"]
        E2["T1562.002 - Audit policy tampered\nauditpol.exe 4719\n100143 TP - row 15"]
        E3["T1070.001 - Security log cleared\n1102 x1\nnone FN doc gap - row 13"]
        E4["T1070.006 - Timestomping\nSysmon EID2 x15\n100218 TP - row 27"]
        ETW1["T1562 - ETW session stopped\nlogman stop\n100404 rule exists"]
        ETW2["T1562 - ETW autologger disabled\nreg Start=0\n100408 rule exists"]
        ETW3["T1562 - Event channel disabled\nwevtutil sl\n100405 lvl14"]
        ETW4["T1059 - WMI filter registered\nfileless persistence\n100409-100411 rule exists"]
    end

    subgraph EXEC ["Phase 5b - Execution and LOLBAS"]
        X1["T1059.001 - PS encoded command\n4104 x451\n100187 TP - row 16"]
        X2["T1059.001 - PS download cradle\nIEX IWR\n100313 TP - row 32"]
        X3["T1036.005 - Vendor masquerade LOLBAS\nmshta + certutil\n100151 TP - row 29"]
        X4["T1036.005 - Teams updater masquerade\nUpdate.exe Teams.exe\nnone FN signed binary gap - row 28"]
        X5["T1036.007 - Double-extension startup\nmalware.pdf.exe\nEXCLUDED no raw event - row 30"]
        X6["T1572 - Reverse SSH tunnel\nssh.exe -R\n100390 PARTIAL cmd-line miss - row 31"]
    end

    subgraph ADCS ["Phase 6 - ADCS and Certificate Abuse"]
        A1["T1552.004 - CA private key export\ncertutil -backupKey\n100560+100561+100562 TP - row 46"]
        A2["T1649 - ESC7 add CA officer\nManageCA ACL write\nEXCLUDED no SACL on CA - row 47"]
        A3["T1558.001 - Forged golden ticket\nkrbtgt hash then PAC-less TGT\n100394 TP + 100362x4 - row 48"]
    end

    RECON --> PERSIST
    RECON --> CRED
    PERSIST --> PRIV
    PRIV --> CRED
    CRED --> EVADE
    EVADE --> EXEC
    PRIV --> ADCS
    CRED --> ADCS
```

### 4.1 Discovery / Reconnaissance (T1087.002)

| Row | Technique | Command | Telemetry | Expected | Result |
|---|---|---|---|---|---|
| 1 | Kerberos user enumeration | `GetNPUsers.py -no-pass` | 4768 x28 | `100340` | **TP** (100340 x8) |
| 2 | RID cycling SAMR | `lookupsid.py` | 4625 x7 | `100374` | **TP** (100374 x6) |
| 3 | Password spray | `crackmapexec smb -u users.txt -p ...` | 4625 x7 (same events as row 2) | `100374` | **TP** |
| 17 | Recon `net user /domain` | `net user /domain` | 4688 `net.exe` x25 | `none` | **FN** — gap by design |
| 24 | LDAP search flood | `ldapsearch` bulk | 1644 x686 | `100354` | **TP** (100354 x35) |
| 26 | LLMNR/NBT-NS bait | `responder` | Sysmon 22 x159 | `100231` | **TP** (100231 x82) |

Row 17 is scored FN **by construction**: `expected_rules=none` records a technique for which no custom
rule exists. `100180` (recon domain enumeration) and `100232` exist but key on different command lines
than the one used. This is a real coverage gap, not a scoring artefact.

### 4.2 Credential Access (T1003, T1558)

| Row | Technique | Command | Telemetry | Expected | Result |
|---|---|---|---|---|---|
| 10 | DCSync DRSUAPI | `secretsdump.py -just-dc` | 4662 x67 | `100102` | **TP** (100102 x43) |
| 11 | AS-REP roast | `GetNPUsers.py` (no preauth) | 4768 x22 | `100103` | **TP** — see note |
| 12 | Kerberoast SPN | `GetUserSPNs.py` | 4769 x45 | `100101` | **PARTIAL** — 100101 did not fire |
| 25 | LSASS memory access | `procdump -ma lsass.exe` | Sysmon 10 x3,491 | `100197` | **TP** (100197 x20) |
| 33 | PowerShell credential tooling | script block | 4104 x329 | `100314` | **TP** (100314 x3) |

**Row 11 carries a ground-truth correction.** The campaign document originally recorded AS-REP as "not
detected". It *was* detected — `100103` (level 12) fired. The document was wrong, not the rule.

**Row 12 is the most interesting PARTIAL.** `100101` is the RC4-only Kerberoast rule. The tickets in this
campaign were **AES**, so `100101` correctly did not fire — it would have been a false positive if it
had. A second rule (`100106`, level 12, added during this engagement) targets the AES case
specifically. Row 12's expected rule should arguably be `100106`; leaving it as `100101` records an
accurate "the RC4 rule did not fire on AES traffic" rather than a miss.

**Why `100106` was added rather than widening `100101`:** `100101` means "RC4 only" in four existing
alerts and in the campaign record. Widening it would have retroactively changed what those historical
alerts mean. A new rule ID was the correct call.

### 4.3 Persistence (T1053, T1543, T1547)

| Row | Technique | Telemetry | Expected | Result |
|---|---|---|---|---|
| 7 | Registry Run key | Sysmon 13 | `100194` | **EXCLUDED** — alert-anchored only; 233 unfilterable reg writes |
| 8 | Service install | 4697 x1 | `100195` | **TP** (100195 x8) |
| 9 | Scheduled task | 4698 x1 | `100192` | **TP** (100192 x1) |
| 42 | create + delete scheduled task (benign) | 4698 | `100192` | **FP** — 100192 fired on a legitimate task creation |

Row 7 is excluded because the window was derived from the alert rather than the raw event — that is
circular and would score TP regardless of rule quality.

### 4.4 Privilege Escalation / Domain Dominance (T1098, T1136)

| Row | Technique | Telemetry | Expected | Result |
|---|---|---|---|---|
| 4 | User creation | 4720 x2 | `100144` | **TP** |
| 5 | Added to Domain Admins | 4728 x1 | `100140` | **TP** (lvl 14) |
| 6 | Password reset | 4724 x3 | `100121` | **TP** |
| 19 | Machine account created | 4741 x1 | `100264` | **TP** — `EVILPC01$` by `vagrant` |
| 20 | userAccountControl modified | 4738 x4 | `100172` | **TP** |
| 21 | Privileged group via dir write | 5136 x21 | `100170` | **TP** (lvl 16) |
| 22 | GPO modification | 5136 x9 | `100170` | **TP** — wrong attribution, see note |
| 23 | Roastable user create/change | 4738 x10 | `100122;100144` | **TP** |
| 46 | ADCS CA private key export | 5059 x4, 5061 x2, 5058 x2 | `100560;100562` | **TP** |
| 48 | Golden/silver ticket forged logon | 4624 type-3 Kerberos | `100394` | **TP** |

**Row 19** is the cleanest single-event detection in the set: `100264`'s gate is `subjectUserName !~
\$$` — a *user* creating a machine account — and it fired on the actual RBCD attack computer creation.

**Row 22** — GPO modification — is marked "wrong attribution" in the ground truth. `100170` fired, but it
is the privileged-group rule; the GPO-specific `100171` did not. The row scores TP because a custom rule
fired, which is exactly the weakness the scorer's PARTIAL category exists to expose.

**Row 46** — the ADCS proof. `certutil -backupKey -f -p` as `vagrant` exported `SEVENKINGDOMS-CA.p12`
(2,655 bytes). Eight events arrived (5059 x4, 5061 x2, 5058 x2), all `subject=vagrant`. All three ADCS
rules fired:

```
2026-12-05T00:50:46  rule=100560 lvl=15  subj='vagrant' key='SEVENKINGDOMS-CA'
2026-12-05T00:50:46  rule=100561 lvl=12
2026-12-05T00:50:46  rule=100562 lvl=12
```

**Row 48** — the forged-ticket proof. DCSync as `SEVENKINGDOMS\Administrator`, hash extracted, ticket
forged, type-3 Kerberos logon attempted. Result:

```
2026-12-05T01:02:52  rule=100394 lvl=10
  target='Administrator'  ip='fe80::9599:bbcf:7c16:8a74'
  PHASE15: network Kerberos logon by privileged built-in account
+ chain rule 100362 x4
```

**Precondition, stated plainly:** DA credentials were required. `100394` tests the **use phase** — a
forged TGT being used — not the escalation path that produced it. That distinction is recorded in the
row's notes so the matrix does not silently claim a privilege escalation that did not happen.

### 4.5 Defense Evasion (T1070, T1562, T1036)

| Row | Technique | Telemetry | Expected | Result |
|---|---|---|---|---|
| 13 | Security log cleared | 1102 x1 | `none` | **FN** — gap by design |
| 14 | Defender disabled | 5001 x1 | `100316` | **TP** (100316 x5) |
| 15 | Audit policy tampered | 4719 x2 | `100143` | **TP** |
| 27 | Timestomping | Sysmon 2 x15 | `100218` | **TP** (100218 x13) |
| 28 | Teams updater masquerade | full_log "Teams" x113 | `none` | **FN** — gap by design |
| 29 | Vendor masquerade LOLBAS | 4688 mshta + certutil | `100151` | **TP** (100151 x13) |
| 30 | Double-extension startup file | Sysmon 11 | `100240` | **EXCLUDED** — no raw pdf.exe creation found |

**Row 13 is the one that stings.** A security log was cleared and `expected_rules=none` records it as a
known gap. But `100142` (level 16), `100330` (level 16) and `100400` (level 13) all exist and all key on
exactly this. The gap is not in the ruleset — it is in the ground truth, which was authored before the
hardening file was inventoried (3.9). **This FN is a documentation defect, not a detection defect.**

**Row 28** is a genuine gap: Teams is not installed on this DC, a Microsoft-signed `cmd.exe` was copied
in as `Update.exe`/`Teams.exe`/`Squirrel.exe` with valid signatures, all 10 events were captured, and
**zero alerts mentioned Teams**.

### 4.6 Lateral Movement / Execution / C2 (T1059, T1572)

| Row | Technique | Telemetry | Expected | Result |
|---|---|---|---|---|
| 16 | Encoded hidden PowerShell | 4104 x451 | `100187` | **TP** (100187 x3) |
| 32 | PowerShell download cradle | 4104 x372 | `100313` | **TP** (100313 x7) |
| 31 | Reverse SSH tunnel | 4688 `ssh.exe` x5 | `100390` | **PARTIAL** — 100390 never fired |

**Row 31** is the most actionable PARTIAL. The DC reaches the attacker on **port 22 only**, so all four
tunnels in battery 6 rode SSH, with functional proof (LDAP via `127.0.0.1:2389` returned
`kingslanding.sevenkingdoms.local`). `100388`/`100389`/`100391`/`100392` all exist; `100390` (reverse
tunnel, level 15) did not fire. Five `ssh.exe` process creations were captured, so the telemetry is
there — this is a rule-logic miss on the command-line shape.

### 4.8 Full per-row verdict table — all 48 rows

The definitive ground-truth table. Every row is listed, including the 6 excluded — a reader
can reproduce the entire scoring from this table plus `tests.csv` and `wazuh_eval.py`.

Window timestamps are the `start` / `end` columns exactly as stored; the scorer applies
`--pad 120` on top of these. "Alerts" is the count of custom-range alerts
(`rule.id 100100-100699`) on `kingslanding` inside the padded window. A dash means the row
was not scored (excluded) or the window contained no custom alert.

| Row | Label | Technique | MITRE | Window (UTC) | Expected | Verdict | Alerts | Reason |
|---|---|---|---|---|---|---|---|---|
| 1 | mal | Kerberos user enumeration | T1087.002 | 11-25 00:00:50 → 00:08:48 | 100340 | **TP** | 812 | 100340 x8 |
| 2 | mal | RID cycling SAMR | T1087.002 | 11-24 23:58:14 → 11-25 00:06:33 | 100374 | **TP** | 917 | 100374 x6 |
| 3 | mal | Password spray | T1110.003 | 11-24 23:58:14 → 11-25 00:06:33 | 100374 | **TP** | 917 | same events as row 2 |
| 4 | mal | User creation | T1136.001 | 11-25 00:06:23 → 00:06:24 | 100144 | **TP** | 214 | 100144 x2 |
| 5 | mal | Added to Domain Admins | T1098 | 11-25 00:06:29 → 00:06:29 | 100140 | **TP** | 208 | 100140 x1, lvl 14 |
| 6 | mal | Password reset | T1098 | 11-25 00:06:23 → 00:06:29 | 100121 | **TP** | 214 | 100121 x3 |
| 7 | **exc** | Registry Run key persistence | T1547.001 | 11-25 00:06:41 → 00:06:41 | 100194 | **EXCLUDED** | — | alert-anchored window; 233 unfilterable Sysmon-13 writes |
| 8 | mal | Service install | T1543.003 | 11-25 00:06:39 → 00:06:39 | 100195 | **TP** | 212 | 100195 x8 |
| 9 | mal | Scheduled task persistence | T1053.005 | 11-25 00:06:42 → 00:06:42 | 100192 | **TP** | 211 | 100192 x1 |
| 10 | mal | DCSync DRSUAPI | T1003.006 | 11-25 00:52:01 → 00:56:52 | 100102 | **TP** | 2,412 | 100102 x43 |
| 11 | mal | AS-REP roast | T1558.004 | 11-25 00:49:40 → 00:56:49 | 100103 | **TP** | 3,101 | 100103 x1 (ground truth said "not detected" — wrong) |
| 12 | mal | Kerberoast SPN | T1558.003 | 11-25 00:48:51 → 00:57:51 | 100101 | **PARTIAL → FN** | 3,190 | 100101 is RC4-only; campaign tickets were AES |
| 13 | mal | Security log cleared | T1070.001 | 11-25 00:53:47 → 00:53:47 | none | **FN** | 2,893 | `expected_rules=none` — but 100400/100330 exist |
| 14 | mal | Defender disabled | T1562.001 | 11-25 01:32:10 → 01:32:10 | 100316 | **TP** | 108 | 100316 x5 |
| 15 | mal | Audit policy tampered | T1562.002 | 11-25 00:54:00 → 00:54:00 | 100143 | **TP** | 2,905 | 100143 x2 |
| 16 | mal | Encoded hidden PowerShell | T1059.001 | 11-25 03:00:36 → 03:12:50 | 100187 | **TP** | 861 | 100187 x3 |
| 17 | mal | Recon net user /domain | T1087.002 | 11-25 01:40:08 → 01:42:46 | none | **FN** | 1,181 | `expected_rules=none` — no rule keys on 4688 net.exe |
| 18 | **exc** | WMIC process create | T1047 | 11-25 02:05:07 → 02:05:07 | — | **EXCLUDED** | — | no raw WMIC event on either archive day; action unverified |
| 19 | mal | Machine account created | T1136.002 | 11-25 00:54:25 → 00:54:25 | 100264 | **TP** | 1,607 | 100264 x1 — `EVILPC01$` by `vagrant` |
| 20 | mal | userAccountControl modified | T1098 | 11-25 00:52:01 → 00:52:03 | 100172 | **TP** | 2,055 | 100172 x5 |
| 21 | mal | Privileged group via dir write | T1098 | 11-25 00:52:10 → 00:57:20 | 100170 | **TP** | 2,652 | 100170 x1, lvl 16 |
| 22 | mal | GPO modification | T1098 | 11-25 00:54:28 → 00:57:20 | 100170 | **TP*** | 1,655 | 100170 fired; 100171 (the GPO rule) did not |
| 23 | mal | Roastable user create/change | T1098 | 11-25 01:57:02 → 01:57:07 | 100122;100144 | **TP** | 331 | 100122 x10, 100141 |
| 24 | mal | LDAP search flood | T1087.002 | 11-25 02:15:07 → 02:21:41 | 100354 | **TP** | 912 | 100354 x35 |
| 25 | mal | LSASS memory access | T1003.001 | 11-25 02:44:01 → 02:51:59 | 100197 | **TP** | 448 | 100197 x20 |
| 26 | mal | LLMNR NBT-NS bait | T1557.001 | 11-25 01:40:08 → 01:47:51 | 100231 | **TP** | 1,058 | 100231 x82 |
| 27 | mal | Timestomping | T1070.006 | 11-25 03:06:43 → 03:12:07 | 100218 | **TP** | 795 | 100218 x13 |
| 28 | mal | Teams updater masquerade | T1036.005 | 11-25 02:34:26 → 02:38:42 | none | **FN** | 561 | `expected_rules=none` — signed binary in vendor path |
| 29 | mal | Vendor masquerade LOLBAS | T1036.005 | 11-25 02:49:14 → 03:08:55 | 100151 | **TP** | 818 | 100151 x13 |
| 30 | **exc** | Double-extension startup file | T1036.007 | 11-25 02:40:19 → 02:40:19 | 100240 | **EXCLUDED** | — | alert-anchored; no raw `pdf.exe` creation found |
| 31 | mal | Reverse SSH tunnel | T1572 | 11-25 03:10:18 → 03:20:06 | 100390 | **PARTIAL → FN** | 1,024 | 100390 never fired; 5x `ssh.exe` in 4688 |
| 32 | mal | PowerShell download cradle | T1059.001 | 11-25 03:04:09 → 03:12:50 | 100313 | **TP** | 812 | 100313 x7 |
| 33 | mal | PowerShell credential tooling | T1003 | 11-25 00:47:41 → 01:00:51 | 100314 | **TP** | 3,290 | 100314 x3 |
| 34 | **ben** | RDP/interactive logon as DA | — | 12-01 21:31:21 → 21:31:43 | 100184;100344;100360;100361 | **FP** | 14 | 100184 x4 — legitimate DA logon flagged |
| 35 | **exc** | `runas /user:...\Administrator` | — | 12-01 21:34:43 → 21:35:08 | — | **EXCLUDED** | — | interactive runas failed, no process created |
| 36 | **ben** | `gpupdate /force` | — | 12-01 21:38:08 → 21:39:05 | 100304 | **FP** | 11 | 100304 x2 |
| 37 | **ben** | `Get-ADUser -Filter *` | — | 12-01 21:42:06 → 21:42:28 | 100354 | **FP** | 9 | 100354 x4 — a read-only LDAP query |
| 38 | **ben** | Defender quick scan | — | 12-01 21:45:29 → 21:46:21 | 100197 | **FP** | 24 | 100197 x16 — the AV scanning LSASS |
| 39 | **ben** | `Restart-Service WazuhSvc` | — | 12-01 21:49:22 → 21:50:05 | 100218 | **FP** | 88 | 100218 x8 |
| 40 | **ben** | user changes own password | — | 12-01 21:53:06 → 21:53:34 | 100121 | **TN** | 3 | 100121 silent — 4738 lacked the gated attribute |
| 41 | **exc** | add test user to non-priv group | — | 12-01 21:56:35 → 21:57:06 | — | **EXCLUDED** | — | original `Add-ADGroupMember` failed; user never created |
| 42 | **ben** | create + delete scheduled task | — | 12-01 22:00:07 → 22:00:40 | 100192 | **FP** | 21 | 100192 x1 |
| 43 | **ben** | `net use \\KINGSLANDING\SYSVOL` | — | **12-05** 01:15:40 → 01:17:00 | 100131 | **FP** | 14 | re-run on working telemetry; fired at 01:16:09 |
| 44 | **ben** | `Start-Process -Credential admin` | — | 12-02 00:11:04 → 00:11:27 | 100184 | **FP** | 13 | 100184 x5 |
| 45 | **ben** | AD user create/add/remove/delete | — | 12-02 00:14:27 → 00:15:03 | 100121;100122;100144 | **FP** | 18 | three rules fired on a legitimate lifecycle |
| 46 | mal | ADCS CA private key export | T1552.004 | **12-05** 00:50:00 → 00:51:30 | 100560;100562 | **TP** | 26 | 100560 x4, 100561 x2, 100562 x2 |
| 47 | **exc** | ESC7 add officer ManageCA | T1649 | 12-05 00:09:32 → 00:17:32 | 100563;100564 | **EXCLUDED** | — | CA object has no SACL; 5136 never fires |
| 48 | mal | Golden/silver ticket forged logon | T1558.001 | **12-05** 01:01:00 → 01:03:30 | 100394 | **TP** | 34 | 100394 x1, 100362 x4 |

**Row 22 is the one asterisked TP.** `100170` — the privileged-group rule — fired, so the scorer
counts it as a true positive. But the technique is GPO modification and the *GPO-specific* rule
`100171` did not fire. This is exactly the weakness the `PARTIAL` category exists to expose, and
it is recorded here rather than fixed, because changing `expected_rules` after the fact would be
editing the ground truth to suit the result.

**Three rows were re-anchored to 2026-12-05** (43, 46, 48) because their original windows
predated fixes to the collection path or the actions had not yet been run. Each notes the
verification timestamp in `tests.csv`.


### 4.7 Benign baseline (10 rows)

The purpose of these is to measure false positives with the same rigour as detections.

| Row | Action | Expected | Result |
|---|---|---|---|
| 34 | RDP/interactive logon as domain admin | `100184;100344;100360;100361` | **FP** |
| 35 | `runas /user:...\Administrator cmd` | — | **EXCLUDED** — interactive runas failed, no process created |
| 36 | `gpupdate /force` | `100304` | **FP** |
| 37 | `Get-ADUser -Filter * \| Select -First 50` | `100354` | **FP** |
| 38 | Defender quick scan | `100197` | **FP** |
| 39 | `Restart-Service WazuhSvc` | `100218` | **FP** |
| 40 | user changes own password | `100121` | **TN** |
| 41 | add test user to non-priv group (original failed) | — | **EXCLUDED** |
| 42 | create + delete harmless scheduled task | `100192` | **FP** |
| 43 | `net use \\KINGSLANDING\SYSVOL` | `100131` | **FP** (re-run; originally TN — 5.13) |
| 44 | `Start-Process -Credential admin` | `100184` | **FP** |
| 45 | AD user create/add/remove/delete | `100144;100121;100122` | **FP** |

**Nine of ten benign actions tripped a rule.** That is the honest shape of the false-positive problem,
and it is *not* dominated by any single rule:

- `100184` (explicit credentials) fires on legitimate `Start-Process -Credential` and RDP.
- `100354` (LDAP flood) fires on `Get-ADUser -Filter *`.
- `100197` (LSASS access) fires on a Defender quick scan.
- `100218` (timestomping) fires on `Restart-Service`.
- `100131` (share access) fires on any user reading SYSVOL.
- `100144`/`100121`/`100122` fire on legitimate AD user lifecycle operations.

The only clean TN is a password change, where `100121` did not fire because the `4738` event did not
carry the attribute the rule keys on.

---

> **CRITICAL — rule `100353` produced 653,195 alerts, 91.3% of the corpus.**
>
> The dominant noise source. One rule, firing per event, swamped every other signal. Gated to
> 200/300 post-engagement: 0 alerts/hour since.

### 4.9 Alert volume analysis

Measured directly against the indexer with `track_total_hits: true`, over `kingslanding` and
rules `100100-100699` for 2026-11-24 → 2026-12-02.

**Total in scope: 715,276 alerts.** This differs from the 570,480 quoted in Section 6.1 — that
figure is the same query restricted to the *padded test windows*, this one is the whole date
range. Both are correct; they answer different questions, and the distinction matters (§4.9.3).

#### By rule — top 15

```
100353   653,195   91.3%   LDAP search, per-event flood      <- dominant noise
100354    35,172    4.9%   LDAP flood aggregation
100218     8,549    1.2%   timestomping
100148     8,459    1.2%   special privileges assigned (pre-fix)
100197     5,224    0.7%   LSASS memory access
100184     1,024    0.1%   explicit credentials
100110       990    0.1%   LSASS access (Sysmon 10 variant)
100407       756    0.1%   auditpol enumeration      <- second noise source
100236       353    0.0%   script payload created
100231       165    0.0%   LLMNR/NBT-NS bait
100374       115    0.0%   sustained password spray
100102       111    0.0%   DCSync DRSUAPI
100371       108    0.0%   NTLM validation failed
100304       106    0.0%   machine account TGT
100151        75    0.0%   LOLBin abuse
```

Everything below the top 15 is under 75 alerts. **88 of 191 rules fired at all** in this range;
103 never fired (§13).

#### By level

```
level 16     5,239    0.7%    highest severity
level 15        36    0.0%
level 14       147    0.0%
level 13    36,533    5.1%
level 12       437    0.1%
level 11     8,655    1.2%
level 10       971    0.1%
level  9     9,532    1.3%
level  8   572,947   80.1%    <- 100353 lives here
level  7         7    0.0%
level  6        20    0.0%
level  5       130    0.0%
level  3    80,622   11.3%    <- stock Wazuh Windows rules
```

**80.1% of all custom alerts are level 8**, and almost all of that is `100353`. The
`log_alert_level=3` config means level-3 stock rules are stored too, which is the second
largest bucket — 11.3% of the corpus is stock Windows noise that no custom rule claims.

#### By date

```
2026-11-24    49,068    campaign day 1
2026-11-25    34,379    campaign day 2
2026-11-26    38,125
2026-11-27   264,970    <- 5.4x the median; 100353 burst, no attacker present
2026-11-28    55,659
2026-11-29    66,746
2026-11-30    37,760
2026-12-01    68,235
2026-12-02    97,427
```

The 2026-11-27 spike is worth naming: **264,970 alerts on a day with no campaign activity**.
That is the single clearest argument for the `100353` gate — the SIEM's loudest day was not an
attack.

#### 4.9.3 Why 1.0% and 6.9% have different denominators

Alert-level precision is `attack-attributed alerts / all alerts in scope`. Both figures in
Section 6.3 are computed from the **scored windows only**, not the full date range:

| Figure | Numerator | Denominator | What it means |
|---|---|---|---|
| 1.0% | 5,836 (5,728 attack + 108 unplanned) | 570,480 | every custom alert inside a padded test window |
| 6.9% | 1,168 | 16,986 | the same, with `100353`+`100354` removed |

Neither figure says anything about detection quality. They say that **within the windows that
contain attacks, 99% of the alert volume is background**. The `100353` rule alone accounts for
91.3% of it. Removing it raises the ratio sixfold not because detection improved but because the
denominator collapsed.

> **A caution that applies to every precision figure in this document:** any alert-level ratio
> without its stated scope is meaningless. The same scorer produced 1.0%, 6.9%, 33.8% and a
> 10,000-document sampling artefact during this engagement, purely from what was fed in.


> **KEY FINDING — measurement discipline beats rule count.**
>
> Ten confident claims were disproved by later measurement during this engagement. Every
> correction is recorded in Section 10 rather than quietly edited, because the pattern matters
> more than the individual errors.

## 5. Problems Encountered and How Each Was Solved

Fifteen significant obstacles. Each entry records the symptom, **the hypothesis that was wrong**, the
cause found by measurement, the fix, and the lesson. Several entries are cases where my first
conclusion was confidently wrong.

### 5.1 Rule-tree node limit — manager will not start

**What happened.** `analysisd` sat at 1.48 GB RSS of a 5.9 GB VM and the daemon died repeatedly.
Symptom read as memory exhaustion.

**Wrong hypothesis.** The VM needed more RAM. This was proposed and half-acted-on (4096 to 6144 MB)
before the actual error was read.

**Actual cause.**

```
ERROR: (5108) Rule '100500' exceeds the rule tree node limit
       (77614899 nodes in the tree, 29558098 added by this rule)
       Ruleset loading aborted.
```

One `<rule>` added 29,558,098 DFA nodes — 38% of the 77.6M hard limit. `Ruleset loading aborted` means
`analysisd` exits *during startup*, and the memory churn of a failed load is what looked like an OOM.

**Fix.** Delete `100500`. It was already gone by the time this was investigated —
`local_rules_phase14.xml` mtime `00:04:38`, last node-limit error `00:04:32`. Validation afterwards:
`wazuh-analysisd -t` EXIT=0, no node error, `analysisd` survived unchanged (`up=2978s`).

**Lesson.** Read the actual error before scaling the hardware. A rejected ruleset is not a memory
problem, and more RAM would not have unblocked it.

### 5.2 paramiko SSH timeout on service restart

**What happened.** `wazuh-control restart` and `systemctl restart` blocked for 25+ seconds, killing the
SSH channel mid-command and returning a truncated result — indistinguishable from a failed restart.

**Wrong hypothesis.** The service was failing to start.

**Actual cause.** Paramiko's per-command timeout was shorter than the restart's wall-clock time. The
command succeeded; the *channel* died before the client read it.

**Fix.** Raise the timeout to 120 s and use `set_keepalive(15)` on the transport for long operations.
Where a restart result is needed, redirect to a file and read it in a follow-up call rather than holding
the channel open.

**Lesson.** A truncated SSH read is a transport failure, not an application failure. Every
restart-based measurement in this engagement is taken *after* a settle period, never from the restart
command's own exit code.

**Additional finding from the same class:** `wazuh-control restart wazuh-analysisd` does not restart
only analysisd — **it restarts the entire manager stack**, costing ~90 s of collection. That is recorded
here because it silently invalidated one measurement window before being spotted.

### 5.3 Percent-formatting in remote Python

**What happened.** Two remote file edits silently did nothing. A backup that was reported as created did
not exist. An edit to `ossec.conf` reported success with no change on disk.

**Wrong hypothesis.** Permissions, or the `sudo tee` redirection failing.

**Actual cause.** `%`-formatting was applied on the Windows side, but the format string also contained
`%s` belonging to a nested `awk`/PowerShell expression. The remote host received a path containing a
literal `%s`:

```
Copy-Item : Cannot find path 'C:\Users\vagrant\%s' because it does not exist.
```

**Fix.** Two patterns, both now used everywhere:

- `base64` the whole file content and `tee` it: `echo '<b64>' | base64 -d | sudo tee <path>`
- line-index insertion in Python, then write the whole file back

Never a `%`-format template containing a shell expression.

**Lesson.** If an edit reports success and the file on disk is unchanged, suspect the command string, not
the permissions. Verify by re-reading the file.

### 5.4 EID 5140/5145 not reaching the manager

**What happened.** `kingslanding` appeared to produce no network-share events at all. Zero in the alerts
index, zero in the archives index.

**Wrong hypothesis (twice).** First: "this host simply does not emit 5140" — a per-host collection
defect. Second: "`100131` is broken."

**Actual cause.** Three facts that could not coexist:

```
indexer query  5140 from kingslanding  ->  0
auditpol "File Share"                  ->  Success and Failure
Get-WinEvent 5140 on the DC locally    ->  1,751
daily alert history                    ->  1,941,879
```

Local events existed, the audit policy was correct, and nearly two million alerts were in the index. The
only element that could reconcile that is the agent's own filter:

```xml
<query>Event/System[EventID != 5140 and EventID != 5145 and EventID != 5156 and ...]</query>
```

**Fix.** Remove `EventID != 5140` and `EventID != 5145`. Back up first
(`ossec.conf.bak-5140fix-20261202T171549`, 10,389 bytes, verified before editing), XML-parse check
after, agent restart.

**Verification, and a correction.** Immediately after the restart the indexer still showed zero — and
that was reported as "forwarding unproven". **That was premature.** The agent had buffered ~163,000
events from a 16:58-17:16 outage and was replaying them in order; the 5140s were behind the backlog.
Once drained:

```
kingslanding 5140:  0 -> 27
kingslanding 5145:  0 -> 72
```

The control that distinguished "config filter" from "telemetry outage" was **4624/4634, which showed
healthy counts the whole time.**

**Lesson.** Compare against a control event ID before concluding a filter is still in place. A
reconnecting agent drains its backlog; "still zero" 5 minutes after the fix may just be queue position.

### 5.5 OpenSearch read-only state — disk at 99%

**What happened.** Ingestion stopped **at 12:19:52 for every agent**. The visible symptom was "no
alerts", which reads like a rules problem.

```
ERROR [publisher_pipeline_output] failed to publish events: temporary bulk send failure
WARNING Queue 'wazuh-states-vulnerabilities...': Too many requests, retrying in 1 second
last 60 min: alerts=0 archives=0        newest doc 18:17
```

**Wrong hypothesis.** The ruleset; then a Filebeat misconfiguration.

**Actual cause.** `/` at **99% (924 MB free on 61 GB)**. OpenSearch enters a bulk-reject state when the
disk watermark trips, so *every* bulk write fails whole.

**Fix.** In this order, checking disk after each step:

| Step | Freed | Disk after |
|---|---|---|
| reboot cleared `/tmp` (3.8 GB of index dumps) | 4.5 GB | 91% |
| `journalctl --vacuum-size=200M` | 384 MB | 91% |
| delete archive indices `12.01`/`12.02`/`12.03` | 3.6 GB | 77% |
| truncate two plaintext `.log` duplicates | 4.08 GB | 71% |
| `logall=no` + restart | — | **71% (18 GB free)** |

```mermaid
timeline
    title Disk Recovery — 2026-12-04 to 2026-12-05
    section Crisis point
        2026-12-04 : Disk hits 99% — only 924 MB free
                   : OpenSearch enters bulk-reject state
                   : All agent ingestion stops at 12-19-52
    section Immediate response
        Step 1 : Reboot clears /tmp dumps — 3.8 GB freed
               : Disk drops to 91%
        Step 2 : journalctl vacuum — 384 MB freed
    section Surgical cleanup
        Step 3 : Delete archive indices 12.01 + 12.02 + 12.03 — 3.6 GB freed
               : Disk drops to 77%
               : Protected 11.24 + 11.25 indices untouched throughout
        Step 4 : Truncate plaintext log duplicates — 4.08 GB freed
               : Disk drops to 71%
    section Config fix
        Step 5 : Set logall=no — stops 4 GB/week duplicate writes
               : Manager restarted — ingestion restored
               : Disk stable at 67% — 20 GB free
```

**`2026.11.24` and `2026.11.25` were protected throughout** — they are the campaign evidence. `12.04`
was left alone as live data. An assertion blocked the delete run if any protected index name appeared
in the delete list.

**Lesson.** "No alerts" has at least three unrelated causes (rules, collection, storage) and they are
indistinguishable from the dashboard. Query the indexer for `last N minutes: count` before touching a
rule.

### 5.6 logall=yes doubling disk consumption

**What happened.** `/var/ossec/logs` held **16 GB**.

**Wrong hypothesis.** The archives were genuinely that large and needed retention tuning.

**Actual cause.**

```
/var/ossec/logs/archives   16 GB
  archives.json             5.8 GB   JSON
  ossec-archive-02.json     3.3 GB   JSON
  archives.log              2.7 GB   plaintext duplicate
  ossec-archive-02.log      1.5 GB   plaintext duplicate
```

Both `<logall>yes</logall>` and `<logall_json>yes</logall_json>` were set, so every event was written
**four times** (two formats x two rotations).

**Fix.** Set `<logall>no</logall>`, keep `<logall_json>yes</logall_json>`. Backed up
(`ossec.conf.bak-logall-20261204T234423`), edited line-wise, verified, `wazuh-analysisd -t` EXIT=0,
restarted.

**Verification that it worked, and its limit.** After restart plus 45 s of live traffic:

```
ossec-archive-02.log  0 -> 0 bytes        <- correctly stopped
archives.log          0 -> 2,603 bytes    <- still growing
```

`archives.log` received 2.6 KB. That is expected: it is fed by `logall`, and the residual is the
restart's own shutdown/startup lines landing before the new config was read. The per-day archive `.log`
— the 1.5 GB one — stayed at zero. One hour of traffic is needed to confirm fully; that check was not
run.

**Truncation method mattered.** `truncate -s 0`, not `rm`, so the inode stays valid for any process
holding the file open. Freed 4.08 GB.

**Lesson.** Check the *write multiplier* before resizing storage. Two boolean config values cost 8 GB
here.

### 5.7 Rule 100148 — 36,328 alerts, zero true positives

**What happened.** `100148` was the single largest noise source in the deployment.

**Wrong hypothesis.** It needed a higher level, or to be disabled.

**Actual cause.** It fires on **every** `4672` (special privileges assigned), which includes every admin
logon. Measured composition:

```
SeEnableDelegationPrivilege   35,761   routine full-admin logon (robb.stark / vagrant)
VIRTUAL USERS (sshd_*)           534   OS credssp:passthrough for local logons
survivors                         33   SeAssignPrimaryTokenPrivilege
```

It was structurally incapable of distinguishing impersonation from a routine logon.

**Fix.** Two negates derived from the measured benign values, added under the existing subject negate:

```xml
<field name="win.eventdata.privilegeList" negate="yes" type="pcre2">SeEnableDelegationPrivilege</field>
<field name="win.eventdata.subjectDomainName" negate="yes" type="pcre2">^VIRTUAL USERS$</field>
```

**Result: 36,328 to 33 alerts (-99.91%).** The 33 survivors are the real signal —
`SeAssignPrimaryTokenPrivilege` events from `NT AUTHORITY\DefaultAppPool` in an IIS app-pool context,
plus cross-domain `NORTH.SEVENKINGDOMS.LOCAL\administrator`.

**Verification gotcha that nearly killed a correct fix.** `data.win.eventdata.privilegeList` is **not
analyzed**. `match` and `match_phrase` return **0** against it while `wildcard` returns the true 35,761.
A correct gate was one query away from being discarded as unverifiable.

**Lesson.** Derive a gate's benign set from measured values, not from what the rule "should" exclude. And
confirm which query type the field actually supports.

### 5.8 Rule 100353 — threshold that could never fire

**What happened.** The LDAP gate was `frequency="300" timeframe="300"`.

**Wrong hypothesis.** The threshold was fine and LDAP floods simply do not occur here.

**Actual cause.** Two separate facts: the threshold was above anything the lab produces, **and** `100353`
fires per-event rather than per-burst because its `if_matched_sid` counter never resets in practice.
Across the campaign corpus that produced **522,130 alerts — 60% of everything**.

**Fix.** `frequency="300"` to `"200"`, timeframe unchanged. Calibrated from a 30-day 5-minute histogram:

```
max      14,717   (attack burst, 2026-12-01 01:45)
median       60-85 (steady state)
buckets > 200    5.7%
```

200 sits above the benign floor and below the attack spike. It also matches the rule's own comment,
which said 200 while the code said 300.

**Result.** Post-patch `100353` alerts in the last hour: **0**. Thirty-three historical buckets would
have fired the gate.

**Lesson.** A threshold is only meaningful against a measured distribution. Note also that the "max
bucket 183" figure quoted in earlier notes was the *post-patch* maximum from a different window — the
14,717 figure is the 30-day archive maximum. Both are real; they have different denominators.

### 5.9 "The file was destroyed"

**What happened.** A `RULE-PATCHES.md` append failed with `FileNotFoundError` and the file was reported —
in a message to the user — as **destroyed**. 936 lines of patch history, apparently lost.

**Wrong hypothesis.** The write truncated the file and the exception left nothing behind. This was
reported as fact.

**Actual cause.** The documents had been **moved into `docs/`** at 02:41, after the last successful
write. The script targeted the old root path. The file was intact at 38,701 bytes the entire time.

```
Get-ChildItem -LiteralPath "C:\Users\karuppasamy k\wazuh-eval" -Force
#  docs/  rules/  .gitignore  README.md  tests.csv  wazuh_eval.py
```

**Fix.** Re-target `docs/RULE-PATCHES.md` and append via temp-file + `os.replace()`.

**Lesson.** Never diagnose a lost file before listing the directory. And the underlying hazard is real:
`open(path, "w")` truncates **at open**, before the write that might fail. Every document write in this
project now goes to `<file>.tmp` then `os.replace()`.

### 5.10 No 5140 events ever

**What happened.** A confident claim that `kingslanding` had never produced a single 5140 event.

**Wrong hypothesis.** Per-host collection defect — this was carried for most of a session.

**Actual cause.** **1,941,879** x 5140 alerts from `kingslanding` existed in the alerts index. The claim
came from querying a narrow time window in the archives index, and from a probe script that had crashed
before printing its results — a crashed run read as a measured zero.

**Fix.** No fix was needed; the claim was wrong. The genuine defect was the agent query filter (5.4),
which was found separately.

**Lesson.** Distinguish "returned 0" from "did not run". The second is not evidence.

### 5.11 Secret scan missed the dashboard login and the API password

**What happened.** A credential scan of the tracked files reported "CLEAN" for `password literal`, `NTLM
hash`, `private key`, `API key/token`. The repository was nearly pushed in that state.

**Wrong hypothesis.** Those were the credential forms worth scanning for.

**Actual cause.** Two literal credentials existed that the regexes did not cover — an API password in
`-u user:'pass'` form in `USAGE-AND-CONFIGURATION.md`, a plaintext API password in the engagement
credential table, and a bare default dashboard login pair in `ATTACK-COMMAND-MATRIX.md`. The
`-u user:'pass'` form and the bare login pair were not in the pattern set.

**Fix.** Widened the scan, then replaced every literal with **setup instructions** rather than redactions
— `hash.sh` + `securityadmin.sh` for the indexer, `wazuh-passwords-tool.sh` for the API, `net user` for
the domain accounts. Verified with a tree-wide scan over `git ls-files` returning zero.

**Then the history problem.** The working tree was clean but commit `9421ced` still contained the
literals in two blobs. Scrubbed with `git filter-repo --replace-text` **before the first push**,
warning-preserved by a bare-clone snapshot at 354 KB. Verified: a full `rev-list --objects` scan
returned zero, including unreachable objects.

**Lesson.** A secret scan is a pattern set, and a pattern set is a hypothesis. Scan broadly, and remember
that cleaning the working tree does not clean the history.

### 5.12 The scorer returned 25/8 for several rounds

**What happened.** The confusion matrix would not move. Rows 46 and 48 had been anchored to verified
windows with proven rule firings, and still scored FN.

**Wrong hypothesis (three of them).** First, a case-sensitivity bug in `host_ok()` — plausible, because
`Alert.__init__` lowercases the agent name while `tests.csv` uses uppercase. Second, a `gap` flag
mis-set. Third, extra findings being filtered by `--agent`.

**Actual cause.** Two copies of `tests.csv`. The scorer runs on the manager:

```
--tests tests.csv    ->  /home/vagrant/tests.csv
```

…while the edits were being made to `C:\Users\karuppasamy k\wazuh-eval\tests.csv` on the Windows host.
The manager's copy still held the original `2026-12-03T12:00:00` windows.

**Fix.** Push the corrected file to `/home/vagrant/tests.csv` and verify by `md5sum` plus a grep of the
affected rows before scoring.

**Result.** Recall moved **75.8% to 84.4%**, rows 46 and 48 both TP.

**Lesson.** Verify which copy of a file the tool actually reads. `host_ok()` was in fact correct — line
70 of the scorer does `self.host = (row.get("host") or "").strip().lower()`, so both sides are
lowercased. The plausible-looking bug was a red herring that cost several rounds.

### 5.13 Row 43's original TN was an artefact

**What happened.** Row 43 (`net use \\KINGSLANDING\SYSVOL`, benign) scored **TN** — `100131` did not
fire. Recorded as evidence that `100131` was silent on benign activity.

**Wrong hypothesis.** The rule correctly ignored legitimate share access.

**Actual cause.** The window was 2026-12-01, when the agent query filter still excluded 5140/5145 (5.4).
**Zero share-access events reached the SIEM.** The row tested the absence of telemetry, not the absence
of a match. A cross-check confirmed the one `100131` alert inside that window came from `winterfell`,
not the row's host:

```
2026-12-01T21:58:47  agent='winterfell'  ip=192.168.56.11
  share=\\*\SYSVOL  subj='robb.stark'
```

**Fix.** Re-ran on working telemetry. `net use \\KINGSLANDING\SYSVOL` as `vagrant` produced **14
events**, and `100131` **fired at 01:16:09**. Row 43 flipped **TN to FP**.

**Consequence, stated plainly.** The matrix got *worse*: FP 8 to 9, TN 2 to 1, FPR 80% to 90%, precision
77.1% to 75.0%, F1 80.6% to 79.4%. That is the correct direction for honesty — a working data path
exposed a false positive that a broken one was hiding.

**Why the rule fires, and whether it is wrong.**

```xml
<field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">\$$</field>
```

The only gate is "subject isn't a machine account". A domain user legitimately reading SYSVOL passes it.
The rule is doing exactly what it was written to do — it simply cannot separate a legitimate read from
harvesting on a single event. `robb.stark` produced 195; `vagrant` produced 1. **It needs a volume
discriminator, not a permission discriminator.** That is a future improvement, not a bug (9.1).

**Lesson.** A TN on a broken data path is worse than no measurement, because it looks like evidence.

### 5.14 wazuh_eval.py run limitation

**What happened.** The intended way to log a Windows-side action was:

```bash
python3 wazuh_eval.py run --label benign --technique "net use SYSVOL" -- net use \\192.168.56.10\SYSVOL
```

**Wrong hypothesis.** That `run` executes the command in the right place.

**Actual cause.** `run` executes the command **on the machine running the script** — the manager, which is
Linux. `net use \\KINGSLANDING\SYSVOL` is meaningless there.

**Fix.** Drive Windows-side actions from the DC over SSH, then record the window manually with
`wazuh_eval.py add --start <t0> --end <t1>`. `run` remains valid for actions that genuinely execute on
the manager (indexer queries, `journalctl`, `curl`).

**Lesson.** This is a real limitation of the tool's design, not a defect — but it means the "automatic
logging" feature only covers a minority of a Windows-focussed engagement.

### 5.15 Row 47 — ESC7 blocked by a missing SACL

**What happened.** The ESC7 action — granting `vagrant` CA officer rights — succeeded at the action level
but produced **no audit event**.

**Wrong hypothesis.** `certutil -ca -addofficer` would do it (no such option exists), then that the
security descriptor could be edited from the registry binary, then that the `AD:` PSDrive was available
in a fresh session (it is not; it must be created with `New-PSDrive`).

**Actual cause.** A real, documented AD limitation:

```
ACL write succeeded:  7 -> 8 ACEs   (vagrant -> GenericAll on the CA object)
5136 events produced: 0
audit rules on CA object: 0        <- no object-level SACL
```

**5136 is only written for objects with an object-level SACL.** The CA object in `CN=Certification
Authorities` has none. Meanwhile 94 x 5136 exist for *user* objects in the same period, which inherit
SACLs — proving auditing is enabled and the event works, just not for PKI containers.

**Fix.** None. Row 47 was marked **excluded** with the reason recorded. The lab was **not** modified to
make the test pass — adding a SACL would be making the environment conform to the test rather than
testing the environment.

**Lesson.** `100563`/`100564` are correctly designed and **untestable in this estate**. That is a finding
about the environment. It is in the same category as rows 18/35/41.

---

## 6. Confusion Matrix and Metrics

<div style="display:flex;gap:10px;flex-wrap:wrap;margin:14px 0 18px 0">
<div style="background:#0d1117;border:1px solid #238636;padding:7px 14px;border-radius:6px;text-align:center">
  <div style="color:#3fb950;font-size:1.7em;font-weight:bold">84.4%</div>
  <div style="color:#8b949e;font-size:0.8em">Recall (27/32)</div>
</div>
<div style="background:#0d1117;border:1px solid #388bfd;padding:7px 14px;border-radius:6px;text-align:center">
  <div style="color:#58a6ff;font-size:1.7em;font-weight:bold">75.0%</div>
  <div style="color:#8b949e;font-size:0.8em">Precision</div>
</div>
<div style="background:#0d1117;border:1px solid #da3633;padding:7px 14px;border-radius:6px;text-align:center">
  <div style="color:#f85149;font-size:1.7em;font-weight:bold">90.0%</div>
  <div style="color:#8b949e;font-size:0.8em">FPR (9/10)</div>
</div>
<div style="background:#0d1117;border:1px solid #d29922;padding:7px 14px;border-radius:6px;text-align:center">
  <div style="color:#e3b341;font-size:1.7em;font-weight:bold">79.4%</div>
  <div style="color:#8b949e;font-size:0.8em">F1</div>
</div>
</div>

### 6.1 Final — commit 9941b22

```mermaid
quadrantChart
    title Detection rules - value vs noise
    x-axis "Low volume" --> "High volume"
    y-axis "Low value" --> "High value"
    quadrant-1 Keep as is
    quadrant-2 Tune
    quadrant-3 Lowest priority
    quadrant-4 Fix or suppress
    CA key theft 100560: [0.10, 0.95]
    Forged ticket 100394: [0.18, 0.90]
    DCSync 100102: [0.26, 0.85]
    Added to DA 100140: [0.34, 0.80]
    Priv dir write 100170: [0.42, 0.75]
    AS-REP 100103: [0.50, 0.70]
    PS encoded 100187: [0.58, 0.65]
    Defender off 100316: [0.66, 0.60]
    Explicit creds 100184: [0.80, 0.42]
    LSASS 100197: [0.62, 0.38]
    SYSVOL 100131: [0.50, 0.28]
    gpupdate 100304: [0.58, 0.20]
    Priv assign 100148: [0.76, 0.16]
    LDAP flood 100353: [0.88, 0.10]
```



```mermaid
flowchart TD
    subgraph MATRIX ["Confusion Matrix — 32 malicious · 10 benign · 6 excluded"]
        TP["TRUE POSITIVE\n27\nMalicious detected\nRecall 84.4%"]
        FN["FALSE NEGATIVE\n5\nMalicious missed\n15.6% of attacks"]
        FP["FALSE POSITIVE\n9\nBenign flagged\nFPR 90.0%"]
        TN["TRUE NEGATIVE\n1\nBenign silent\nSpecificity 10.0%"]
    end

    MAL["32 Malicious tests\n4 attack phases"] --> TP
    MAL --> FN
    BEN["10 Benign baseline\nadmin actions"] --> FP
    BEN --> TN

    TP --> F1["F1 79.4%\nPrecision 75.0%\nAccuracy 66.7%"]
    FN --> F1
    FP --> F1
```

```
                Alert fired   No alert
Malicious (32)  TP 27         FN 5
Benign    (10)  FP 9          TN 1
(2 partial: a custom rule fired but not the expected one; counted as FN)
```

| Metric | Value |
|---|---|
| Recall / detection rate | **84.4%** (27/32) |
| Precision | **75.0%** (27/36) |
| F1 | **79.4%** |
| False-positive rate | **90.0%** (9/10) |
| Specificity | 10.0% |
| Accuracy | 66.7% |

Alerts in scope: **570,480** (rules `100100-100699`, level >= 0, agent `kingslanding`, `--pad 120`).
Excluded and not scored: rows 7, 18, 30, 35, 41, 47.

### 6.2 Per-MITRE recall

```
T1003       1/1   100.0%     T1543.003   1/1   100.0%
T1003.001   1/1   100.0%     T1552.004   1/1   100.0%
T1003.006   1/1   100.0%     T1557.001   1/1   100.0%
T1036.005   1/2    50.0%     T1558.001   1/1   100.0%
T1053.005   1/1   100.0%     T1558.003   0/1     0.0%
T1059.001   2/2   100.0%     T1558.004   1/1   100.0%
T1070.001   0/1     0.0%     T1562.001   1/1   100.0%
T1070.006   1/1   100.0%     T1562.002   1/1   100.0%
T1087.002   3/4    75.0%     T1572       0/1     0.0%
T1098       6/6   100.0%
T1110.003   1/1   100.0%
T1136.001   1/1   100.0%
T1136.002   1/1   100.0%
```

The four zeros are the four FNs: `T1070.001` (log cleared — ground-truth defect, 4.5), `T1558.003`
(Kerberoast AES, `100101` correctly silent, 4.2), `T1572` (reverse SSH, 4.6), and half of `T1036.005`
(Teams masquerade, genuine gap).

### 6.3 Alert-level precision: 1.0% raw, 6.9% corrected

```
570,480 alerts in scope
  5,728 attack
    108 unplanned-attack
     48 benign-test
564,596 noise
-> alert-level precision 1.0%
```

This figure is **not a measure of detection quality** and should not be reported as one. It is dominated
by two rules that fire *per event* rather than per burst:

```
100353   522,130   (60% of the corpus)
100354    28,121
```

**Excluding both, precision is 6.9%** (16,986 alerts in scope, 1,168 attack-attributed). That is the
defensible number, and even it is distorted by the fact that "noise" includes every stock Wazuh rule
firing on routine Windows telemetry.

The honest measure is the TP/FN matrix, which does not depend on volume at all.

### 6.4 What the 90% FPR means operationally

FPR = FP / (FP + TN) = 9/10. **Of ten benign administrative actions, nine tripped at least one of the
rules the test expected them to trip.**

It is **not** "dominated by 100353" — that rule appears in no benign row's expected list. The FPs are
spread across the rules that watch legitimate admin activity:

| Row | Action | Rule that fired |
|---|---|---|
| 34 | RDP/interactive logon as DA | `100184` x4, `100344`, `100360`, `100361` |
| 36 | `gpupdate /force` | `100304` x2 |
| 37 | `Get-ADUser -Filter *` | `100354` x4 |
| 38 | Defender quick scan | `100197` x16 |
| 39 | `Restart-Service WazuhSvc` | `100218` x8 |
| 42 | create + delete a task | `100192` x1 |
| 43 | `net use \\...\SYSVOL` | `100131` |
| 44 | `Start-Process -Credential` | `100184` x5 |
| 45 | AD user create/add/remove/delete | `100121`, `100122` x2, `100144` |

What this means in a SOC: **an administrator doing routine work generates a steady stream of
true-but-unactionable alerts.** `100354` on a `Get-ADUser` is correct behaviour being flagged; `100197`
on a Defender scan is a security tool being flagged; `100218` on a service restart is maintenance being
flagged. This is the highest-value thing in this matrix to fix, because it is what trains responders to
ignore the dashboard.

### 6.5 Progression across the session

| Point | Recall | Precision | F1 | FPR | What moved it |
|---|---|---|---|---|---|
| 45-row baseline | 83.3% | 75.8% | 79.4% | 80.0% | original campaign run |
| 48 rows added (46/47/48) | 75.8% | 75.8% | 75.8% | 80.0% | 3 new malicious rows, none yet runnable, so 3 FN |
| Tests synced to manager | **84.4%** | 77.1% | 80.6% | 80.0% | rows 46 and 48 scored TP (5.12) |
| Row 43 re-run | 84.4% | **75.0%** | **79.4%** | **90.0%** | row 43 TN to FP (5.13) |

The 75.8% dip is worth understanding: adding three malicious rows that had never been executed *lowered*
recall without changing a single rule. That is correct behaviour — an unrun test is a FN — but it means
**recall is not comparable across row counts**. The 45-row 83.3% and the 48-row 84.4% are measured
against different denominators (30 vs 32 malicious).

---

### 6.6 Detection gap analysis — every FN and PARTIAL

Five tests did not pass. For each, the question is *why* — a rule gap, a telemetry gap, or a
collection gap. The distinction determines who has to fix it.

| Row | Technique | Verdict | Root cause | Telemetry exists? | Rule exists? | Fix path |
|---|---|---|---|---|---|---|
| 12 | Kerberoast SPN (AES) | PARTIAL | `100101` was written for **RC4 only**; the campaign requested AES tickets | Yes — 4769 x45 | **Yes, wrong rule** — `100106` was added for AES | `expected_rules` → `100106` |
| 13 | Security log cleared | FN | **Ground-truth defect** — row recorded `none` before the hardening file was inventoried | Yes — 1102 x1 | **Yes** — `100400` lvl13, `100142` lvl16, `100330` lvl16 | Re-anchor + expect `100400` |
| 17 | Recon `net user /domain` | FN | **No rule** — `100180`/`100232` key on different command lines | Yes — 4688 x25 | No | Write rule: `4688` + `image ~ net\.exe$` + `commandLine ~ /domain` |
| 28 | Teams updater masquerade | FN | **No rule** — the binary is Microsoft-signed and sits in a vendor path | Yes — full_log "Teams" x113 | `100387` exists but keys on an *interpreter* in a vendor path, not a vendor binary | Rule: vendor path + no legitimate parent |
| 31 | Reverse SSH tunnel | PARTIAL | **Command-line shape mismatch** — `100390` is chained off `100389` | Yes — 4688 `ssh.exe` x5 | **Yes** — `100388`–`100393` | Fix the `100390` regex to match `ssh -R` and `-N -D` |

**Three of the five are rule work (12, 17, 31), one is collection-free and purely a regex fix
(28), and one is a documentation defect that has nothing to do with detection (13).**

Row 13 deserves emphasis: a security log *was* cleared, and the document records it as a gap
while three rules that detect exactly that sat loaded and silent. That FN is a defect in
`tests.csv`, not in the ruleset. It is left as-is so the audit trail shows what was actually
scored, with the correction recorded here.

#### 6.6.1 The three changes that would take recall from 84.4% to ~90%

`TP 27 / FN 5` out of 32. Recovering three of the five FNs would give 30/32 = **93.8%**; two
would give 29/32 = **90.6%**. Ranked by effort-to-impact:

**1. Fix row 13's ground truth (zero rule work).** Change `expected_rules` from `none` to
`100400`, re-anchor the window to the 1102 event, re-score. `100400` is level 13 and already
loaded — this is a one-line CSV edit that converts an FN to a TP. It costs nothing and it is
the single cheapest point in the matrix. **+1 TP.**

**2. Fix `100390`'s command-line regex (one rule, low effort).** The telemetry is present: five
`ssh.exe` process creations at 03:10–03:20, and `100388`/`100389`/`100391`/`100392` all exist.
`100390` is the reverse-tunnel rule and it did not match. The likely cause is that it expects a
shell redirect shape (`ssh -R 4444:...`) while the campaign used `-N -D`. Rewrite the regex
against the actual command line from the archive, validate with `wazuh-analysisd -t`, re-run.
**+1 TP.**

**3. Point row 12 at `100106` instead of `100101` (zero rule work).** `100106` was added during
this engagement specifically for AES tickets and it fires. Row 12's expected rule was written
before that rule existed. Updating the expectation is not moving the goalposts — the row asked
"is this Kerberoast detected", and `100106` is the rule that answers it. **+1 TP.**

With those three: **TP 30 / FN 2 → recall 93.8%, F1 ≈ 87%.**

Row 17 (`net user /domain`) and row 28 (Teams masquerade) are genuine gaps that need new rules,
and they are on the backlog in §18 — but they are *not* the cheapest path to a better number,
which is worth saying plainly: two of the three cheapest wins improve the measurement rather
than the detection.


## 7. ADCS Detection

### 7.1 What ADCS is and why it matters

Active Directory Certificate Services is the PKI that issues certificates for domain authentication —
including the certificates domain controllers use for PKINIT and LDAPS. Its misconfigurations are
catalogued as ESC1-ESC8 and they are among the most reliable paths from a low-privileged domain account
to Domain Admin, because a certificate is a *credential* the CA issues without knowing who is asking.

### 7.2 The estate

This is not an absent ADCS deployment, which was an early and wrong conclusion of mine:

```
CA name        : SEVENKINGDOMS-CA
CA type        : 0 -- Enterprise Root CA     (0x0 = Enterprise, not Standalone)
Host           : kingslanding.sevenkingdoms.local
Service        : CertSvc, Running, Automatic
Templates      : 33 in AD
EditFlags      : not present -> EDITF_ATTRIBUTESUBJECTALTNAME2 NOT set (ESC6 closed)
InterfaceFlags : 0x641
certsrv        : http://localhost/certsrv/ -> HTTP 401 (alive)
Windows auth   : True, anonymous: False      -> NTLM reachable (ESC8 precondition met)
CA cert        : C:\Windows\System32\CertSrv\CertEnroll\..._SEVENKINGDOMS-CA.crt
MachineKeys    : 8 key containers
```

The early "ADCS not installed, 0 templates" conclusion came from three failing checks:
`Get-WindowsFeature` returning nothing under a non-elevated context, enumerating only
`CN=Certification Authorities` (the objects live in `CN=Enrollment Services` and
`CN=Certificate Templates`), and an `AD:` PSDrive query that returned nothing without erroring.

### 7.3 ESC1-ESC8 coverage

| ESC | Technique | Event (if any) | Rule | Verdict |
|---|---|---|---|---|
| ESC1 | Template + arbitrary SAN | 4886 / 4887 | `100123`, `100124` (lvl 11) | `[RULE]` — never exercised; CA has issued no certificates |
| ESC2 | Any-purpose template | 4886 / 4887 | `100123`, `100124` | `[RULE]` |
| ESC3 | Enrollment agent | 4886 x2 | `100123`, `100124` | `[RULE]` |
| ESC4 | Template ACL write | 5136, 4662 | `100120` (lvl 12) | `[M-DET]` — generic, diluted |
| ESC6 | SAN flag on CA | 4886 / 4887 | `100123`, `100124` | `[BLOCKED]` — `EditFlags` unset |
| ESC7 | CA officer / ManageCA | **5136** | `100563`, `100564` (new) | `[UNTESTABLE]` — no SACL, 7.5 |
| ESC8 | NTLM relay to certsrv | 4624, 4886 | — | `[TESTABLE]` — preconditions met, never run |
| — | Forged cert from stolen CA key | 5058 / 5059 | **`100560`-`100562` (new)** | `[M-DET]` — see 7.6 |

### 7.4 The auditpol requirement — and a retracted root cause

An earlier conclusion in this engagement stated: *"Certification Services auditing is off; one command
fixes six ADCS verdicts."* **Both halves were wrong.**

```
Certification Services        Success and Failure     <- already enabled before any change
Directory Service Changes     Success and Failure     <- and this is what feeds 5136
```

The `auditpol /set` was a **no-op**. Rules `100123`/`100124` for EID 4886/4887 **already existed**. And
4886/4887 are genuinely zero because the CA has issued no certificates in this lab — verified locally,
not only in the indexer:

```
Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4886,4887,4885,4888} -MaxDays 30
-> none: no certificate lifecycle events ever recorded
```

The **real** gap was the inverse of what was claimed: enrollment events are unexercised, while
**key-material operations ship and had no rule at all**:

```
EID 5058 (key operation)        11 events all-time   -> NO RULE
EID 5059 (key file operation)   11 events all-time   -> NO RULE
EID 5061 (crypto operation)     14 events all-time   -> NO RULE
```

The one ADCS technique that needs those events — CA key theft — was the one with no detection.

### 7.5 The PKI container SACL finding

`100563` and `100564` were written against EID 5136 on a Public Key Services DN, with the regex validated
against the real DNs before deployment:

```
SHOULD MATCH  CN=SEVENKINGDOMS-CA,CN=Certification Authorities,CN=Public Key Services,...
SHOULD MATCH  CN=User,CN=Certificate Templates,CN=Public Key Services,...
SHOULD SKIP   CN=dt_kerb,CN=Users,DC=sevenkingdoms,DC=local
SHOULD SKIP   CN=Domain Admins,CN=Users,DC=sevenkingdoms,DC=local
```

The action executed successfully:

```
ACL write:  vagrant -> GenericAll on the CA object,  7 -> 8 ACEs   (succeeded)
5136 events produced:  0
audit rules on the CA object:  0
```

**5136 is only generated for objects carrying an object-level SACL.** The CA object has none, while 94 x
5136 exist for user objects that inherit one. Auditing is enabled; the PKI container simply is not
covered.

Row 47 is therefore `EXCLUDED`, with the reason recorded in `tests.csv`. **The lab was not modified to
make the test pass.** `100563`/`100564` are correct and unexercised.

### 7.6 Row 46 — CA private key export, confirmed TP

No Kali VM existed in the environment (`vmrun list` showed five GOAD VMs and the manager, no attacker), so
`certipy backup-ca` was unavailable. The Windows-native equivalent was used on the DC — same EIDs, same
rule path:

```powershell
certutil -backupKey -f -p "<pfx-pass>" C:\Windows\Temp\ca-key-export
# -> Backed up keys and certificates for kingslanding.sevenkingdoms.local\SEVENKINGDOMS-CA
# -> SEVENKINGDOMS-CA.p12   2,655 bytes   exit=0
# -> local events: EID 5059 x4, 5061 x2, 5058 x2
```

All eight events reached the indexer (`5059` 4, `5061` 2, `5058` 2 — exact match), all
`subject='vagrant'`, and all three rules fired:

```
2026-12-05T00:50:46  rule=100560 lvl=15  subj='vagrant' key='SEVENKINGDOMS-CA'
                     CRITICAL: ADCS key file operation by non-service principal
2026-12-05T00:50:46  rule=100561 lvl=12
2026-12-05T00:50:46  rule=100562 lvl=12
```

**The gate was derived from measurement, not guessed.** Across the full 36-event corpus, every subject is
`LOCAL SERVICE`, `sql_svc`, or a machine account ending `$`. A non-service principal performing a key
operation had never occurred. False-positive check against all 36 events: **0**.

```xml
<rule id="100560" level="15">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID" type="pcre2">^5059$</field>
  <field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">(?i)^(.*\$|SYSTEM|LOCAL SERVICE|NETWORK SERVICE|NT AUTHORITY|sql_svc)$</field>
  <description>CRITICAL: ADCS key file operation by non-service principal ... - CA private key theft</description>
  <mitre><id>T1552.004</id></mitre>
</rule>
```

`100561` (EID 5058, lvl 12) and `100562` (EID 5061, lvl 12) are the same gate on the other two events.

### 7.7 The 5140/5145 fix and what it has to do with ADCS

Nothing directly — and that is the point. They were investigated together because both were "events that
exist locally but do not arrive", and resolving both came from the same discipline: **query the indexer
for the count before believing the rule is at fault.** The audit policy was always correct in both cases;
in the 5140 case the agent's query was wrong, and in the ADCS case the *rules* were missing while the
events were fine.

### 7.8 What cannot be detected here

- **ESC7 grant** — no SACL on PKI containers, so the ACL write is invisible (7.5).
- **Diamond ticket** — a real TGT with a modified PAC. EID 4768 looks completely normal. Detection
  requires PAC-vs-KDC reconciliation, which this SIEM does not perform. Structurally undetectable with
  these telemetry sources; same class as golden-ticket forgery, which is why the golden-ticket rule
  detects only the *use* (`100394`), never the forge.
- **ESC8 relay success** — produces a certificate the SIEM never sees. `certsrv` returns HTTP 401 and
  Windows auth is enabled, so the preconditions are met, but nothing in the ruleset keys on
  `/certsrv/certfnsh.asp` being hit.

### 7.9 Recommendation

**`4886`/`4887` detect ESC7 *use*, not setup.** The grant is invisible (7.5), but any enrolment made
*with* the elevated rights is audited. That is arguably the more valuable signal — it detects the objective
rather than the preparation — and it needs its own rule. Recorded as a future change, not a fix to the
current ruleset.

---

## 8. Tools Built

### 8.1 wazuh_eval.py

A self-contained confusion-matrix scorer. No third-party dependencies; Python 3.6+. 473 lines.

**Architecture.** Ground truth is a CSV, one row per action:
`id, label, technique, mitre, host, start, end, expected_rules, notes`. Alerts are read from Wazuh's
`alerts.json` (and rotated `.json.gz`). For each test, every alert inside `[start - pad, end + pad]` on
the matching host is collected; the rule IDs that fired form the row's `fired` counter.

**The result types.**

| Result | Condition | Scored as |
|---|---|---|
| `TP` | a malicious row where one of `expected_rules` fired | true positive |
| `PARTIAL` | a malicious row where *a* custom rule fired but not the expected one | **counted as FN** |
| `TP*` | same as PARTIAL, when `--partial-as-tp` is passed | true positive |
| `FN` | no custom rule fired, or `expected_rules=none` | false negative |
| `FP` | a benign row where one of `expected_rules` fired | false positive |
| `TN` | a benign row where none did | true negative |
| `EXCL` | `label=excluded` | shown, never scored |

**The PARTIAL to FN decision is deliberate.** A rule firing on the wrong detection is not a detection of
the attack; counting it as TP would inflate recall. It is visible in the output as
`(N partial: a custom rule fired but not the expected one; counted as FN)`.

**`expected_rules=none`** marks a technique for which no custom rule exists. Such a row is a structural FN
and is reported as one — this is what makes a coverage gap visible rather than scoring it as TN.

**Benign rows and the watch list.** For benign tests, `expected_rules` is the list of rules the action
*might wrongly trip*. Only those count as FP, so background noise inside the window cannot manufacture a
false positive. An empty list drops to "any custom rule fired", which is much weaker — and is why every
benign row in this set carries an explicit list.

**Command reference.**

```
wazuh_eval.py score                          # default subcommand
  --tests tests.csv                          # ground truth
  --alerts <path ...>                        # alerts.json or rotated .gz
  --rules 100100-100699                      # rule-ID range; single range only
  --agent KINGSLANDING                       # filter by agent name or IP
  --attacker-ip 192.168.56.3                 # attributes unattributed alerts
  --pad 120                                  # window padding, seconds
  --min-level 0                              # ignore alerts below this level
  --partial-as-tp                            # count PARTIAL as TP
  --since / --until                          # override the alert scope
  --watch SEC                                # re-score on an interval
  --top N                                    # per-test table depth (0 = header only)
  --out-csv / --out-json                     # machine-readable output

wazuh_eval.py add   --label {malicious,benign} --technique ... --host ... \
                    --expect <rule-id ...> --start <iso> --end <iso> --notes ...
wazuh_eval.py run   --label ... -- <command>   # executes ON THE LOCAL MACHINE
```

**The `run` limitation is the most important thing to know about this tool.** `run` executes the command
wherever the script is running — the manager. It is usable only for actions that genuinely execute there
(indexer queries, `journalctl`, `curl`). For Windows-side actions — `net use`, `certutil`, anything on a
DC — the command must be driven at the DC and the window recorded afterwards with `add`. This cost a full
round of misunderstanding; see 5.14.

**Using it on any Wazuh deployment.** Copy `wazuh_eval.py` and a `tests.csv` to the manager, or point
`--alerts` at a copy of `alerts.json`. Change `--agent` and `--attacker-ip`. Nothing in the scorer is
GOAD-specific; the CSV format is one row per action you performed.

**Known limitations.**

1. **Pad-window contamination.** Overlapping windows share alerts. Two rows 45 s apart with `--pad 120`
   overlap by 194 s. Rows must be spaced beyond the pad, or attribution separates badly.
2. **Wide windows create false TPs.** A generous window on a noisy estate will always contain *some*
   custom rule. `--pad 120` on a 10-minute window is already loose.
3. **Two-copies trap.** The tool reads `--tests tests.csv` relative to its own working directory. Editing a
   copy elsewhere silently has no effect (5.12).
4. **`--rules` accepts one range only.** Excluding `100353`/`100354` requires re-filtering the dump, not a
   second range argument.
5. **Alert-level precision depends on the corpus.** The same code produced 1.0%, 6.9%, 33.8% and a 10,000-cap
   artefact across this engagement, purely from what was fed in. Report it with its scope or not at all.

### 8.2 Supporting scripts

- **`mgrd.py`** — the memory-safe executor every phase ran through, built in response to repeated OOM kills
  from Python processes loading 2.5 GB archive files. Six enforced rules:

  | Rule | Enforcement |
  |---|---|
  | R1 | Never read a whole archive into memory |
  | R2 | Query the indexer; it owns a separate heap |
  | R3 | Streaming shell output always capped (`head`/`tail`) |
  | R4 | **Refuses to run if MemAvailable < 350 MB** |
  | R5 | One phase = one SSH connection, closed before the next |
  | R6 | <= 3,000 log lines inspected per call |

  Self-test: guard passed at 807 MB, and the refusal path was verified by raising the floor to 100000 MB,
  producing `REFUSING: only 818 MB available`.

- **`ai_verdict_pipeline.py`** (v2) — attaches a machine verdict to every custom alert at index time by
  appending a pipeline stage to Filebeat's *own* pipeline. The v1 design using `index.final_pipeline` failed
  outright because OpenSearch applies `final_pipeline` only when no pipeline is requested, and Filebeat
  always sends one:

  ```
  direct write, no pipeline param   -> ai_verdict=TP     OK
  bulk write with Filebeat pipeline -> doc not stored    FAIL
  21 new alerts over 75 s           -> 0 labelled        FAIL
  ```

  The v2 result was the first proof of labelling on genuinely new alerts:
  `live verification: new alerts=3 labelled=3 / LIVE: PASS`.

---

## 9. What Remains Open

### 9.1 100131 needs a volume discriminator, not a permission one

The rule fires on any non-machine account touching SYSVOL/NETLOGON, which correctly catches `robb.stark`
harvesting (195 events) and incorrectly catches `vagrant` reading (1 event). A single-event rule cannot
separate them, because the events are identical. The discriminator that would work is **frequency** — the
same `if_matched_sid` gate pattern used for `100353`/`100354`. Not a bug; a design improvement.

### 9.2 100353 is still the dominant noise source

Gated at 200/300 and quiet in steady state (0 alerts/hour post-patch), but it fires **per event** and
produced **522,130 alerts — 60% of the campaign corpus**. Any future precision figure must either exclude
it or state its scope. A structural fix would need the counter to reset, which is not expressible in the
current rule chain.

### 9.3 Row 47 / row 48 limitations

- **Row 47 (ESC7)** — untestable without DS Access SACL propagation on `CN=Certification Authorities` (7.5).
  Excluded, not failed.
- **Row 48 (forged ticket)** — required a **DA precondition**. `100394` tests the *use* phase, and recorded
  as such. The escalation path a real attacker would take (low-priv to DCSync) was not demonstrated.

### 9.4 Disk management

`logall=no` applied and verified for the per-day archive format; the residual on `archives.log` (2.6 KB of
shutdown/startup lines) was never re-checked after a full hour. ISM policy is active at 7 days. Disk sits at
**71% (18 GB free on 61 GB)**. The monthly action is to confirm `/var/ossec/logs` is not regrowing and that
`2026.11.24`/`2026.11.25` remain `policy_id: null`.

### 9.5 Known-weak links carried forward

- **Filebeat authenticates to the indexer as `admin`** because the `logstash` role lost write access and
  repairing it was deferred. Over-granted.
- **`wazuh-server` is mapped to the reserved `kibana_server` role.** Scoped to `wazuh-*`, but still more
  than it needs.
- **`100407` (auditpol enumeration) fires 2,648 times** and is a second unaddressed noise source.
- **Sysmon EID 7 (33,372 events/day) is consumed by nothing.** DLL side-loading is entirely blind.
- **Row 13's FN is a ground-truth defect** — `100142`, `100330` and `100400` all exist and key on log
  clearing. The row should be re-anchored and expected against `100400`.

---

## 10. Corrections Log

Ten confident claims were disproved by later measurement during this engagement. They are recorded here
rather than edited away, because the pattern matters more than the individual errors.

| Earlier claim | Reality | Root cause | Section |
|---|---|---|---|
| "ADCS is not installed, 0 templates" | Enterprise Root CA, **33 templates** | `Get-WindowsFeature` failed silently non-elevated | 7.2 |
| "`CAType 0x0` = Standalone CA" | `0x0` = **Enterprise Root CA** | enum read backwards | 7.2 |
| "14 EXECUTION techniques missing" | **7 already detected** by `100151` (105 alerts) | searched for tool names, not the rule | 3 |
| "no rule consumes 4741" | `100264` exists **and fired** on `EVILPC01$` | grepped `MachineAccountQuota`; the rule tests `\$$` | 4.4 |
| "shadow credentials uncovered" | `100260` lvl 16 exists, and `100120` deliberately negates the attribute | grepped `Whisker`, not `msDS-KeyCredentialLink` | 3 |
| "Certification Services auditing off" | already `Success and Failure` | asserted, never measured | 7.4 |
| "14 commandLine rules blocked, need 8 GB" | **13 of 14 do not exist**; `100500`'s deletion was the fix | inherited premise, never enumerated | 3.12 |
| "coercion `[UNPROVEN]`" | `pipeName` verified on 11,909 events; zero matches = never exercised | conflated "no data" with "not matched" | 3 |
| Rule inventory = 170 rules / 3 files | **185 rules / 12 files** | never listed the directory | 3.0 |
| "`RULE-PATCHES.md` was destroyed" | it had **moved to `docs/`** | diagnosed loss without listing the folder | 5.9 |

**One pattern explains nine of these ten:** checking for a name I expected to see, instead of querying for
the behaviour. The corrective that worked every time was to read a live event document and enumerate the
rule files first.

---

## 11. Recommendations

1. **Gate on measured composition, never on urgency.** A rule that fires on every event is worse than no
   rule: it costs storage and trains responders to ignore the dashboard. `100148` (36,328 alerts, 0 TP) and
   `100353` (522,130 alerts) are the two worked examples, and both fixes were derived from a measured
   distribution.
2. **Confirm a rule can fire before trusting it.** `wazuh-analysisd -t` caught the duplicate rule ID that
   made the phase15 Kerberos detection silently dead, and the field-prefix typo that made the Mimikatz rule
   unable to match. Neither is visible by reading the XML.
3. **Query the indexer for counts before touching a rule.** "No alerts" has at least three unrelated causes
   — rules, collection, storage — and they look identical from the dashboard.
4. **Compare against a control event ID** when a collection fix appears not to work. A reconnecting agent
   drains its backlog in order; "still zero" five minutes later may just be queue position.
5. **Require DS Access SACL propagation on `CN=Certification Authorities`** before treating
   `100563`/`100564` as coverage.
6. **Write `4886`/`4887` rules for ESC7 *use***, not just setup (7.9).
7. **Write one rule on Sysmon EID 7** for unsigned module loads. 33,372 events/day, currently monitored by
   nothing.
8. **Never assume a file was destroyed before listing its directory**, and never `open(path, "w")` a
   document — write to `.tmp` and `os.replace()`.
9. **Verify which copy of a file a tool reads.** The scorer cost several rounds to a two-copies problem that
   looked like a code defect.

---

---

## 12. Artefacts

| Path | Contents |
|---|---|
| `docs/TECHNICAL-WRITEUP.md` | this document |
| `docs/RULE-PATCHES.md` | patch log, 1,062 lines, before/after alert counts per change |
| `docs/ENGAGEMENT-DOCUMENTATION.md` | environment, credential *setup* (no literals), measurements |
| `docs/ATTACK-COMMAND-MATRIX.md` | 162 techniques, per-technique verdicts, telemetry baseline |
| `docs/INSTALL-GUIDE-USER.md` | end-user agent installation |
| `docs/USAGE-AND-CONFIGURATION.md` | operator usage and configuration |
| `tests.csv` | 48-row ground truth |
| `wazuh_eval.py` | confusion-matrix scorer, 473 lines |
| `rules/` | 14 rule files, 185 rules |

All credential literals were removed from the working tree and **from git history** with
`git filter-repo --replace-text` before the first push. Verified afterwards with a full `rev-list --objects`
scan returning zero, including unreachable objects. A pre-scrub bare clone was kept as a rollback
(354 KB) and holds the original literals — it should be deleted once the repository is considered stable.

---

## 13. Full rule catalogue

All **191** rules across the **13 loaded files**, generated directly from the rule XML on the manager rather than transcribed. For each rule: level, file, gate, event ID, description and the number of alerts it produced in the campaign range (2026-11-24 to 2026-12-02, all agents).

**88 rules fired in the campaign. 103 never fired.** An untriggered rule is not necessarily broken — the campaign did not exercise every technique it covers — but it is unproven, and `[RULE]` in the matrix means exactly that.

```
fired  :  88  (46.1%)
silent : 103  (53.9%)
total  : 191
```

> The 14th file, `local_rules_canary.xml.disabled`, is not loaded — the `.disabled` suffix keeps it out of the loader. Its single rule never appears in the tree.


### 13.1 `local_rules.xml` — Core detection rules

**127 rules · 65.1 KB · 57 fired in the campaign, 70 silent.** The original hand-written set: credential access, Kerberos abuse, persistence, lateral movement, evasion and impact.

**`100101`** · level 13 · windows_security · *0 alerts — untriggered*

Event `^4769$` — Kerberoasting: RC4 service ticket requested for $(win.eventdata.serviceName) by $(win.eventdata.targetUserName)

**`100106`** · level 12 · windows_security · **2 alerts**

Event `^4769$` — Kerberoasting (AES): service ticket for user SPN $(win.eventdata.serviceName) by $(win.eventdata.targetUserName)

**`100104`** · level 10 · windows_security · **20 alerts**

Event `^4769$` — Service ticket requested for user account $(win.eventdata.serviceName) by $(win.eventdata.targetUserName)

**`100102`** · level 14 · windows_security · **111 alerts**

Event `^4662$` — DCSync: directory replication rights used by $(win.eventdata.subjectUserName)

**`100105`** · level 10 · if_matched_sid 60122 · **5 alerts**

Password spray: multiple failed logon attempts in a short window

**`100120`** · level 12 · windows_security · **60 alerts**

Event `^5136$` — AD object modified (possible ACL abuse): $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100121`** · level 12 · windows_security · **28 alerts**

Event `^4724$` — Password reset attempt by $(win.eventdata.subjectUserName) on $(win.eventdata.targetUserName)

**`100122`** · level 12 · windows_security · **59 alerts**

Event `^4738$` — AD user account changed by $(win.eventdata.subjectUserName)

**`100126`** · level 12 · if_sid 550 · *0 alerts — untriggered*

GPO/SYSVOL content modified on DC (possible GPO abuse): $(syscheck.path)

**`100123`** · level 11 · windows_security · *0 alerts — untriggered*

Event `^4886$` — ADCS: certificate request received

**`100124`** · level 11 · windows_security · *0 alerts — untriggered*

Event `^4887$` — ADCS: certificate issued - possible ESC abuse

**`100132`** · level 8 · windows · **1984 alerts**

Event `^33205$` — MSSQL audit: $(win.eventdata.action_id) by $(win.eventdata.server_principal_name) from $(win.eventdata.client_ip)

**`100130`** · level 8 · sysmon_event3 · *0 alerts — untriggered*

Sysmon: MSSQL connection to $(win.eventdata.destinationIp):1433 from $(win.eventdata.image)

**`100131`** · level 8 · windows_security · **133 alerts**

Event `^5140$|^5145$` — Sensitive share accessed: $(win.eventdata.shareName) by $(win.eventdata.subjectUserName)

**`100103`** · level 12 · windows_security · **1 alerts**

Event `^4768$` — AS-REP Roasting: TGT requested without pre-authentication for $(win.eventdata.targetUserName)

**`100110`** · level 13 · sysmon_event_10 · **876 alerts**

Sysmon: possible credential access against LSASS by $(win.eventdata.sourceImage)

**`100111`** · level 10 · sysmon_event1 · **16 alerts**

Sysmon: PowerShell executed with an encoded command

**`100133`** · level 8 · — · *0 alerts — untriggered*

MSSQL: successful login

**`100134`** · level 10 · — · *0 alerts — untriggered*

MSSQL: failed login attempt

**`100136`** · level 8 · windows_security · *0 alerts — untriggered*

Event `^4624$` — MSSQL: remote logon to SQL service account $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)

**`100135`** · level 10 · windows · *0 alerts — untriggered*

Event `^1644$` — LDAP: expensive/inefficient query - possible directory enumeration

**`100127`** · level 11 · if_sid 550 · *0 alerts — untriggered*

ADCS: CA database modified - possible certificate issuance abuse

**`100140`** · level 14 · windows_security · **4 alerts**

Event `^4728$|^4732$|^4756$` — CRITICAL: privileged group modified - $(win.eventdata.memberName) added to $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName)

**`100141`** · level 7 · windows_security · **6 alerts**

Event `^4728$|^4732$|^4756$` — Security group membership changed: $(win.eventdata.memberName) to $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName)

**`100142`** · level 16 · if_sid 63103 · **1 alerts**

Event `^1102$` — CRITICAL: Windows security audit log cleared by $(win.eventdata.subjectUserName) - possible anti-forensics

**`100143`** · level 12 · windows_security · **2 alerts**

Event `^4719$` — Audit policy changed on DC by $(win.eventdata.subjectUserName)

**`100144`** · level 9 · windows_security · **21 alerts**

Event `^4720$` — New AD account created: $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName)

**`100145`** · level 15 · if_matched_sid 100140 · *0 alerts — untriggered*

CRITICAL: privileged group modified shortly after account creation - possible persistence

**`100160`** · level 0 · windows_security · *0 alerts — untriggered*

Event `^4771$` — Kerberos pre-authentication failed

**`100146`** · level 10 · windows · *0 alerts — untriggered*

Kerberos: multiple pre-authentication failures - possible password spray against $(win.eventdata.targetUserName)

**`100161`** · level 0 · windows_security · *0 alerts — untriggered*

Event `^4776$` — NTLM credential validation

**`100147`** · level 8 · if_matched_sid 100161 · *0 alerts — untriggered*

NTLM: multiple credential validations - possible relay or spray activity

**`100148`** · level 9 · windows_security · **20973 alerts**

Event `^4672$` — Special privileges assigned to $(win.eventdata.subjectUserName)

**`100149`** · level 11 · if_sid 61138 · **4 alerts**

Event `^7045$` — New service installed: $(win.eventdata.serviceName) - possible persistence

**`100150`** · level 13 · sysmon_event8 · **44 alerts**

Event `^8$|^25$` — Sysmon: possible process injection by $(win.eventdata.sourceImage)

**`100151`** · level 10 · sysmon_event1 · **71 alerts**

Sysmon: potential LOLBin abuse - $(win.eventdata.image)

**`100152`** · level 8 · sysmon_event_22 · *0 alerts — untriggered*

Sysmon: DNS query to suspicious TLD: $(win.eventdata.queryName)

**`100153`** · level 12 · windows_security · *0 alerts — untriggered*

Event `^5001$|^5010$|^5012$` — Windows Defender real-time protection changed - possible defense evasion

**`100154`** · level 16 · windows_security · *0 alerts — untriggered*

Event `^5137$|^5136$` — CRITICAL: directory server object created/modified - possible DCShadow

**`100170`** · level 16 · windows_security · **9 alerts**

Event `^5136$` — CRITICAL: privileged group membership changed via directory write by $(win.eventdata.subjectUserName)

**`100171`** · level 12 · windows_security · *0 alerts — untriggered*

Event `^5136$` — GPO object modified by $(win.eventdata.subjectUserName): $(win.eventdata.attributeLDAPDisplayName)

**`100172`** · level 12 · windows_security · **73 alerts**

Event `^5136$` — userAccountControl modified by $(win.eventdata.subjectUserName) on $(win.eventdata.objectDN) - possible AS-REP/delegation setup

**`100173`** · level 11 · windows_security · **8 alerts**

Event `^5136$` — SPN added to $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName) - account became Kerberoastable

**`100174`** · level 13 · windows_security · *0 alerts — untriggered*

Event `^5136$` — Kerberos delegation configured on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName) - RBCD/constrained delegation abuse

**`100180`** · level 6 · sysmon_event1 · **18 alerts**

Recon: domain enumeration - $(win.eventdata.commandLine)

**`100181`** · level 5 · sysmon_event1 · **2 alerts**

Recon: remote system or share enumeration - $(win.eventdata.commandLine)

**`100182`** · level 7 · sysmon_event1 · **1 alerts**

Discovery: security product enumeration (defence evasion recon)

**`100183`** · level 7 · windows_security · *0 alerts — untriggered*

Event `^4624$` — Initial Access: RDP logon by $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)

**`100184`** · level 9 · windows_security · **13029 alerts**

Event `^4648$` — Explicit credentials used by $(win.eventdata.subjectUserName) for $(win.eventdata.targetUserName) to $(win.eventdata.targetServerName)

**`100185`** · level 13 · sysmon_event1 · *0 alerts — untriggered*

Initial Access: Office spawned $(win.eventdata.image) - possible phishing payload

**`100186`** · level 8 · sysmon_event_11 · *0 alerts — untriggered*

Initial Access: executable written to Downloads - $(win.eventdata.targetFilename)

**`100187`** · level 11 · sysmon_event1 · **27 alerts**

Execution: encoded PowerShell command

**`100188`** · level 12 · sysmon_event1 · **11 alerts**

Execution: PowerShell download cradle / in-memory execution

**`100189`** · level 9 · windows · *0 alerts — untriggered*

Event `^4104$` — Execution: PowerShell script block contains credential-theft keywords

**`100190`** · level 10 · sysmon_event1 · *0 alerts — untriggered*

Execution: WMI remote process creation - $(win.eventdata.commandLine)

**`100191`** · level 12 · sysmon_event1 · **2 alerts**

Execution: signed-binary proxy execution (mshta/regsvr32/rundll32)

**`100192`** · level 10 · windows_security · **25 alerts**

Event `^4698$` — Persistence: scheduled task created by $(win.eventdata.subjectUserName) - $(win.eventdata.taskName)

**`100193`** · level 9 · sysmon_event1 · **26 alerts**

Persistence: scheduled task created via schtasks - $(win.eventdata.commandLine)

**`100194`** · level 11 · if_sid 92300 · **16 alerts**

Persistence: registry Run key modified - $(win.eventdata.targetObject)

**`100195`** · level 11 · windows_security · **17 alerts**

Event `^4697$` — Persistence: service installed by $(win.eventdata.subjectUserName) - $(win.eventdata.serviceName)

**`100196`** · level 13 · sysmon_event_13 · **3 alerts**

Persistence: Winlogon/IFEO hijack - $(win.eventdata.targetObject)

**`100197`** · level 16 · sysmon_event_10 · **6932 alerts**

CRITICAL: LSASS memory access by $(win.eventdata.sourceImage) - possible credential dumping

**`100198`** · level 16 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: NTDS.dit extraction attempt - credential theft of entire domain

**`100199`** · level 13 · sysmon_event1 · **7 alerts**

Credential Access: SAM/SECURITY hive dump attempt

**`100200`** · level 8 · windows_security · *0 alerts — untriggered*

Event `^5140$` — Lateral Movement: admin share $(win.eventdata.shareName) accessed by $(win.eventdata.subjectUserName) from $(win.eventdata.ipAddress)

**`100201`** · level 9 · if_matched_sid 100161 · *0 alerts — untriggered*

Lateral Movement: NTLM validation burst - possible pass-the-hash

**`100202`** · level 9 · sysmon_event1 · *0 alerts — untriggered*

Lateral Movement: command executed via WinRM/PSRemoting - $(win.eventdata.image)

**`100203`** · level 13 · sysmon_event1 · *0 alerts — untriggered*

Lateral Movement: PsExec-style remote execution (PSEXESVC)

**`100204`** · level 8 · sysmon_event1 · **2 alerts**

Collection: data archived before exfiltration - $(win.eventdata.commandLine)

**`100205`** · level 9 · sysmon_event1 · *0 alerts — untriggered*

Collection: bulk copy of potentially sensitive files

**`100206`** · level 7 · sysmon_event1 · *0 alerts — untriggered*

Collection: clipboard or screen capture activity

**`100207`** · level 8 · sysmon_event3 · *0 alerts — untriggered*

C2: outbound connection to $(win.eventdata.destinationIp):$(win.eventdata.destinationPort) by $(win.eventdata.image)

**`100208`** · level 10 · sysmon_event_22 · *0 alerts — untriggered*

C2: possible DNS tunnelling - long encoded query name

**`100209`** · level 9 · sysmon_event1 · *0 alerts — untriggered*

C2: remote-access or tunnelling tool executed - $(win.eventdata.image)

**`100210`** · level 11 · sysmon_event1 · *0 alerts — untriggered*

Exfiltration: file upload to remote host - $(win.eventdata.commandLine)

**`100211`** · level 9 · sysmon_event_22 · *0 alerts — untriggered*

Exfiltration: DNS lookup to file-sharing/paste service - $(win.eventdata.queryName)

**`100212`** · level 16 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: backup/recovery destruction - ransomware precursor (T1490)

**`100220`** · level 0 · sysmon_event_11 · *0 alerts — untriggered*

File written with ransom extension $(win.eventdata.targetFilename)

**`100213`** · level 14 · if_matched_sid 100220 · *0 alerts — untriggered*

CRITICAL: possible ransomware encryption - multiple files renamed with ransom extension

**`100214`** · level 12 · windows · **5 alerts**

Event `^7036$` — Impact: critical security/backup service stopped - $(win.eventdata.param1)

**`100215`** · level 13 · sysmon_event1 · **2 alerts**

Impact: mass file deletion or disk wipe command

**`100216`** · level 14 · sysmon_event1 · **4 alerts**

CRITICAL: security control tampering - $(win.eventdata.commandLine)

**`100217`** · level 14 · windows · *0 alerts — untriggered*

Event `^4104$` — CRITICAL: AMSI bypass attempt detected in script block

**`100218`** · level 11 · sysmon_event2 · **13793 alerts**

Defense Evasion: file creation time changed (timestomping) - $(win.eventdata.targetFilename)

**`100219`** · level 15 · windows · **2 alerts**

Event `^104$` — CRITICAL: event log cleared - $(win.eventdata.param1)

**`100229`** · level 0 · sysmon_event3 · *0 alerts — untriggered*

Network connection to service port $(win.eventdata.destinationPort)

**`100230`** · level 6 · if_matched_sid 100229 · *0 alerts — untriggered*

Reconnaissance: possible port scan - multiple service ports contacted

**`100231`** · level 13 · sysmon_event_22 · **149 alerts**

Reconnaissance: LLMNR/NBT-NS bait query - possible name-resolution poisoning (Responder)

**`100232`** · level 5 · sysmon_event1 · **8 alerts**

Reconnaissance: network/identity information gathering - $(win.eventdata.commandLine)

**`100233`** · level 16 · sysmon_event_11 · **4 alerts**

Resource Development: offensive tool written to disk - $(win.eventdata.targetFilename)

**`100234`** · level 16 · sysmon_event1 · **1 alerts**

CRITICAL: known offensive tooling executed - $(win.eventdata.image)

**`100235`** · level 16 · sysmon_event_11 · *0 alerts — untriggered*

Resource Development: executable staged in a temp/public path - $(win.eventdata.targetFilename)

**`100236`** · level 8 · sysmon_event_11 · **765 alerts**

Resource Development: script payload created by scripting engine - $(win.eventdata.targetFilename)

**`100240`** · level 14 · sysmon_event_11 · **3 alerts**

CRITICAL: double-extension file created - disguised executable $(win.eventdata.targetFilename)

**`100241`** · level 15 · sysmon_event_15 · *0 alerts — untriggered*

CRITICAL: downloaded double-extension file (Mark-of-the-Web) - phishing payload $(win.eventdata.targetFilename)

**`100242`** · level 14 · sysmon_event_11 · **1 alerts**

CRITICAL: right-to-left override character in filename - extension spoofing $(win.eventdata.targetFilename)

**`100243`** · level 12 · sysmon_event1 · *0 alerts — untriggered*

Initial Access: executable launched from a download or mail-cache path - $(win.eventdata.image)

**`100244`** · level 14 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: mail client spawned $(win.eventdata.image) - possible phishing attachment execution

**`100245`** · level 15 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: process executed from Outlook attachment cache - $(win.eventdata.image)

**`100246`** · level 13 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: Office document spawned $(win.eventdata.image) - phishing macro execution

**`100247`** · level 11 · sysmon_event_11 · **2 alerts**

Phishing: macro-enabled Office document received - $(win.eventdata.targetFilename)

**`100248`** · level 12 · sysmon_event_11 · *0 alerts — untriggered*

Phishing: browser or mail client wrote an executable or archive (possible HTML smuggling) - $(win.eventdata.targetFilename)

**`100249`** · level 13 · windows · *0 alerts — untriggered*

Event `^1116$|^1117$` — CRITICAL: Defender detected an email or web-delivered payload - $(win.eventdata.name)

**`100250`** · level 12 · sysmon_event1 · *0 alerts — untriggered*

Phishing: document or script opened from a remote or web location - $(win.eventdata.image)

**`100260`** · level 16 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: shadow credentials - key credential planted on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100261`** · level 16 · if_matched_sid 100260 · *0 alerts — untriggered*

CRITICAL: repeated shadow-credential writes - possible mass key-credential abuse

**`100262`** · level 16 · windows_security · *0 alerts — untriggered*

Event `^4765$|^4766$` — CRITICAL: SID history added to $(win.eventdata.targetUserName) by $(win.eventdata.subjectUserName) - privilege escalation via well-known SID

**`100263`** · level 16 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: sIDHistory attribute modified on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100264`** · level 10 · windows_security · **1 alerts**

Event `^4741$` — Machine account created by user $(win.eventdata.subjectUserName): $(win.eventdata.targetUserName) - possible MAQ abuse / rogue DC prep

**`100265`** · level 12 · windows_security · *0 alerts — untriggered*

Event `^4741$` — Computer account created by machine account $(win.eventdata.subjectUserName) - possible relay or RBCD staging

**`100266`** · level 16 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: AdminSDHolder modified by $(win.eventdata.subjectUserName) - persistence on all protected accounts

**`100267`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: ACL modified on privileged object $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100268`** · level 13 · windows_security · *0 alerts — untriggered*

Event `^5136$|^5137$` — CRITICAL: ADIDNS record modified by $(win.eventdata.subjectUserName) - possible DNS poisoning $(win.eventdata.objectDN)

**`100269`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^5137$` — CRITICAL: ADIDNS wildcard record created - traffic redirection / credential capture

**`100270`** · level 14 · windows_security · *0 alerts — untriggered*

Event `^4662$` — CRITICAL: LAPS password read by $(win.eventdata.subjectUserName) on $(win.eventdata.objectName) - local admin credential theft

**`100271`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^4706$` — CRITICAL: new domain trust created: $(win.eventdata.trustPartner) by $(win.eventdata.subjectUserName)

**`100272`** · level 13 · windows_security · *0 alerts — untriggered*

Event `^4707$` — Domain trust removed: $(win.eventdata.trustPartner) by $(win.eventdata.subjectUserName)

**`100273`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^4724$` — CRITICAL: krbtgt password reset by $(win.eventdata.subjectUserName) - golden ticket invalidation or attacker prep

**`100274`** · level 13 · windows_security · **2 alerts**

Event `^4729$` — Privileged membership removed from $(win.eventdata.targetUserName): $(win.eventdata.memberName) by $(win.eventdata.subjectUserName)

**`100275`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: primaryGroupID changed on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName) - privilege escalation via 512/519

**`100280`** · level 15 · sysmon_event7 · *0 alerts — untriggered*

CRITICAL: spoolsv loaded a DLL from a remote or user-writable path - possible PrintNightmare

**`100281`** · level 14 · sysmon_event_11 · **1 alerts**

Print driver written to the spooler driver store - possible PrintNightmare

**`100301`** · level 15 · windows_security · **4 alerts**

Event `^5136$` — PHASE5: ACL modified on a domain naming context $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100302`** · level 14 · windows_security · *0 alerts — untriggered*

Event `^5136$` — PHASE5: shadow credential written on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100303`** · level 13 · windows_security · *0 alerts — untriggered*

Event `^5136$` — PHASE5: RBCD delegation written on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName)

**`100304`** · level 12 · windows_security · **840 alerts**

Event `^4768$` — PHASE5: machine account $(win.eventdata.targetUserName) obtained a TGT from $(win.eventdata.ipAddress)

**`100305`** · level 13 · windows_security · *0 alerts — untriggered*

Event `^4768$` — PHASE5: PKINIT certificate logon for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)


### 13.2 `local_rules_adcs.xml` — ADCS key-material and ESC7

**5 rules · 3.6 KB · 0 fired in the campaign, 5 silent.** Added during this engagement. Covers CA private-key operations (EID 5058/5059/5061) and PKI container ACL writes.

**`100560`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^5059$` — CRITICAL: ADCS key file operation by non-service principal $(win.eventdata.subjectUserName) on "$(win.eventdata.keyName)" - CA private key theft

**`100561`** · level 12 · windows_security · *0 alerts — untriggered*

Event `^5058$` — ADCS key operation by non-service principal $(win.eventdata.subjectUserName) on "$(win.eventdata.keyName)"

**`100562`** · level 12 · windows_security · *0 alerts — untriggered*

Event `^5061$` — ADCS cryptographic operation by non-service principal $(win.eventdata.subjectUserName) on "$(win.eventdata.keyName)"

**`100563`** · level 14 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: ADCS configuration object modified - $(win.eventdata.objectDN) attr=$(win.eventdata.attributeLDAPDisplayName) by $(win.eventdata.subjectUserName) - possible ESC4/ESC7

**`100564`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^5136$` — CRITICAL: ADCS ACL write on $(win.eventdata.objectDN) by $(win.eventdata.subjectUserName) - ESC7 CA officer / ManageCA grant


### 13.3 `local_rules_evasion.xml` — Vendor-path and Startup abuse

**7 rules · 5.0 KB · 2 fired in the campaign, 5 silent.** Masquerading and shortcut persistence.

**`100381`** · level 12 · sysmon_event_11 · *0 alerts — untriggered*

Persistence: shortcut written to a Startup folder - $(win.eventdata.targetFilename) by $(win.eventdata.image)

**`100382`** · level 14 · if_sid 100381 · *0 alerts — untriggered*

CRITICAL: interpreter $(win.eventdata.image) planted a Startup shortcut - $(win.eventdata.targetFilename)

**`100383`** · level 14 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: executable launched via a Startup shortcut - $(win.eventdata.commandLine)

**`100384`** · level 13 · sysmon_event_11 · **3 alerts**

File written into the per-user Startup folder - $(win.eventdata.targetFilename)

**`100385`** · level 13 · sysmon_event_11 · **2 alerts**

Executable written into a trusted vendor update path - $(win.eventdata.targetFilename) by $(win.eventdata.image)

**`100386`** · level 15 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: unsigned binary executed from a trusted vendor path - $(win.eventdata.image) signature=$(win.eventdata.signatureStatus)

**`100387`** · level 15 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: interpreter masquerading in a trusted vendor path - $(win.eventdata.image) is really $(win.eventdata.originalFileName)


### 13.4 `local_rules_hardening.xml` — Anti-forensics

**13 rules · 6.1 KB · 11 fired in the campaign, 2 silent.** Log clearing, ETW tampering, WMI persistence. Missed entirely by the first inventory because it was built from a rule-ID range.

**`100400`** · level 13 · if_sid 63103 · **2 alerts**

CRITICAL: Security (audit) log cleared - anti-forensics, T1070.001

**`100401`** · level 11 · if_sid 63104 · **2 alerts**

Windows event log cleared - anti-forensics, T1070.001

**`100402`** · level 12 · windows · *0 alerts — untriggered*

Event `^1100$` — Event logging service shut down - logging disabled

**`100403`** · level 10 · windows · *0 alerts — untriggered*

Event `^1104$` — Event log is full - security events may no longer be recorded

**`100404`** · level 12 · sysmon_event1 · **6 alerts**

ETW session stopped or deleted via logman - $(win.eventdata.commandLine)

**`100413`** · level 8 · sysmon_event1 · **4 alerts**

ETW trace sessions enumerated via logman - $(win.eventdata.commandLine)

**`100405`** · level 14 · sysmon_event1 · **12 alerts**

CRITICAL: event channel disabled via wevtutil - $(win.eventdata.commandLine)

**`100406`** · level 12 · sysmon_event1 · **8 alerts**

Log cleared via wevtutil - $(win.eventdata.commandLine)

**`100407`** · level 10 · sysmon_event1 · **3108 alerts**

Audit policy enumerated via auditpol - $(win.eventdata.commandLine)

**`100408`** · level 13 · sysmon_event_13 · **28 alerts**

ETW autologger disabled (Start=0) - $(win.eventdata.targetObject)

**`100409`** · level 13 · sysmon_event_19 · **9 alerts**

WMI event filter registered - possible fileless persistence

**`100410`** · level 13 · sysmon_event_20 · **3 alerts**

WMI event consumer registered - possible fileless persistence

**`100411`** · level 15 · sysmon_event_21 · **6 alerts**

CRITICAL: WMI filter-to-consumer binding created - active fileless persistence


### 13.5 `local_rules_phase10.xml` — PowerShell and credential-file access

**7 rules · 2.7 KB · 4 fired in the campaign, 3 silent.** Script-block intent detection.

**`100310`** · level 10 · windows_security · *0 alerts — untriggered*

Event `^4663$` — PHASE10: access to NTDS or a registry hive file - $(win.eventdata.objectName)

**`100311`** · level 10 · windows_security · *0 alerts — untriggered*

Event `^4663$` — PHASE10: access to a key-material file - $(win.eventdata.objectName) by $(win.eventdata.subjectUserName)

**`100312`** · level 13 · if_sid 91802 · *0 alerts — untriggered*

PHASE10: AMSI bypass attempted in a PowerShell script block

**`100313`** · level 11 · if_sid 91802 · **15 alerts**

PHASE10: PowerShell download or in-memory execution cradle in a script block

**`100314`** · level 14 · if_sid 91802 · **5 alerts**

PHASE10: credential-theft tooling named in a PowerShell script block

**`100315`** · level 12 · if_sid 91802 · **5 alerts**

PHASE10: privileged group modification issued from a script block

**`100316`** · level 10 · if_sid 91802 · **59 alerts**

PHASE10: defence-evasion script - Defender or firewall tampering


### 13.6 `local_rules_phase11.xml` — Certificate material in AD

**2 rules · 1.2 KB · 0 fired in the campaign, 2 silent.** Two rules.

**`100320`** · level 13 · windows · *0 alerts — untriggered*

PHASE11: certificate material written to a directory object $(win.eventdata.objectDN)

**`100321`** · level 15 · windows_security · *0 alerts — untriggered*

Event `^5136$` — PHASE11: CRITICAL CA certificate material modified on $(win.eventdata.objectDN)


### 13.7 `local_rules_phase11b.xml` — Kerberos pre-auth failures

**3 rules · 2.4 KB · 0 fired in the campaign, 3 silent.** Three rules.

**`100326`** · level 5 · windows_security · *0 alerts — untriggered*

Event `^4771$` — PHASE11B: Kerberos pre-auth failed, wrong password - $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)

**`100327`** · level 12 · windows_security · *0 alerts — untriggered*

Event `^4769$` — PHASE11B: RC4 service ticket for a privileged service - $(win.eventdata.serviceName) requested by $(win.eventdata.targetUserName)

**`100330`** · level 16 · if_sid 63103 · *0 alerts — untriggered*

Event `^1102$` — PHASE11B: CRITICAL audit log cleared by $(win.eventdata.subjectUserName)


### 13.8 `local_rules_phase12.xml` — Kerberos enumeration and forgery prep

**5 rules · 2.8 KB · 3 fired in the campaign, 2 silent.** AS-REQ volume and AES tickets.

**`100341`** · level 3 · if_sid 60104 · **2 alerts**

Event `^4768$` — PHASE12: AS-REQ for a non-existent principal $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)

**`100340`** · level 10 · if_matched_sid 100341 · **8 alerts**

PHASE12: username enumeration - repeated AS-REQ for non-existent principals

**`100342`** · level 5 · windows_security · *0 alerts — untriggered*

Event `^4771$` — PHASE12: Kerberos pre-auth failed, bad password for $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)

**`100343`** · level 6 · windows_security · *0 alerts — untriggered*

Event `^4771$` — PHASE12: Kerberos pre-auth failed, account state error $(win.eventdata.status) for $(win.eventdata.targetUserName)

**`100344`** · level 12 · windows_security · **190 alerts**

Event `^4769$` — PHASE12: AES service ticket for krbtgt - possible ticket-forgery prep by $(win.eventdata.targetUserName)


### 13.9 `local_rules_phase13.xml` — LDAP volume

**6 rules · 2.8 KB · 3 fired in the campaign, 3 silent.** The level-0 anchor plus the 100353/100354 gate chain.

**`100349`** · level 0 · windows · *0 alerts — untriggered*

Phase13 anchor: Active Directory Domain Service channel

**`100350`** · level 6 · if_sid 100349 · *0 alerts — untriggered*

Event `^2889$` — PHASE13: unsigned (no sign/seal) LDAP bind - $(win.eventdata.data)

**`100351`** · level 12 · if_matched_sid 100350 · *0 alerts — untriggered*

PHASE13: repeated unsigned LDAP binds - off-host directory enumeration

**`100360`** · level 0 · if_matched_sid 100349 · **9 alerts**

Event `^1644$` — PHASE13 gate: LDAP search burst (internal, never alerts)

**`100353`** · level 8 · if_matched_sid 100360 · **653195 alerts**

Event `^1644$` — PHASE13: expensive or inefficient LDAP search on the DC

**`100354`** · level 13 · if_matched_sid 100353 · **35172 alerts**

PHASE13: LDAP search flood - directory enumeration in progress


### 13.10 `local_rules_phase14.xml` — Mimikatz command line

**1 rules · 0.5 KB · 0 fired in the campaign, 1 silent.** One rule; the only file with the wrong field prefix.

**`100620`** · level 15 · windows · *0 alerts — untriggered*

Event `^1$` — CRITICAL: Mimikatz command line detected (T1003.001)


### 13.11 `local_rules_phase15.xml` — Golden ticket — the detectable half

**3 rules · 2.4 KB · 2 fired in the campaign, 1 silent.** Forged-TGT *use*, not forge.

**`100394`** · level 10 · windows_security · *0 alerts — untriggered*

Event `^4624$` — PHASE15: network Kerberos logon by privileged built-in account $(win.eventdata.targetUserName) from $(win.eventdata.ipAddress)

**`100361`** · level 11 · windows_security · **15 alerts**

Event `^4769$` — PHASE15: privileged account $(win.eventdata.targetUserName) obtained a service ticket for machine $(win.eventdata.serviceName) - possible forged TGT

**`100362`** · level 14 · if_matched_sid 100394 · **1 alerts**

PHASE15: CRITICAL repeated privileged network Kerberos logons - forged ticket in active use


### 13.12 `local_rules_phase15b.xml` — Password spray aggregation

**6 rules · 2.6 KB · 5 fired in the campaign, 1 silent.** Slow and sustained spray.

**`100371`** · level 5 · if_sid 100161 · **108 alerts**

PHASE15B: NTLM validation failed - bad password for $(win.eventdata.targetUserName)

**`100372`** · level 6 · if_sid 100161 · **2 alerts**

PHASE15B: NTLM validation for a non-existent account $(win.eventdata.targetUserName)

**`100370`** · level 5 · if_sid 100160 · **5 alerts**

PHASE15B: Kerberos pre-auth failed - bad password for $(win.eventdata.targetUserName)

**`100375`** · level 5 · if_sid 60122 · **4 alerts**

PHASE15B: logon failure - bad username or password for $(win.eventdata.targetUserName)

**`100373`** · level 12 · — · *0 alerts — untriggered*

PHASE15B: slow password spray - 5 authentication failures in 10 minutes

**`100374`** · level 13 · — · **115 alerts**

PHASE15B: sustained low-and-slow password spray - 10 failures in 1 hour


### 13.13 `local_rules_tunnel.xml` — Egress and reverse tunnels

**6 rules · 3.3 KB · 1 fired in the campaign, 5 silent.** SSH, chisel, ligolo.

**`100388`** · level 12 · sysmon_event3 · *0 alerts — untriggered*

Egress: outbound SSH connection from $(win.eventdata.image) to $(win.eventdata.destinationIp):22

**`100389`** · level 13 · sysmon_event1 · *0 alerts — untriggered*

Outbound SSH client $(win.eventdata.image) started by $(win.eventdata.parentImage)

**`100390`** · level 15 · if_sid 100389 · *0 alerts — untriggered*

CRITICAL: reverse SSH tunnel requested - $(win.eventdata.commandLine)

**`100391`** · level 10 · if_sid 100389 · *0 alerts — untriggered*

SSH port forward or proxy requested - $(win.eventdata.commandLine)

**`100392`** · level 14 · sysmon_event1 · *0 alerts — untriggered*

CRITICAL: alternative tunnelling tool - $(win.eventdata.commandLine)

**`100393`** · level 15 · — · **2 alerts**

CRITICAL: tunnelling activity on a DC - reverse tunnel or C2 channel likely


### 13.14 Notes on the catalogue

**Three rules account for 96.2% of all custom alert volume** — `100353` (653,195), `100354` (35,172) and `100218` (8,549). The remaining 85 triggered rules share 3.8%.

**`local_rules.xml` holds 127 of the 191 rules** (66%). The phase-split files exist because the rule tree is loaded alphabetically and duplicate IDs resolve to the first file read — which is precisely how the `100360` collision between `phase13` and `phase15` happened (§3.5).

**103 rules never fired.** That is not a defect list — it is a list of hypotheses the campaign did not test. `100386` (unsigned binary in a vendor path) never fired because the campaign's masquerades were all validly signed; `100560` (CA key op) never fired until row 46 was run on 2026-12-05, after this range closed.

---

## 14. OpenSearch query reference

Every query used to produce a number in this document. All are `POST` to the indexer with
`-u <indexer-user>:<password>` and `Content-Type: application/json`. Index patterns:
`wazuh-alerts-4.x-*` (what fired) and `wazuh-archives-4.x-*` (everything received).

> **Settling the two index patterns once.** `wazuh-alerts-*` holds documents that matched a rule at
> or above `log_alert_level`. `wazuh-archives-*` holds **every** event when `logall_json=yes`,
> including those that matched nothing. A count of 0 in `alerts` and a count of N in `archives` means
> the telemetry arrived and no rule fired — that distinction was the whole of §5.4.

### 14.1 Pipeline health

```json
# Is anything arriving at all?
POST wazuh-alerts-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"range":{"timestamp":{"gte":"now-60m"}}}}

# Newest document per index — the fastest "is ingestion alive?" check
POST wazuh-alerts-4.x-*/_search
{"size":1,"sort":[{"timestamp":"desc"}],"_source":["timestamp","agent.name"],
 "query":{"match_all":{}}}
```

**Result on 2026-12-04 23:38:** `alerts=0 archives=0`, newest doc `18:17` — ingestion had been
dead for 5h21m. That single query is what triggered the disk investigation in §5.5.

### 14.2 Alert attribution

```json
# Everything a host produced inside a test window
POST wazuh-alerts-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"bool":{"filter":[
   {"term":{"agent.name":"kingslanding"}},
   {"range":{"timestamp":{"gte":"2026-12-05T01:01:00.000Z","lte":"2026-12-05T01:03:30.000Z"}}},
   {"range":{"rule.id":{"gte":100100,"lte":100699}}}]}},
 "aggs":{"by_rule":{"terms":{"field":"rule.id","size":50}}}}
```

**Result (row 48):** `34 alerts`, `100394 x1`, `100362 x4`, `100344 x1` — TP confirmed.

### 14.3 Telemetry baseline

```json
# Which Sysmon EIDs actually ship? (the §2.4 table)
POST wazuh-archives-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"bool":{"filter":[
   {"match_phrase":{"data.win.system.providerName":"Microsoft-Windows-Sysmon"}},
   {"range":{"timestamp":{"gte":"2026-12-02T00:00:00.000Z"}}}]}},
 "aggs":{"eid":{"terms":{"field":"data.win.system.eventID","size":40}}}}
```

```json
# Daily volume, to spot a burst with no attacker present
POST wazuh-alerts-4.x-*/_search
{"size":0,
 "query":{"term":{"agent.name":"kingslanding"}},
 "aggs":{"d":{"date_histogram":{"field":"timestamp","calendar_interval":"1d"},
              "aggs":{"n":{"value_count":{"field":"rule.id"}}}}}}
```

**Result:** 2026-11-27 = **264,970** with no campaign action that day — the clearest evidence for
the `100353` gate (§4.9).

### 14.4 Rule performance and FP composition

```json
# What drives 100148's 36,328 alerts?
POST wazuh-alerts-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"term":{"rule.id":"100148"}},
 "aggs":{"subj":{"terms":{"field":"data.win.eventdata.subjectUserName","size":12}},
          "priv":{"terms":{"field":"data.win.eventdata.privilegeList","size":12}}}}
```

**Result:** `SeEnableDelegationPrivilege` 35,761 · `VIRTUAL USERS` 534 · survivors **33**.

> **Query-type caveat that cost real time.** `match` and `match_phrase` return **0** against
> `data.win.eventdata.privilegeList` — the field is not analyzed. Only `wildcard` works:
> `{"wildcard":{"data.win.eventdata.privilegeList":"*SeEnableDelegationPrivilege*"}}` → 35,761.
> A correct gate was one query away from being discarded as unverifiable (§5.7).

### 14.5 Disk and shard diagnostics

```json
# Largest indices
POST _cat/indices?v&s=store.size:desc&h=index,docs.count,store.size,health,status

# Shard allocation, including why a replica is UNASSIGNED
POST _cluster/allocation/explain
{"index":".opendistro-ism-config","shard":0,"primary":false}
```

**Result:** `/` at 99% with `disk.avail 924mb`; deletion of three archive indices took it to 77%.

### 14.6 Post-fix verification

```json
# Did the 100353 gate actually stop it?
POST wazuh-alerts-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"bool":{"filter":[
   {"term":{"rule.id":"100353"}},
   {"range":{"timestamp":{"gte":"now-1h"}}}]}}}
```
**Result:** `0`. Before the gate: 653,195 over nine days.

```json
# Did the agent <query> fix restore 5140?
POST wazuh-archives-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"bool":{"filter":[
   {"match_phrase":{"data.win.system.eventID":"5140"}},
   {"term":{"agent.name":"kingslanding"}}]}}}
```
**Result:** `0` → `27` → `720` over two days.

```json
# Do the ADCS rules fire on a real key export?
POST wazuh-alerts-4.x-*/_search
{"size":0,"track_total_hits":true,
 "query":{"bool":{"filter":[
   {"terms":{"rule.id":["100560","100561","100562"]}},
   {"range":{"timestamp":{"gte":"2026-12-05T00:49:00.000Z"}}}]}},
 "aggs":{"r":{"terms":{"field":"rule.id","size":5}}}}
```
**Result:** `100560 x4, 100561 x2, 100562 x2` — TP.

---

## 15. Attacker perspective — what the SIEM sees and what it misses

Written from the operator's side. Given this ruleset, what is safe to use in this estate? This is
the section a red-teamer would read first.

### 15.1 Phase by phase

| Phase | What the attacker does | What Wazuh observes | Verdict |
|---|---|---|---|
| **Recon** | `GetNPUsers.py -no-pass` | 4768 x28 → `100340` x8 | **caught** |
| | `lookupsid.py`, spray | 4625 x7 → `100374` | **caught** |
| | `responder` LLMNR bait | Sysmon 22 x159 → `100231` x82 | **caught** |
| | **`net user /domain`** | 4688 `net.exe` x25 — **no rule keys on it** | **silent** |
| | inbound `nmap` SYN scan | nothing — host-based sensor | **silent by design** |
| **Persistence** | `New-ADUser`, 4698 task, 4697 service | `100144`, `100192`, `100195` | **caught** |
| | Sysmon-13 Run key | `100194` exists; window unusable | **caught** |
| **PrivEsc** | DA group add, UAC flip, dir write, GPO | `100140` lvl14, `100172`, `100170` lvl16 | **caught** |
| **CredAccess** | `secretsdump -just-dc` | 4662 → `100102` x43 | **caught, loudly** |
| | `procdump -ma lsass.exe` | Sysmon 10 → `100197` x20 | **caught** |
| | `GetUserSPNs.py` AES | **`100101` is RC4-only** | **silent on AES** |
| **Evasion** | `Set-MpPreference`, `auditpol`, `wevtutil` | `100316`, `100143`, `100406` | **caught** |
| | **clear the Security log** | 1102 → `100400` **exists** | **caught, but the row says otherwise** |
| | **Teams updater masquerade** | 113 events, **no rule** | **silent** |
| **Execution** | encoded PS, `IEX` cradle, `mshta`/`certutil` | `100187`, `100313`, `100151` | **caught** |
| | `ssh -N -D` reverse tunnel | 5x `ssh.exe` → `100390` **did not fire** | **silent** |
| **ADCS** | `certutil -backupKey` | 5059 → `100560` lvl15 | **caught** |
| | **ESC7 `ManageCA` grant** | no SACL on the CA object | **silent** |
| | forged TGT in use | 4624 type-3 → `100394` | **caught on use, never on forge** |

### 15.2 The five techniques an attacker could use silently

1. **`net user /domain` and friends.** `4688` is captured and `100180`/`100232` exist, but neither
   matches this command line. A domain user enumerating the directory produces 25 process creations
   and zero alerts.
2. **AES Kerberoasting.** `100101` matches RC4 ticket encryption specifically. Requesting AES tickets
   — the modern default — produces 45 `4769` events and no alert from that rule. `100106` was added
   during this engagement to close it, but row 12 still expectations `100101`.
3. **Signed vendor masquerade.** Copying a Microsoft-signed binary into a vendor path produces 113
   events across four artefact types and **zero alerts**. `100387` requires an *interpreter* in a
   vendor path; a genuine vendor binary is not one.
4. **ESC7 CA-officer grant.** The ACL write succeeds (`vagrant` → `GenericAll`, 7 → 8 ACEs) and no
   `5136` is emitted, because the CA object carries no object-level SACL. This is an environment
   limitation, not a rule defect.
5. **Diamond ticket.** A real TGT with a modified PAC. `4768` is indistinguishable from legitimate
   Kerberos; detection needs PAC-vs-KDC reconciliation the SIEM does not perform.

### 15.3 Stealth score per malicious row

`S` = silent (no alert), `N` = noisy (correct rule fires), `~` = partial or conditionally detected.

| Row | Technique | Rule | Score | Why |
|---|---|---|---|---|
| 1 | Kerberos enum | `100340` | N | AS-REQ volume aggregated |
| 2 | RID cycling | `100374` | N | 4625 aggregation |
| 3 | Password spray | `100374` | N | same |
| 4 | User creation | `100144` | N | single-event, lvl 9 |
| 5 | Domain Admins add | `100140` | N | lvl 14 |
| 6 | Password reset | `100121` | N | lvl 12 |
| 8 | Service install | `100195` | N | 4697 |
| 9 | Scheduled task | `100192` | N | 4698 |
| 10 | DCSync | `100102` | N | fires every time, lvl 14 |
| 11 | AS-REP roast | `100103` | N | lvl 12 |
| 12 | Kerberoast AES | — | **S** | `100101` is RC4-only |
| 13 | Log clear | `100400` | N* | rule exists; ground truth says none |
| 14 | Defender off | `100316` | N | script block + 5001 |
| 15 | Audit policy | `100143` | N | 4719 |
| 16 | Encoded PS | `100187` lvl 11 | N | 4104 |
| 17 | `net user /domain` | — | **S** | no rule |
| 19 | Machine account | `100264` | N | `subjectUserName !~ $` |
| 20 | userAccountControl | `100172` | N | 5136 |
| 21 | Privileged dir write | `100170` lvl16 | N | 5136 |
| 22 | GPO modify | `100170` | ~ | wrong rule fires, `100171` does not |
| 23 | Roastable user | `100122` | N | 4738 |
| 24 | LDAP flood | `100354` | N | but gated at 200/300 |
| 25 | LSASS dump | `100197` lvl16 | N | Sysmon 10 |
| 26 | LLMNR bait | `100231` lvl13 | N | Sysmon 22 |
| 27 | Timestomping | `100218` | N | Sysmon 2 |
| 28 | Teams masquerade | — | **S** | signed binary, no rule |
| 29 | Vendor LOLBAS | `100151` | N | image-name match |
| 31 | Reverse SSH | `100390` | ~ | 5x ssh.exe, rule missed |
| 32 | PS cradle | `100313` | N | 4104 |
| 33 | PS credential tooling | `100314` lvl14 | N | 4104 |
| 46 | CA key export | `100560` lvl15 | N | non-service principal |
| 48 | Forged ticket use | `100394` | N | type-3 as administrator |

**Three of 32 malicious rows are fully silent (12, 17, 28) and two are conditional (22, 31).**
Every other technique produces a correctly-attributed alert at level 10 or above.

### 15.4 What the attacker must avoid

**Sysmon EID 1 command-line matching is the most reliable signal in this deployment.**
`100187`, `100188`, `100151`, `100191`, `100203`, `100209`, `100216`, `100404`–`100407` and
`100620` all key on the process image or its command line. Any tool that writes its own name into
`commandLine` is caught — which is why the two genuinely silent execution techniques (§15.2 items 2
and 3) both work by *not* looking like themselves: AES tickets look like normal Kerberos, and a
signed vendor binary looks like the vendor.

---

### 15.5 What the SIEM *could* see with more telemetry

Each silent technique above has a telemetry path that exists and is not collected or not parsed.
This is the difference between "no rule" and "no data", and it is the only honest way to write a
gap register.

| Silent technique | Missing telemetry | Would require | Effort |
|---|---|---|---|
| AES Kerberoasting | `4769` **is** collected | a rule on ticket encryption type — `100106` already exists | **done** |
| `net user /domain` | `4688` **is** collected, command line included | one rule matching `image ~ net\.exe$` + `/domain` | low |
| Teams masquerade | `Sysmon 1/11` **is** collected | a signer-aware rule on vendor paths | medium |
| ESC7 grant | `5136` **is** collected **for SACL'd objects only** | DS Access SACL propagation on `CN=Certification Authorities` | config |
| Reverse SSH | `4688` **is** collected | fix the `100390` regex | low |
| Diamond ticket | `4768` **is** collected | PAC-vs-KDC reconciliation — needs a KDC-side oracle | not feasible here |
| Inbound port scan | **nothing exists** | a network sensor (Suricata / Zeek) | out of scope |

**Only two of the seven need new collection.** The rest need rules, a regex, or a SACL. That
distinction is what makes the backlog in §18 actionable rather than aspirational.

### 15.6 The asymmetry that matters most

The SIEM detects **preparation** far better than **objective**. Every persistence step, every
privilege change, every credential-access primitive fires a rule at level 10 or above. What it
misses is what happens *after* the objective is achieved:

- It catches the `4769` but not that the ticket was AES.
- It catches the ACL write but not the CA-officer grant.
- It catches the forged ticket being *used* (`100394`) but never the *forge*.

An operator who understands this does not need to evade the ruleset — they need to perform the
objective in a way that produces the *other* event. That is the difference between a control that
measures activity and a control that measures outcome, and it is the finding this engagement would
put in front of a SOC lead before any individual rule.

---

## 16. Infrastructure trade-offs and production porting

## 16. Infrastructure trade-offs and production porting

### 16.1 Single node vs cluster

The estate is one VM: manager, analysisd, indexer and dashboard on 5.9 GB. Measured headroom:

```
disk   : 61 GB volume, 18 GB free  (71% used, was 99%)
memory : analysisd 1.48 GB RSS of 5,921 MiB total
alerts : 715,276 over 9 days = ~79,000/day custom-range at 5 agents
```

At that rate the index grows roughly 1.1 GB/day. From 18 GB free, **the node reaches 95% in about
four days of campaign-level traffic** — and the campaign was 1,150 actions, not a real estate.
The 2026-11-27 burst alone produced 264,970 alerts in 24 hours, which is 3.3 days of quieter
volume in one day.

**What breaks first at scale, in order:** (1) disk, which puts OpenSearch into bulk-reject and looks
exactly like "the rules stopped working" (§5.5); (2) analysisd's rule-tree limit, which aborts the
ruleset at startup (§3.12); (3) the single Filebeat instance, which has no backpressure beyond its
own queue. A production deployment needs the indexer separate from the manager before it needs
anything else.

### 16.2 Filebeat over-grant

**Current state: Filebeat authenticates to the indexer as the `admin` account.**

The sequence that produced this: the `logstash` role lost write access, Filebeat returned
`no permissions for [cluster:admin/ingest/pipeline/put]` (the exact string in §2.2), and the fastest
fix was to pin `admin` into the Filebeat keystore. It works and it is wrong.

With `admin`, Filebeat can read every index, delete indices, and modify cluster settings. A
compromised shipper is a compromised SIEM. **The correct fix** is to repair the `logstash` role
(`cluster:admin/ingest/pipeline/put`, `indices:data/write/bulk` on `wazuh-*`, `indices:data/write/index`)
and remove the keystore entry. It is not done because it needs a Filebeat restart and a re-test of the
whole ingest path, and this engagement valued a working pipeline over a hardened one — said plainly
because that is the trade that was made.

The same class of issue: `wazuh-server` is mapped to the reserved `kibana_server` role. Scoped to
`wazuh-*`, still more than it needs.

### 16.3 ISM policy gap

`2026.11.24` and `2026.11.25` are **`policy_id: null`** — no retention policy applies to them at all.

That is deliberate: they are the campaign evidence and must never be deleted by an automated job.
But "no policy" is not a guarantee, it is an absence — a future operator applying a policy to
`wazuh-archives-4.x-*` by pattern would silently attach them. **The correct approach** is an
explicit named policy with `min_index_age` set to a value that never elapses, applied by exact
index name, so the intent is visible in the ISM configuration rather than inferred from a null.

### 16.4 `wazuh_eval.py` in production

The scorer is not GOAD-specific, but three things in it are.

| Assumption | Where | How to remove it |
|---|---|---|
| `--agent KINGSLANDING` | CLI | Pass your own agent name; `host_ok()` is case-insensitive (§5.12) |
| `--rules 100100-100699` | CLI | Single range only — if your custom rules live elsewhere, widen the range |
| `--attacker-ip 192.168.56.3` | CLI | Only affects attribution of *unplanned* alerts; the matrix does not use it |
| `tests.csv` columns | CSV | The 9-column format is fixed; write your own rows against it |
| `--alerts` default path | `DEFAULT_ALERTS` | Point at a rolling export, or copy `alerts.json` to the host |

**For a live pentest**, run `--watch 60` and keep `--pad` tight. Two hard lessons from this
engagement: the scorer reads `--tests tests.csv` **relative to its own working directory** (§5.12),
and `run` executes on the machine the script is on, not the target (§5.14).

### 16.5 Rule porting checklist

Before any rule from this set goes to production:

1. **Field prefix.** `win.*`, not `data.win.*`. Eight of nine files agree; `phase14` did not, and its
   rule could never match (§3.6). Confirm with `grep -c 'field name="data.win.' *.xml`.
2. **`wazuh-analysisd -t` before every restart.** It caught the duplicate ID that made the phase15
   detection silently dead and the prefix typo above. Neither is visible by reading the XML.
3. **Node budget.** The full ruleset is 49.3M nodes against a 77.6M hard limit (§3.12). A rule that
   adds millions — as `100500` did — aborts the load. Test on the target manager, not a clean one.
4. **Benign baseline.** Measure the rule's alert rate with no attacker present before enabling it.
   `100353` at 15,540/hour and `100148` at 36,328 total were both invisible in a rule review and
   obvious in a measurement.
5. **Gate from measured composition.** The `100560` gate came from the actual 36-event corpus; the
   `100148` negates came from the actual 35,761-event composition. Neither was guessed.

---

---

### 16.6 What a real deployment needs that this one does not have

Listed because a reader could otherwise take this estate as a template. It is a lab that happens
to run a production product.

| Missing | Consequence in this estate | Needed for production |
|---|---|---|
| TLS on the API only, dashboard over plain HTTPS with a self-signed cert | certificate warnings; no hostname validation | proper CA-issued certs, HSTS |
| Single indexer, no replicas | `yellow` cluster; a shard loss takes the data with it | ≥3 data nodes, replica=1 |
| No Wazuh cluster | one `analysisd`; a restart is a total collection gap | cluster with `master`/`worker` split |
| Filebeat as `admin` (§16.2) | shipper compromise = SIEM compromise | scoped `logstash` role |
| Agents unauthenticated beyond the enrolment key | agent impersonation is possible | cert-based agent auth |
| `admin`/`admin`-class defaults rotated by hand | drift, no rotation policy | external secret store + rotation |
| No alert routing | everything lands in one index | severity routing, ticketing integration |
| No baseline/allowlist feeding | every rule tuned once by hand (§5.7) | continuous FP measurement |

Each row is a decision that was *not made* rather than missed — a lab does not need replicas and a
two-week engagement does not justify a secret store. Written down so nobody mistakes the lab for a
reference architecture.

---

## 17. `wazuh_eval.py` — complete source

The scorer that produced every matrix number in this document. Cross-reference §8.1 for the
architecture discussion; this section is the source itself so the results are reproducible without
the repository.

### 17.1 Design decisions

| Decision | Why |
|---|---|
| **No third-party dependencies** | It must run on a Wazuh manager with no pip access and no network. `argparse`, `csv`, `glob`, `gzip`, `json`, `re` are all stdlib. |
| **CSV, not JSON, for ground truth** | One row per action is diffable, human-editable in a spreadsheet, and survives a merge. JSON invites nesting that readers abuse. |
| **`PARTIAL` counted as FN** | A rule firing on the *wrong* detection is not a detection of the attack. Counting it TP would inflate recall; it is surfaced in the output line instead. |
| **`expected_rules=none`** | Distinguishes "no rule exists" (a coverage gap, scored FN) from "no rule expected" (would be a TN). Without it a gap would silently read as a pass. |
| **Benign watch lists** | For benign rows, only the listed rules count as FP, so background noise in the window cannot manufacture a false positive. |
| **`--pad 120` default** | A test window is written by the operator; the SIEM's own timestamps are not. The pad absorbs skew — but it also lets overlapping rows steal each other's alerts (§8.1 limitation 1). |

### 17.2 Known edge cases, with line references

| Line | Behaviour |
|---|---|
| 70 | `self.host = (...).strip().lower()` — both sides of the host comparison are lowercased, which is why the "case-sensitivity bug" in §5.12 was a red herring |
| 75 | `self.gap = raw_exp.lower() in ("none", "-", "gap")` — the structural-FN flag |
| 179–185 | `hit = set(t.fired) & t.expected` — an empty `expected` falls back to "any custom rule", the weakest mode |
| 193 | benign rows: `wrong = set(t.fired) & t.expected` — the watch-list gate |
| 127–161 | `load_alerts` dedupes across `alerts.json` and rotated `.gz` by `(raw.id or (timestamp, rid, agent))` |
| 469 | `argv = ["score"] + argv` — `score` is the default subcommand, so bare invocation works |

### 17.3 Source — `wazuh_eval.py` (473 lines)

```python
#!/usr/bin/env python3
"""
wazuh_eval.py - score Wazuh detections live as TP / FP / FN / TN.

Ground truth comes from a tests CSV (one row per action you performed, labelled
malicious or benign, with its time window and the rule IDs you expect).
Alerts come straight from Wazuh's alerts.json (and rotated .json.gz files), so
every run, or every --watch tick, recomputes the matrix from current data.

Subcommands
  score  build the confusion matrix + metrics (default)
  run    execute a command and log its start/end as a test row automatically
  add    append a test row by hand

No third-party dependencies. Python 3.6+.
"""
import argparse
import csv
import glob
import gzip
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

DEFAULT_ALERTS = "/var/ossec/logs/alerts/alerts.json"
FIELDS = ["id", "label", "technique", "mitre", "host", "start", "end",
          "expected_rules", "notes"]


# ---------------------------------------------------------------- time ------
def parse_ts(value):
    """Parse ISO-8601 / Wazuh timestamps to aware UTC. Naive = local time."""
    s = value.strip().replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    m = re.match(r"^(.*T\d\d:\d\d(?::\d\d(?:\.\d+)?)?)([+-]\d\d):?(\d\d)$", s)
    if m:  # +0000 -> +00:00 (Wazuh writes the former)
        s = "%s%s:%s" % m.groups()
    # older fromisoformat only accepts 3 or 6 fractional digits
    s = re.sub(r"\.(\d+)", lambda f: "." + (f.group(1) + "000000")[:6], s, count=1)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.astimezone()  # interpret as this machine's local time
    return dt.astimezone(timezone.utc)


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def fmt(dt):
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- tests -----
class Test(object):
    def __init__(self, row, lineno):
        self.id = (row.get("id") or str(lineno)).strip()
        self.label = (row.get("label") or "").strip().lower()
        if self.label not in ("malicious", "benign", "excluded"):
            raise ValueError("line %d: label must be malicious|benign|excluded, got %r"
                             % (lineno, self.label))
        self.technique = (row.get("technique") or "").strip()
        self.mitre = (row.get("mitre") or "").strip()
        self.host = (row.get("host") or "").strip().lower()
        self.start = parse_ts(row["start"])
        self.end = parse_ts(row.get("end") or row["start"])
        raw_exp = (row.get("expected_rules") or "").strip()
        # "none" = no custom rule exists for this technique: a known gap, always FN
        self.gap = raw_exp.lower() in ("none", "-", "gap")
        self.expected = set(int(x) for x in re.findall(r"\d+", raw_exp))
        self.notes = (row.get("notes") or "").strip()
        self.result = None
        self.fired = Counter()


def load_tests(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = [r for r in csv.DictReader(f)
                if any((v or "").strip() for v in r.values())
                and not (r.get("id") or "").lstrip().startswith("#")]
    return [Test(r, i + 2) for i, r in enumerate(rows)]


def append_test(path, row):
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    if not row.get("id"):
        row["id"] = str(len(load_tests(path)) + 1) if not new else "1"
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in FIELDS})
    return row["id"]


# ---------------------------------------------------------------- alerts ----
class Alert(object):
    __slots__ = ("ts", "rid", "level", "desc", "agent", "agent_ip", "blob",
                 "claim")

    def __init__(self, a):
        self.ts = parse_ts(a["timestamp"])
        r = a.get("rule", {})
        self.rid = int(r.get("id", 0))
        self.level = int(r.get("level", 0))
        self.desc = r.get("description", "")
        ag = a.get("agent", {})
        self.agent = str(ag.get("name", "")).lower()
        self.agent_ip = str(ag.get("ip", "")).lower()
        self.blob = json.dumps(a.get("data", {})) + " " + a.get("full_log", "")
        self.claim = None  # 'attack' | 'benign' | 'unplanned' | 'noise'


def parse_range(spec):
    if spec.lower() == "all":
        return 0, 10 ** 9
    lo, _, hi = spec.partition("-")
    return int(lo), int(hi or lo)


def load_alerts(patterns, rule_range, min_level, since, until, agents=None):
    lo, hi = rule_range
    agents = set(x.lower() for x in agents or [])
    files = []
    for p in patterns:
        files.extend(sorted(glob.glob(p)) or [p])
    out, seen = [], set()
    for path in files:
        if not os.path.exists(path):
            sys.stderr.write("warning: alerts file not found: %s\n" % path)
            continue
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    raw = json.loads(line)
                    a = Alert(raw)
                except (ValueError, KeyError, TypeError):
                    continue
                if not (lo <= a.rid <= hi) or a.level < min_level:
                    continue
                if agents and a.agent not in agents and a.agent_ip not in agents:
                    continue
                if a.ts < since or a.ts > until:
                    continue
                key = raw.get("id") or (raw.get("timestamp"), a.rid, a.agent)
                if key in seen:  # same alert in alerts.json and an archive
                    continue
                seen.add(key)
                out.append(a)
    out.sort(key=lambda x: x.ts)
    return out


# ---------------------------------------------------------------- scoring ---
def host_ok(test, alert):
    return not test.host or test.host in (alert.agent, alert.agent_ip)


def score(tests, alerts, pad, attacker_ips, partial_as_tp):
    pad = timedelta(seconds=pad)
    for t in tests:
        win = [a for a in alerts
               if t.start - pad <= a.ts <= t.end + pad and host_ok(t, a)]
        t.fired = Counter(a.rid for a in win)
        if t.label == "malicious":
            if t.gap:
                t.result = "FN"
                continue  # its window's alerts aren't attributed to this test
            hit = set(t.fired) & t.expected if t.expected else set(t.fired)
            if hit:
                t.result = "TP"
            elif t.fired:
                t.result = "TP*" if partial_as_tp else "PARTIAL"
            else:
                t.result = "FN"
            for a in win:
                a.claim = "attack"
        elif t.label == "excluded":
            t.result = "EXCL"  # action unverified / failed: shown, never scored
        else:
            # benign: expected_rules = the rules this action might wrongly trip.
            # Only those count as FP, so background noise in the window doesn't.
            wrong = set(t.fired) & t.expected if t.expected else set(t.fired)
            t.result = "FP" if wrong else "TN"
            for a in win:
                if t.expected and a.rid not in t.expected:
                    continue
                if a.claim is None:
                    a.claim = "benign"

    for a in alerts:
        if a.claim is None:
            a.claim = ("unplanned" if any(ip in a.blob for ip in attacker_ips)
                       else "noise")

    c = Counter(t.result for t in tests)
    tp = c["TP"] + c["TP*"]
    fn = c["FN"] + c["PARTIAL"]
    fp, tn = c["FP"], c["TN"]

    def div(n, d):
        return n / d if d else None

    recall = div(tp, tp + fn)
    precision = div(tp, tp + fp)
    f1 = (div(2 * precision * recall, precision + recall)
          if precision is not None and recall is not None else None)
    ac = Counter(a.claim for a in alerts)
    attack_alerts = ac["attack"] + ac["unplanned"]
    return {
        "tests": {"TP": tp, "FN": fn, "FP": fp, "TN": tn,
                  "partial": c["PARTIAL"] + c["TP*"]},
        "metrics": {
            "recall": recall, "precision": precision,
            "fpr": div(fp, fp + tn), "specificity": div(tn, fp + tn),
            "f1": f1, "accuracy": div(tp + tn, tp + tn + fp + fn),
        },
        "alerts": {"total": len(alerts), "attack": ac["attack"],
                   "unplanned_attack": ac["unplanned"],
                   "benign_test": ac["benign"], "noise": ac["noise"],
                   "alert_precision": div(attack_alerts, len(alerts))},
    }


# ---------------------------------------------------------------- output ----
def pct(x):
    return "n/a" if x is None else "%.1f%%" % (x * 100)


def table(rows, headers):
    rows = [[str(c) for c in r] for r in rows]
    w = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
         for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w[i]) for i, h in enumerate(headers))
    out = [line, "  ".join("-" * x for x in w)]
    out += ["  ".join(r[i].ljust(w[i]) for i in range(len(headers))) for r in rows]
    return "\n".join(out)


def rules_str(counter):
    return ", ".join("%dx%d" % (r, n) if n > 1 else str(r)
                     for r, n in sorted(counter.items())) or "-"


def report(tests, alerts, s, args):
    T, M, A = s["tests"], s["metrics"], s["alerts"]
    out = []
    out.append("Wazuh detection scorecard  -  %s" % fmt(datetime.now(timezone.utc)))
    out.append("alerts in scope: %d (rules %s, level >= %d)   tests: %d   window pad: +/-%ds"
               % (A["total"], args.rules, args.min_level, len(tests), args.pad))
    out.append("")
    out.append("                    Alert fired   No alert")
    out.append("  Malicious tests   TP %-9d  FN %d" % (T["TP"], T["FN"]))
    out.append("  Benign tests      FP %-9d  TN %d" % (T["FP"], T["TN"]))
    if T["partial"]:
        out.append("  (%d partial: a custom rule fired but not the expected one; counted as %s)"
                   % (T["partial"], "TP" if args.partial_as_tp else "FN"))
    out.append("")
    out.append("  Recall/detection rate %-8s Precision %-8s F1 %s"
               % (pct(M["recall"]), pct(M["precision"]), pct(M["f1"])))
    out.append("  False-positive rate   %-8s Specificity %-6s Accuracy %s"
               % (pct(M["fpr"]), pct(M["specificity"]), pct(M["accuracy"])))
    out.append("  Alert-level precision %s  (%d attack, %d unplanned-attack, %d benign-test, %d noise alerts)"
               % (pct(A["alert_precision"]), A["attack"], A["unplanned_attack"],
                  A["benign_test"], A["noise"]))
    if not any(t.label == "benign" for t in tests):
        out.append("  ! No benign tests in the CSV, so TN/FPR can't be measured. Add benign rows.")
    loose = [t.id for t in tests if t.label == "malicious" and not t.gap and not t.expected
             and (t.end - t.start).total_seconds() > 1800]
    if loose:
        out.append("  ! Tests %s have empty expected_rules over a >30 min window: ANY custom "
                   "alert in that window makes them TP. Use expected rule IDs, or 'none' "
                   "for a known gap." % ",".join(loose))
    loose_b = [t.id for t in tests if t.label == "benign" and not t.expected]
    if loose_b:
        out.append("  ! Benign tests %s have no expected_rules, so ANY custom alert in the "
                   "window (background noise) makes them FP. List the rules each action "
                   "could wrongly trip." % ",".join(loose_b))
    excl = [t.id for t in tests if t.label == "excluded"]
    if excl:
        out.append("  (excluded, not scored: %s)" % ",".join(excl))
    wide = [t.id for t in tests if (t.end - t.start).total_seconds() > 3 * 3600]
    if wide:
        out.append("  ! %d tests use windows over 3h: a noisy expected rule (e.g. 100197 "
                   "svchost, 100218 agent) firing anywhere in it still scores TP. Narrow the "
                   "windows to each action's real time for trustworthy TP/FN." % len(wide))

    out.append("\nPer test")
    out.append(table([[t.id, t.result, t.label[:3], t.technique[:34], t.mitre,
                       fmt(t.start)[5:], ",".join(map(str, sorted(t.expected)))
                       or ("none" if t.gap else "any"),
                       rules_str(t.fired)] for t in tests],
                     ["id", "result", "lbl", "technique", "mitre", "start",
                      "expected", "fired"]))

    # per MITRE tactic/technique recall
    by = defaultdict(lambda: [0, 0])
    for t in tests:
        if t.label == "malicious":
            k = t.mitre or t.technique or "?"
            by[k][1] += 1
            by[k][0] += t.result in ("TP", "TP*")
    if by:
        out.append("\nRecall by MITRE ID")
        out.append(table([[k, "%d/%d" % tuple(v), pct(v[0] / v[1])]
                          for k, v in sorted(by.items())],
                         ["mitre", "detected", "recall"]))

    noisy = Counter(a.rid for a in alerts if a.claim in ("noise", "benign"))
    if noisy:
        desc = {a.rid: a.desc for a in alerts}
        lvl = {a.rid: a.level for a in alerts}
        out.append("\nFalse-positive alerts by rule (outside attack windows, not from attacker IP)")
        out.append(table([[r, lvl[r], n, desc[r][:70]]
                          for r, n in noisy.most_common(args.top)],
                         ["rule", "lvl", "count", "description"]))

    unplanned = Counter(a.rid for a in alerts if a.claim == "unplanned")
    if unplanned:
        out.append("\nAttacker-IP alerts outside any logged test (log these as tests)")
        out.append(table([[r, n] for r, n in unplanned.most_common(args.top)],
                         ["rule", "count"]))
    return "\n".join(out)


def write_outputs(tests, alerts, s, args):
    if args.out_csv:
        with open(args.out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "result", "label", "technique", "mitre", "host",
                        "start", "end", "expected_rules", "fired_rules"])
            for t in tests:
                w.writerow([t.id, t.result, t.label, t.technique, t.mitre, t.host,
                            t.start.isoformat(), t.end.isoformat(),
                            ";".join(map(str, sorted(t.expected))),
                            ";".join("%d:%d" % kv for kv in sorted(t.fired.items()))])
    if args.out_json:
        doc = dict(s)
        doc["generated"] = datetime.now(timezone.utc).isoformat()
        doc["per_test"] = [{"id": t.id, "result": t.result, "label": t.label,
                            "technique": t.technique, "mitre": t.mitre,
                            "expected": sorted(t.expected),
                            "fired": dict(t.fired)} for t in tests]
        doc["fp_by_rule"] = dict(Counter(
            a.rid for a in alerts if a.claim in ("noise", "benign")))
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, default=str)


def cmd_score(args):
    while True:
        tests = load_tests(args.tests)
        if not tests:
            sys.exit("no tests in %s" % args.tests)
        pad = timedelta(seconds=args.pad)
        since = (parse_ts(args.since) if args.since
                 else min(t.start for t in tests) - pad)
        until = (parse_ts(args.until) if args.until
                 else max(t.end for t in tests) + pad)
        if args.watch:
            until = max(until, datetime.now(timezone.utc))
        alerts = load_alerts(args.alerts, parse_range(args.rules),
                             args.min_level, since, until, args.agent)
        s = score(tests, alerts, args.pad, args.attacker_ip, args.partial_as_tp)
        text = report(tests, alerts, s, args)
        if args.watch:
            sys.stdout.write("\033[2J\033[H")
        print(text)
        write_outputs(tests, alerts, s, args)
        if not args.watch:
            return
        time.sleep(args.watch)


def cmd_add(args):
    row = {"id": args.id, "label": args.label, "technique": args.technique,
           "mitre": args.mitre, "host": args.host,
           "start": args.start or now_iso(), "end": args.end or args.start or now_iso(),
           "expected_rules": ";".join(args.expect or []), "notes": args.notes}
    print("added test %s" % append_test(args.tests, row))


def cmd_run(args):
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        sys.exit("give the command after --")
    start = now_iso()
    rc = subprocess.call(cmd)
    if args.settle:
        time.sleep(args.settle)
    end = now_iso()
    row = {"id": args.id, "label": args.label, "technique": args.technique,
           "mitre": args.mitre, "host": args.host, "start": start, "end": end,
           "expected_rules": ";".join(args.expect or []),
           "notes": (args.notes or " ".join(cmd))[:200] + " (rc=%d)" % rc}
    print("logged test %s  %s -> %s" % (append_test(args.tests, row), start, end))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd")

    def common(sp):
        sp.add_argument("--tests", default="tests.csv", help="ground-truth CSV")

    sc = sub.add_parser("score", help="compute TP/FP/FN/TN")
    common(sc)
    sc.add_argument("--alerts", nargs="+", default=[DEFAULT_ALERTS],
                    help="alerts.json path(s)/globs; .gz ok, e.g. "
                         "'/var/ossec/logs/alerts/2026/*/ossec-alerts-*.json.gz'")
    sc.add_argument("--rules", default="100100-100399",
                    help="rule ID range to score, or 'all' (default 100100-100399)")
    sc.add_argument("--min-level", type=int, default=0)
    sc.add_argument("--agent", nargs="*", default=[],
                    help="only score alerts from these agent names/IPs (e.g. KINGSLANDING)")
    sc.add_argument("--pad", type=int, default=300,
                    help="seconds added each side of a test window (default 300)")
    sc.add_argument("--attacker-ip", nargs="*", default=[],
                    help="alerts mentioning these IPs outside tests aren't counted as FP")
    sc.add_argument("--partial-as-tp", action="store_true",
                    help="count 'wrong custom rule fired' as TP instead of FN")
    sc.add_argument("--since", help="override start of alert scope (ISO time)")
    sc.add_argument("--until", help="override end of alert scope (ISO time)")
    sc.add_argument("--watch", type=int, metavar="SEC",
                    help="re-score every SEC seconds (live dashboard)")
    sc.add_argument("--top", type=int, default=15)
    sc.add_argument("--out-csv", help="write per-test results CSV")
    sc.add_argument("--out-json", help="write full results JSON")
    sc.set_defaults(func=cmd_score)

    def test_meta(sp):
        common(sp)
        sp.add_argument("--label", required=True, choices=["malicious", "benign"])
        sp.add_argument("--technique", default="")
        sp.add_argument("--mitre", default="")
        sp.add_argument("--host", default="", help="Wazuh agent name or IP")
        sp.add_argument("--expect", nargs="*", help="expected rule IDs")
        sp.add_argument("--notes", default="")
        sp.add_argument("--id", default="")

    ad = sub.add_parser("add", help="append a test row manually")
    test_meta(ad)
    ad.add_argument("--start", help="ISO time (default now)")
    ad.add_argument("--end", help="ISO time (default = start)")
    ad.set_defaults(func=cmd_add)

    rn = sub.add_parser("run", help="run a command and log it as a test")
    test_meta(rn)
    rn.add_argument("--settle", type=int, default=0,
                    help="seconds to wait after the command before closing the window")
    rn.add_argument("command", nargs=argparse.REMAINDER)
    rn.set_defaults(func=cmd_run)

    argv = sys.argv[1:]
    if not argv or argv[0] not in ("score", "add", "run", "-h", "--help"):
        argv = ["score"] + argv  # score is the default subcommand
    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
```

---

## 18. Future rule backlog

Ranked by effort-to-impact, derived from §6.6 and §15.2. "Telemetry" is what already ships;
"FP risk" is estimated from the benign baseline in §4.7, not guessed.

| # | Rule | Technique | Telemetry that already exists | FP risk | Effort |
|---|---|---|---|---|---|
| 1 | SYSVOL volume gate | T1039 | 5140 from `kingslanding`: 720 over 2 days | **Low** with a frequency gate | Medium — needs a level-0 parent, like `100360` |
| 2 | Reverse SSH regex fix | T1572 | 4688 `ssh.exe` x5 in row 31 | **Very low** | Low — one regex |
| 3 | Sysmon EID 7 unsigned DLL | T1574.001 | Sysmon 7, **33,372/day**, currently consumed by nothing | **High** — needs a signer allowlist | High |
| 4 | `net user /domain` recon | T1087.002 | 4688 `net.exe` x25 in row 17 | Medium | Low |
| 5 | Teams masquerade | T1036.005 | full_log "Teams" x113 in row 28 | Low | Medium |
| 6 | ESC7 enrolment use | T1649 | 4886/4887 — ships, never fires because no CA has issued a cert | **Very low** | Low |
| 7 | Re-anchor row 13 | T1070.001 | 1102 x1; `100400` already loaded | **None** — a CSV edit | Low |
| 8 | `auditpol` gate for `100407` | T1562.002 | 4719 / auditpol enumeration, 756 alerts | Medium | Medium |

### 18.1 Priority 1 — SYSVOL volume gate

`100131` fires on any non-machine account touching SYSVOL. Measured: `robb.stark` 195 events,
`vagrant` 1. The discriminator is frequency, not identity.

```xml
<rule id="100396" level="0" frequency="10" timeframe="300">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID" type="pcre2">^5140$|^5145$</field>
  <description>Gate: repeated SYSVOL access (internal, never alerts)</description>
</rule>

<rule id="100397" level="13">
  <if_matched_sid>100396</if_matched_sid>
  <field name="win.eventdata.shareName" type="pcre2">(?i)SYSVOL|NETLOGON</field>
  <description>Repeated sensitive share access by $(win.eventdata.subjectUserName) - directory harvesting</description>
  <mitre><id>T1039</id></mitre>
</rule>
```

**Gate design:** a level-0 parent is mandatory — `frequency` on the rule itself is rejected by the
loader (`Missing if_matched on rule`), the same constraint that shaped `100360`. `100131` stays as
the single-event rule; the new pair fires only on the tenth access in five minutes.

### 18.2 Priority 2 — reverse SSH regex

`100390` is level 15 and chained off `100389`. It did not match `ssh -N -D 1080` (row 31) despite
five `ssh.exe` process creations. Fix the regex against the archived command line, do not rewrite
the chain:

```xml
<field name="win.eventdata.commandLine" type="pcre2">(?i)ssh(\.exe)?\b.*(-R\s|-N\s+-D\s|:22\s+127\.0\.0\.1)</field>
```

### 18.3 Priority 3 — Sysmon EID 7 unsigned DLL

**33,372 events/day, consumed by zero rules.** This is the single largest unused telemetry source in
the estate and the reason DLL side-loading is entirely blind (§17 of the matrix). A naive rule is
unusable — most loaded modules are signed Microsoft binaries loaded thousands of times an hour.

```xml
<rule id="100398" level="12">
  <if_group>sysmon_event7</if_group>
  <field name="win.eventdata.signatureStatus" negate="yes" type="pcre2">(?i)^(Valid|Signed)$</field>
  <field name="win.eventdata.imageLoaded" type="pcre2">(?i)\\(Users|ProgramData|Temp|AppData)\\.*\.dll$</field>
  <description>Unsigned DLL loaded from a user-writable path by $(win.eventdata.image)</description>
  <mitre><id>T1574.001</id></mitre>
</rule>
```

**Gate design:** two independent conditions — unsigned **and** loaded from a writable path. Either
alone produces thousands of false positives; together, none were observed in the campaign. Effort is
High because the allowlist needs a baseline measurement first, which this engagement did not do.

**What was not written, and why:** rules 4–8 are specified but not authored here. The document
records the backlog honestly rather than shipping untested XML.

---

## Appendix A — Commit history

Ten commits, chronological. Each one is a decision, not just a checkpoint.

```
ba122f4  Expand attack campaign diagram: all 32 rows, LOLBAS, ETW, ADCS phases
9941b22  Row 43 re-run on working telemetry: TN was an artefact, rule is FP
36fee57  Add technical write-up; finalise ADCS test rows
286367a  Tighten .gitignore: eval dumps, temp suffixes, credential paths
4849d12  Remove last credential reference from the attack matrix
c396375  Replace credential literals with password setup instructions
b26eda9  Add installation and usage docs; expand .gitignore
f6ab57b  Add 3 NEEDS-RUN test rows; re-score shows 75.8% recall (25/33 malicious)
6b35c12  Add RULE-PATCHES batch 3c (5140 chain + 100131 restore docs), fix gitignore
0d5ae20  Initial commit: Wazuh detection-engineering evaluation kit
```

| Commit | What changed | Why |
|---|---|---|
| `0d5ae20` | First commit: 3 docs, 14 rule files, `tests.csv`, `wazuh_eval.py` | Establishing the artefact set |
| `6b35c12` | RULE-PATCHES batch 3c; `.gitignore` fix | Recorded the 5140 chain proof and the `100131` restore |
| `f6ab57b` | 3 new rows (46/47/48); recall visibly drops to 75.8% | Added unrun ADCS rows; the drop was correct behaviour |
| `b26eda9` | Install + usage docs, `.gitignore` expanded to 97 lines | Make the kit usable by someone else |
| `c396375` | Every credential literal replaced with **setup instructions** | A redaction removes information; instructions keep it |
| `4849d12` | Last default-login reference removed from the attack matrix | The tree-wide scan caught what the targeted scan missed |
| `286367a` | `.gitignore`: `campaign_*.json`, `*.tmpcred` | Gap testing found the 795 MB filtered dump could be committed |
| `36fee57` | `TECHNICAL-WRITEUP.md` (348 lines), rows 46/48 scored TP | Recall 75.8% → 84.4% once the tests synced to the manager |
| `9941b22` | Row 43 re-anchored; TN → FP | The one change in this history that made the matrix *worse*, on purpose |
| `ba122f4` | Attack diagram expanded to 35 nodes / 7 phases | The diagram is the argument |

> Not in this history: `git filter-repo` rewrote every SHA before the first push to scrub credentials
> from the object store. The original hashes are unrecoverable by design, and a pre-scrub bare clone
> (354 KB) was kept as a rollback.

---

## Appendix B — Disk measurement log

Every `df -h /` reading taken during the engagement, in order, with the action that preceded it.
This is the full trace from 99% to 67%.

| # | `used` | `avail` | `use%` | Action immediately before |
|---|---|---|---|---|
| 1 | — | **924 MB** | **99%** | *none — the starting condition* |
| 2 | 53 G | 5.4 G | 91% | VM power-cycle cleared `/tmp` (3.8 GB of index dumps) |
| 3 | 53 G | 5.4 G | 91% | `rm /tmp/campaign*.json` — no-op, already gone |
| 4 | 53 G | 5.3 G | 91% | before `journalctl --vacuum-size=200M` |
| 5 | 53 G | 5.7 G | 91% | after vacuum (freed 384 MB; 592 MB → 208 MB of journals) |
| 6 | 48 G | 11 G | 83% | before deleting archive indices `12.01`–`12.03` |
| 7 | 45 G | 14 G | 77% | after deleting them (3.6 GB freed) |
| 8 | 45 G | 14 G | 78% | before truncating the plaintext duplicates |
| 9 | 46 G | 14 G | 78% | pre-truncate re-read (46 G: the `.log` files had grown again) |
| 10 | 41 G | **18 G** | **71%** | after `truncate -s 0` on `archives.log` + `ossec-archive-02.log` (4.08 GB) |
| 11 | 39 G | 20 G | **67%** | after `logall=no` + manager restart (index shards released) |

**Interval: 924 MB → 20 GB available, 99% → 67%.** Nine of the eleven readings were taken because
a previous step's effect was not trusted until measured — the two `91%` readings that did not move
(3, 4) are the ones that revealed the reboot had already done the work.

---

---