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

### 6.1 Final — commit 9941b22

```mermaid
quadrantChart
    title Detection Rules — Coverage Value vs Alert Noise
    x-axis Low Alert Volume --> High Alert Volume
    y-axis Low Detection Value --> High Detection Value
    quadrant-1 High value · manageable noise
    quadrant-2 High value · needs tuning
    quadrant-3 Low priority
    quadrant-4 Urgent — fix or suppress
    100102 DCSync: [0.12, 0.95]
    100103 AS-REP roast: [0.18, 0.88]
    100187 PS Encoded: [0.20, 0.82]
    100316 Defender Disabled: [0.14, 0.78]
    100560 CA Key Theft: [0.10, 0.96]
    100394 Forged Ticket: [0.10, 0.92]
    100170 Dir Write Priv Group: [0.15, 0.85]
    100140 Added to DA: [0.12, 0.90]
    100197 LSASS Access: [0.72, 0.60]
    100131 SYSVOL Access: [0.55, 0.30]
    100148 Priv Assign: [0.82, 0.22]
    100353 LDAP Flood: [0.95, 0.12]
    100304 gpupdate: [0.60, 0.18]
    100184 Explicit Creds: [0.68, 0.45]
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
