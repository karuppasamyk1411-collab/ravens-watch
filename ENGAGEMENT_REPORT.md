# GOAD Detection Engineering — Engagement Report

Detection engineering against a six-VM GOAD Active Directory range, measured with Wazuh 4.14.10.
Period: **2026-11-13 → 2026-12-13**. Delivery: 60 PDFs (`E:\Chain of Attack`) and an Obsidian vault (`GOAD\`).

---

## Executive summary

Over the month of the engagement I built and validated a Wazuh ruleset against a three-domain GOAD lab, working from a Kali jumpbox with one domain-user credential. The ruleset finished at 197 custom rules across 13 files, of which 149 are level 10 or higher, 89 have been proven to fire on live activity, and 108 remain unvalidated. The measured end state is 84.4% recall and 75.0% precision (F1 79.4%) across 32 malicious and 10 benign scored techniques, with a 90% false-positive rate that is a deliberate consequence of watch-list rule design rather than drift. A single rule, 100353, generates roughly 988 false LDAP alerts per hour and 78% of all DC custom-alert volume, making it the dominant quality defect. The most transferable finding is negative: about a third of the gaps reported mid-engagement did not exist, and most of the remainder are missing audit policy, a missing SACL, an idle ETW provider, and sensor blinding that the sensor cannot report.

---

## Lab environment

| Host | IP | Role | Domain | Notes |
|---|---|---|---|---|
| KINGSLANDING | 192.168.56.10 | DC01 | sevenkingdoms.local | Server 2019; 1,050 ETW providers installed |
| WINTERFELL | 192.168.56.11 | DC02 | north.sevenkingdoms.local | |
| MEEREEN | 192.168.56.12 | DC03 | essos.local | |
| CASTELBLACK | 192.168.56.22 | Member server | north.sevenkingdoms.local | |
| BRAAVOS | 192.168.56.23 | Member server | essos.local | |
| wazuh-server | 192.168.56.50 | SIEM | — | Ubuntu 22.04.3, Wazuh 4.14.10 all-in-one |
| kali | 192.168.56.3 | Attacker | — | impacket + bloodhound-python, **no Wazuh agent** |

**Attack credential:** `vagrant:vagrant` — domain user, local administrator on DC01, **not** domain administrator.

### The number that matters

Wazuh watches **7 channels** — Security, System, Application, Sysmon, Directory Service, Defender, PowerShell — out of **1,050 ETW providers** installed on KINGSLANDING. Every coverage claim in this report is bounded by that ratio. What is measured is real; it is not a statement about the host's full behaviour.

---

## Final scorecard

Campaign re-run 2026-12-01/02 via `wazuh_eval.py` against a 45-row `tests.csv`. 30 malicious and 10 benign techniques scored; 5 excluded.

| | Predicted positive | Predicted negative |
|---|---|---|
| **Actually malicious** | TP = 25 | FN = 5 |
| **Actually benign** | FP = 8 | TN = 2 |

| Metric | Value |
|---|---|
| Recall | 83.3% (25/30) |
| Precision | 75.8% (25/33) |
| False-positive rate | 80.0% (8/10 benign) |
| F1 | 79.4% |
| Accuracy | 67.5% |

> **Superseded by the 42-row export.** The table above is the earlier scored set:
> 25 + 5 + 8 + 2 = **40** rows. `evidence/rows.json` scores **42** and derives
> **TP 27 / FN 5 / FP 9 / TN 1**; `TECHNICAL-WRITEUP.md` records the change itself
> ("FP 8 to 9, TN 2 to 1"), and `README.md` reproduces that `Counter`. Recall on the
> later set is **84.4% (27/32)** — the figure the engagement published. This table is
> left unchanged as the engagement-time record rather than rewritten; the README is
> the current result, not the other way round.

**On the 80% FPR.** Eight of ten benign techniques trip their own watch-list rule. The rules are written to be maximally sensitive on behaviours that are suspicious in a DC context, and the lab's benign baseline includes activity that legitimately resembles attack traffic. This is a design position, not an accident: for a range whose purpose is finding the edges of coverage, a quiet false-positive rate would mean the watch-list was not watching. It would be the wrong setting for production.

**On rule 100353.** This single LDAP rule produces ~988 false alerts per hour with no attacker present on the network, and accounts for 78% of all DC custom-alert volume. It cannot simply be re-graded to level 0, because rule 100354 (the LDAP flood detector) depends on it. It is the largest single quality defect in the ruleset and is carried as an open item.

---

## Ruleset composition

**As of 2026-12-14: 197 rules** across 13 files, of which **149 are level 10+ (76%
actionable)**. The engagement-time measurement recorded 89 proven fired and 95 never fired.

> An earlier revision of this paragraph read "103 rules are level 10+ (54% actionable)".
> That 103 is the **never-fired** count from the 191-rule snapshot — 103 of 191 = 53.9% —
> so the never-fired figure was being used as if it were the level-10+ figure. The two
> are unrelated. Re-derive 149 with
> `grep -h '<rule ' rules/*.xml | grep -c 'level="[1-9][0-9]"'`.

| File | Rules | Purpose |
|---|---:|---|
| `local_rules.xml` | 128 | Core ATT&CK coverage |
| `local_rules_hardening.xml` | 13 | Log/ETW tampering, WMI persistence |
| `local_rules_evasion.xml` | 7 | Illegitimate install locations (LOLBAS) |
| `local_rules_phase10.xml` | 7 | Script-block and hive access |
| `local_rules_tunnel.xml` | 6 | SSH tunnelling and egress |
| `local_rules_phase15b.xml` | 6 | Slow spray, auth failures |
| `local_rules_phase14.xml` | 6 | Mimikatz / credential tooling (Sysmon EID 1) |
| `local_rules_phase12.xml` | 5 | Kerberos enumeration |
| `local_rules_phase13.xml` | 6 | LDAP on the DC |
| `local_rules_adcs.xml` | 5 | ADCS key material, CA object and ACL changes |
| `local_rules_phase11b.xml` | 3 | RC4 tickets, audit clearing |
| `local_rules_phase15.xml` | 3 | Forged-ticket use |
| `local_rules_phase11.xml` | 2 | CA certificate material |

> **Counting note.** Verified 2026-12-13 by counting `<rule ` across the 13 active
> `rules/*.xml` files. `local_rules_canary.xml` ships as `.disabled` and is not part of the
> count. 89 proven + 95 never-fired accounts for 184 of the 197, leaving 13 unclassified;
> that gap is real and is recorded rather than assumed away.

---

## Proven detections

Rules that fired on real activity during the engagement.

| Technique | Rule | Level | Alerts | ATT&CK |
|---|---|---:|---:|---|
| DCSync (human) | 100102 | 14 | 2,583 | T1003.006 |
| LSASS memory access | 100197 | 16 | 5,637 | T1003.001 |
| Shadow credentials | 100260 | 16 | 8 | T1098 |
| AdminSDHolder modification | 100266 | 16 | 8 | T1098 |
| Privileged group modification | 100140 | 14 | 7 | T1098 |
| Kerberoasting (RC4) | 100101 | 13 | 4 *(earlier run; FN in final scored run — RC4 downgrade regex defect)* | T1558.003 |
| AS-REP Roasting | 100103 | 12 | 5 | T1558.004 |
| LDAP flood | 100354 | 13 | 20,924 | T1087.002 |
| Slow password spray | 100374 | 13 | 27 | T1110 |
| Timestomping | 100218 | 11 | 11,247 | T1070.006 |
| Security log cleared | 100219 | 15 | fired live | T1070.001 |
| Channel disable | 100405 | 14 | 12 | T1562.006 |
| ETW session stop | 100404 | 12 | 4 | T1562.006 |
| Autologger `Start=0` | 100408 | 13 | 10 | T1562.006 |
| WMI persistence | 100411 | 15 | 2 | T1546.003 |
| Reverse tunnel to DC | 100393 | 15 | 5 | T1572 |
| Pass-the-Hash (NTLM) | 100646 | 12 | 61 | T1550.002 |
| Mimikatz command line | 100620–100625 | 15 | 8 | T1003.001 |
| LLMNR/NBT-NS bait | 100231 | 13 | 165 | T1557 |

Note on 100408: fires on Sysmon EID 13 — it is only observable while Sysmon is still alive. It is a detection of the *attempt*, not of the outcome.

---

## LOLBAS

| Binary | Abuse | Verdict | Detecting rule |
|---|---|---|---|
| `wevtutil.exe` | Log clear: `wevtutil cl Security` / `wevtutil cl System`. Channel disable: `wevtutil sl Sysmon/Operational /e:false` | **Detected** | 100405 (EID 1 cmdline), 100219 (EID 1102) |
| `logman.exe` | ETW session stop: `logman stop "EventLog-Security" -ets` | **Detected** | 100404 (EID 1 cmdline) |
| `fltmc.exe` | Minifilter unload: `fltmc unload SysmonDrv` | **Partial** | EID 255 fires (tripwire not yet added); process telemetry → 0 |
| `schtasks.exe` | Scheduled-task persistence creation | **Detected** | 100193 (EID 4698) |
| `sc.exe` | Service install for lateral movement | **Detected** | 100149 / 100195 (EID 7045 / 4697) |
| `reg.exe` | Autologger tamper: `reg add HKLM\SYSTEM\CurrentControlSet\Control\WMI\Autologger\<name>\Start /d 0` | **Detected** | 100408 (Sysmon EID 13) |
| `certutil.exe` | File download proxy for payload staging | **Partial** | Sysmon EID 1 cmdline; no dedicated rule |
| `bitsadmin.exe` | File transfer via BITS | **Partial** | Sysmon EID 1; no dedicated rule |
| `mshta.exe` | HTA execution proxy | **Partial** | Location-based evasion rules 100386 / 100387 |

The pattern in the "partial" rows: the behaviour is visible only as a command line in a generic EID 1 record. There is no rule that says *this binary, doing this thing*. Generic visibility is not coverage — it depends on a human noticing.

---

## EVTX / log clearing

Four methods tested in sequence.

| # | Method | Command | Result | Detection |
|---|---|---|---|---|
| 1 | Clear System log | `wevtutil cl System` | 1,903 → 1 record. Marker `CCMARK-121348` (ingested 42 s earlier) **survived in the SIEM**. | 63104 → raised to level 5; 100219 written at level 15 post-engagement |
| 2 | Stop ETW consumer, then clear | `logman stop "EventLog-System" -ets && wevtutil cl System` | Identical outcome — stopping the consumer does not prevent the EID 104 audit event | as above |
| 3 | PowerShell clear | `Clear-EventLog -LogName System` | 1 record remaining; identical to `wevtutil` | as above |
| 4 | Delete the `.evtx` on disk | `del C:\Windows\System32\winevt\Logs\System.evtx` | **FAILED** — file locked by the EventLog service while running | n/a |

### The 30-second race

Measured ingestion lag: **27–33 seconds**. An event is not safe in the index until roughly 30 s after it is written. Inside that window an attacker can destroy the local evidence and the SIEM copy is all that remains — which is why the marker survived method 1. After ~30 s, clearing the log no longer removes the event from the engagement record.

This is the single most operationally useful measurement in the engagement: it converts log clearing from "undetectable destruction" into "a race with a known window".

**BP-3, measured.** Clearing the Application log takes the EID 104 audit record with it into the wiped log: 4 records → 0, no 104 in the archive. The audit record of the clearing is itself destroyed by the clearing.

---

## Structural bypasses

Eight bypasses found, each verified rather than asserted.

| ID | Bypass | Evidence |
|---|---|---|
| BP-1 | `EtwEventWrite` patch — `VirtualProtect` then `0xC3` on `ntdll!EtwEventWrite` | Zero Sysmon residue verified. Rule 100412 written, proven impossible, removed |
| BP-2 | Sysmon channel self-disable: `wevtutil sl Sysmon/Operational /e:false` | 62 EID 1 events in the window; 0 for the `wevtutil` invocation. The sensor blinds itself |
| BP-3 | Clearing a log takes its own audit record with it | Application log: 4 records → 0, no EID 104 in archive |
| BP-4 | Machine-account DCSync — 100102 negates `$`-suffixed principals, so `DC01$` replicates silently | Deliberate noise trade, not a defect |
| BP-5 | Native audit fallback off — Kernel Object, SAM, Sensitive Privilege Use all set to No Auditing | LSASS detection is single-layer Sysmon only |
| BP-6 | AD object modification invisible — 0 × 5136/5137 despite the subcategory being on | No SACL on the domain naming context |
| BP-7 | `Microsoft-Windows-Threat-Intelligence` ETW GUID `{F4E1897C-...}` present, subscribed by 0 sessions | Provider exists, nobody listens |
| BP-8 | `fltmc unload SysmonDrv` succeeds at SYSTEM | Not reversible: `fltmc load` exits 0 but does nothing. EID 1/7/10/13 → 0 post-unload; EID 3 (userland provider) continues 3/3 |

BP-2 and BP-3 share a shape: the act of hiding destroys the record of hiding. BP-1 and BP-8 remove the sensor without the sensor being able to say so. These are the cases a rule cannot fix, and they define what the open items are for.

---

## Rule authoring lessons

These cost real time to discover. Each one is a trap that silently produces a rule that looks correct and never fires.

1. **Never use `if_group:windows` on this manager.** Use `<if_sid>` to a specific parent (e.g. `61603` for Sysmon EID 1). `if_group:windows` makes the rule a child of thousands of parents, and the rule-tree cost multiplies. This is the direct cause of the analysisd OOM described below.
2. **Every Security-channel (EID 4xxx) rule must carry `<if_group>windows_security</if_group>`.** Without it the rule is silently skipped. This made 62 rules appear "dead" in Phase 7.
3. **`same_source_ip` is broken for EventChannel events** — `srcip` is never populated. Use `<same_field>win.eventdata.ipAddress</same_field>` for correlation rules.
4. **File ownership matters.** `/var/ossec/etc/rules/` must be `root:wazuh 660`. Wrong ownership means a silent skip, not an error.
5. **`logall_json=yes` is essential** to distinguish RULE_MISS from TELEMETRY_MISS. Without it you cannot know whether the event ever existed. This changed verdicts on 20+ rules.
6. **Level-0 rules emit no alerts**, and `if_matched_sid` counts alerts. A level-0 parent silently kills any frequency-based child.
7. **Wazuh fires only one rule per event.** A standalone rule competing with a lower-ID rule is shadowed. Use an `if_sid` chain to reach the correct parent.
8. **Remove unfireable rules rather than ship them.** Rule 100412 (ntdll patch) was written, then proven impossible — EID 10 `targetImage` is always a process, never a DLL — and removed. False confidence is worse than no coverage.

---

## Infrastructure issues and fixes

| Issue | Cause | Fix |
|---|---|---|
| analysisd rule-tree OOM — 6.2 GB RSS, 77.6 M-node hard limit hit | Rule 100620 with `if_group:windows` + six-way alternation causes multiplicative explosion | Split into 6 rules (100620–100625), each `if_sid:61603` with one literal keyword. RAM raised 6144 → 10240 MB. `if_group:windows` never used again |
| Disk exhaustion | `archives.json` growing 18 GB/day on a 61 GB disk | `logall_json=no` after protecting critical index shards |
| `analysisd` `debug=2` fills disk and crashes the manager | Tree initialisation writes >1 GB of log in under 60 s regardless of event load | Truncate `ossec.log`, `debug=0`, kill stray analysisd PIDs, restart |
| Wazuh VM disk failure | EXT4-fs error, journal aborted, filesystem remounted read-only | Manual `fsck -y` at the recovery prompt; Wazuh resumed clean |
| VMware `.vmx` revert on guest shutdown | The RAM increase was lost because the edit was made while the VM was running | Power the VM fully **off** first, then edit `.vmx`, then start |
| Active response silently not executing | Four independent blockers (see below) | `wazuh-logguard.exe` shim, defined-agent + `agent_id 001`, `timeout_allowed=yes` both sides, rebuilt `ar.conf` |
| Sysmon `cmd.exe` exclusion blocking WmiPrvSE→cmd.exe detection | `sysmon-goad.xml` had `<Image condition="end with">\cmd.exe</Image>` in the ProcessCreate excludes | Removed the exclusion |

### Active response — four blockers, all real

1. `<location>local</location>` means "run on the Linux manager", not on the agent.
2. A `.ps1` is not launchable by execd, which uses `CreateProcess`.
3. `timeout_allowed=no` conflicted with `<timeout>120</timeout>`.
4. `ar.conf` still named the `.ps1` while the manager had switched to `.exe`.

Fix: compiled a `wazuh-logguard.exe` shim with `csc.exe`; set defined-agent with `agent_id 001`; set `timeout_allowed=yes` on both sides; rebuilt `ar.conf`.

Proof: a 6,907-byte alert payload reached the agent, and `logguard.log` recorded `restore complete (14 items repaired); REFUSED: vagrant is protected` at `2026-11-27T21:59:06Z`. Any one of the four blockers left in place produces the same symptom — nothing happens, and nothing is logged to say why.

---

## Wazuh UI changes

| Change | File / mechanism | Effect |
|---|---|---|
| Discover pagination patch | `/usr/share/wazuh-dashboard/plugins/discover/dist/discover.plugin.js` — set `showPagination: true` | Pagination controls restored in the Discover table. **Must be re-applied after Wazuh upgrades** |
| Filter-matrix coverage test | `filter-matrix.js` across all Discover filter combinations | **20/20 PASS** — negate, include, exclude and query types all verified functional |
| Negate filter fix | Corrected filter syntax | Negate now correctly excludes matched events in all query modes |

The pagination patch is an override of a shipped bundle file. It is the first thing that will break on upgrade, and it will break silently.

---

## Open items, in priority order

1. **Manager-side per-channel volume heartbeat.** Alert when any channel's volume drops to 0 while the host is live. This is the only control that survives BP-1, BP-2 and BP-3, because it measures absence rather than presence. **Not built.**
2. **Rule 100500 — EID 255 tripwire.** Child of the shipped rule 61655 (which is level 0):

   ```xml
   <rule id="100500" level="13">
     <if_sid>61655</if_sid>
     <description>CRITICAL: Sysmon error 255 - possible driver teardown / telemetry blinding</description>
     <mitre><id>T1562.006</id></mitre>
   </rule>
   ```

   Reliability measured at 3/3 with 91–116 ms latency. It fires *after* blinding, converting a silent total into a loud bounded one.
3. **Fix the 100353 noise** — ~988 false LDAP alerts/hour. It cannot be re-graded to level 0, because that kills the 100354 flood detector.
4. **Enable Kernel Object and Sensitive Privilege Use audit policy** — restores the native LSASS audit layer that BP-5 removed.
5. **SACL on the domain naming context** — activates 5136/5137. The rules are written and have never fired.
6. **ETW-TI consumer session** for `{F4E1897C-BB5D-5668-F1D8-040F4D8DD344}`.

Items 3–6 are configuration and audit-policy work, not rule work. That is the point of the ordering: only item 3 is a rule-quality problem.

---

## Honest summary

Detection coverage is real where it was engineered. 197 rules exist, 89 are proven, 95 are unvalidated — and those two numbers should be read together, because the second is as much a part of the result as the first. The remaining gaps are mostly not rule problems: they are missing audit policy, a missing SACL, an idle ETW provider, and sensor blinding that the sensor cannot report on. Roughly a third of the gaps originally reported did not exist; they were measurement errors in my own work, and correcting them was a large part of the month. The most defensible claim this engagement makes is the one in that last sentence.
