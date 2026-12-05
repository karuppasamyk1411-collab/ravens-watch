# Technical Write-up — Wazuh Detection Validation, GOAD Lab

**Estate:** GOAD (Game of Active Directory) on `192.168.56.0/24`, domain `sevenkingdoms.local`
**SIEM:** Wazuh 4.14.10 — manager `192.168.56.50`, DC `kingslanding` `192.168.56.10`
**Period:** 2026-11-17 → 2026-12-05
**Status of every number below:** measured, with the command or query that produced it.

---

## 1. Executive summary

A detection-engineering engagement against a live Wazuh deployment. The work split into four
parts: repair a broken telemetry pipeline, score detection coverage against a structured AD
attack campaign, fix the rules that were noisy or dead, and close the coverage gaps that
scoring exposed.

| Outcome | Before | After |
|---|---|---|
| Confusion-matrix recall | 83.3% (25/30) | **84.4%** (27/32) |
| `100148` alert volume | 36,328 | **33** (−99.91%) |
| `100353` alert rate | ~988/hr | **0/hr** |
| ADCS coverage | none | `100560`/`561`/`562` proven on live traffic |
| Root disk | 99% (924 MB free) | **71%** (18 GB free) |
| Dead rules | `100620` never matched; `100394` duplicate-ID dead | both fixed and proven |

Four findings matter more than the rest, and three of them were *my own* earlier claims
being disproved by measurement. Section 9 lists them.

---

## 2. Environment repair

The lab was fully down at session start and came back in stages. Each fault masked the next.

### 2.1 The five-service fault chain

| # | Fault | Evidence | Fix |
|---|---|---|---|
| 1 | All lab VMs powered off | `vmrun list` → `Total running VMs: 0` | powered on DC01 only (host RAM constrained) |
| 2 | `analysisd` dead | ruleset rejected at load | removed rule `100500` |
| 3 | Filebeat 403 on pipeline put | `no permissions for [cluster:admin/ingest/pipeline/put]` | v2 installer hooks Filebeat's own pipeline |
| 4 | `TranslogCorruptedException` on `wazuh-archives-4.x-2026.12.02` shard 2 | cluster RED, every bulk write failing whole | `allocate_empty_primary` + `accept_data_loss` |
| 5 | Memory pressure | 114 MB free of 3.9 GB | VM RAM 4096 → 6144 MB |

Fault 4 is the instructive one: ingestion froze at **12:19:52 for all agents** and the visible
symptom was "no alerts", which reads like a rule problem. The actual cause was a corrupt
translog on one shard making the *entire* bulk request fail.

### 2.2 The OOM that was not an OOM

`analysisd` sat at 1.48 GB RSS of a 5.9 GB VM and was assumed to be exhausting memory. It was not:

```
WARNING: rule tree exceeded the warning threshold of 48509312 nodes while adding '100500'
ERROR:   Rule '100500' exceeds the rule tree node limit
         (77614899 nodes in the tree, 29558098 added by this rule)
         Ruleset loading aborted.
```

**One rule added 29,558,098 nodes by itself.** `Ruleset loading aborted` kills analysisd during
startup, which consumes memory and looks like an OOM. Deleting `100500` was the fix. Neither
more RAM nor a memory limit would have helped.

Two latent bugs surfaced while validating:

- **Duplicate rule ID `100360`** — `phase13:46` (LDAP gate) and `phase15:14` (Kerberos logon).
  phase13 loads first, so the phase15 rule was **silently dead**, and its child
  `if_matched_sid 100360` was chained onto the *LDAP gate* instead of its own parent.
  Renamed to `100394`.
- **Wrong field prefix** — `local_rules_phase14.xml` used `data.win.*`; the other 8 rule files
  use `win.*`. Proven by alert count: `100264` 15, `100144` 33, **`100620` 0**.

---

## 3. Disk and retention

Disk reached **99% (924 MB free on 61 GB)**, which put OpenSearch into a bulk-reject state:

```
ERROR [publisher_pipeline_output] failed to publish events: temporary bulk send failure
WARNING Queue 'wazuh-states-vulnerabilities...': Too many requests
last 60 min: alerts=0 archives=0        newest doc 18:17
```

### 3.1 What was consuming it

```
/var/ossec/logs/archives   16 GB
  archives.json             5.8 GB
  ossec-archive-02.json     3.3 GB
  archives.log              2.7 GB   ← plaintext duplicate
  ossec-archive-02.log      1.5 GB   ← plaintext duplicate
/var/lib/wazuh-indexer      9.7 GB
```

`logall` **and** `logall_json` were both on, so every event was written four times.

### 3.2 What was done

| Step | Freed | Disk after |
|---|---|---|
| start | — | 99% |
| reboot cleared `/tmp` (3.8 GB of index dumps) | 4.5 GB | 91% |
| `journalctl --vacuum-size=200M` | 384 MB | 91% |
| delete archive indices `12.01`/`12.02`/`12.03` | 3.6 GB | 77% |
| truncate the two plaintext `.log` duplicates | 4.08 GB | 71% |
| `logall=no` + restart | — | **71% (18 GB free)** |

`truncate -s 0` was used rather than `rm` so the inode stays valid for any process holding
it open. Indices `2026.11.24` and `2026.11.25` are **protected** — they are the campaign
evidence — and `12.04` was left alone as live data.

**Prevention:** `logall=no` while keeping `logall_json=yes` stops the plaintext duplicates
regenerating, worth ~4 GB/week.

---

## 4. Confusion matrix

Ground truth: `tests.csv`, 48 rows (32 malicious, 10 benign, 6 excluded).
Scope: `--agent KINGSLANDING --attacker-ip 192.168.56.3 --pad 120 --rules 100100-100699`.

### 4.1 Final

```
                Alert fired   No alert
Malicious       TP 27         FN 5
Benign          FP 8          TN 2

Recall 84.4%   Precision 77.1%   F1 80.6%   FPR 80.0%   Accuracy 69.0%
```

### 4.2 The five remaining FNs

| Row | Technique | Why |
|---|---|---|
| 12 | Kerberoast SPN | PARTIAL — `100101` fired but not the expected rule |
| 13 | Security log cleared | `expected_rules=none` — scored FN by construction |
| 17 | Recon `net user /domain` | same |
| 28 | Teams updater masquerade | same |
| 31 | Reverse SSH tunnel | PARTIAL — `100390` did not fire |

### 4.3 Rows excluded, with reasons

| Row | Reason |
|---|---|
| 7, 30 | alert-anchored window — circular, the window came from the alert |
| 18 | WMIC — no raw event, action unverified |
| 35, 41 | interactive `runas` / `Add-ADGroupMember` failed |
| **47** | **ESC7 — CA objects have no SACL; 5136 never fires for PKI container ACL writes** |

Row 47's ACL write **succeeded** (`vagrant` → `GenericAll`, 7 → 8 ACEs) but is unaudited.
`100563`/`100564` are correctly designed and **untestable in this estate**. The lab was not
modified to make the test pass.

### 4.4 Alert-level precision is not a quality metric here

`1.0%` of 570,461 alerts. This is dominated by two rules that fire *per event* rather than
per burst:

```
100353   522,130   (60% of the campaign corpus)
100354    28,121
```

`100353`'s `if_matched_sid` counter never resets in practice, so a `frequency` gate cannot
throttle it. Excluding both, precision is **6.9%**. Neither figure describes detection
quality; the TP/FN matrix is the honest measure.

---

## 5. Rule changes

| Rule | Change | Proof |
|---|---|---|
| `100500` | **deleted** | was 29.5M nodes; deleting it let the ruleset load |
| `100360` (phase15) | → `100394` | duplicate ID; revives the phase15 Kerberos detection |
| `100360` (phase13) | `frequency` 300 → **200** | max 5-min bucket 14,717 vs median 60–85 |
| `100620` | `data.win.*` → `win.*` | 0 alerts before, fires after |
| `100148` | + negate `SeEnableDelegationPrivilege`, + negate `VIRTUAL USERS` | 36,328 → **33** |
| **`100560`** | **new, lvl 15** — EID 5059 key op by non-service principal | 0/36 FP on the corpus |
| **`100561`** | **new, lvl 12** — EID 5058 | 0/36 FP |
| **`100562`** | **new, lvl 12** — EID 5061 | 0/36 FP |
| **`100563`** | **new, lvl 14** — EID 5136 on a PKI container | untestable, see 4.3 |
| **`100564`** | **new, lvl 15** — 5136 `nTSecurityDescriptor` on a CA DN | untestable |
| `100131` | **restored** | had fired 196×; was absent from the live file |
| `100360` gate | — | see §6 |

### 5.1 The `100148` gate

`100148` fired on every `4672` — 36,328 alerts, **zero true positives**. Measured composition:

```
SeEnableDelegationPrivilege   35,761   routine full-admin logon (robb.stark / vagrant)
VIRTUAL USERS (sshd_*)           534   OS credssp:passthrough for local logons
survivors                         33   SeAssignPrimaryTokenPrivilege — real impersonation
```

The 33 survivors are the actual token-impersonation signal.

**Verification gotcha:** `data.win.eventdata.privilegeList` is **not analyzed**. `match` and
`match_phrase` return **0** against it while `wildcard` returns the true 35,761. A correct
gate was nearly discarded as unverifiable.

### 5.2 `100131` — a dead rule that wasn't

Three successive conclusions, each correcting the last:

1. "kingslanding produces zero 5140 events, ever" — **false**. 1,941,879 exist.
2. "`100131` is broken" — **false**. Old and new regex both fire 187×.
3. "`100131` is absent from the live rule file" — **true**. Present in
   `bak-100106-20261202T160343`, gone by `bak-100148-20261203T010829`. Restored; proven
   firing 12× on a `vagrant` SYSVOL/NETLOGON access.

The original "zero 5140" came from the DC agent's own config:

```xml
<query>Event/System[EventID != 5140 and EventID != 5145 and ...]</query>
```

Both IDs were explicitly excluded. Removed; `kingslanding` 5140 went **0 → 27**, 5145 **0 → 72**.

---

## 6. The `100353` gate

Originally `frequency="300" timeframe="300"`. Measured 5-minute distribution over 30 days:

```
max     14,717   (attack burst)
median      60–85 (steady state)
buckets > 200   5.7%
```

Set to **200/300**: above the benign floor, below the attack spike. That also matches the
rule's own comment, which said 200 while the code said 300.

Post-patch: **0 alerts/hour**, and 33 historical buckets would have fired the gate.

---

## 7. ADCS — a retracted root cause

An earlier conclusion in this engagement stated: *"Certification Services auditing is off; one
command fixes six ADCS verdicts."* **Both halves were wrong.**

```
Certification Services        Success and Failure   ← already enabled
Directory Service Changes     Success and Failure   ← and this is what feeds 5136
```

Rules `100123`/`100124` for EID 4886/4887 **already existed**. The real gap was `5058`/`5059`/
`5061` — key-material operations — which shipped 11/11/14 events and had **no rule at all**.

`100560`/`561`/`562` close that gap, and all three fired on a real CA key export:

```
2026-12-05T00:50:46  rule=100560 lvl=15 subj='vagrant' key='SEVENKINGDOMS-CA'
  CRITICAL: ADCS key file operation by non-service principal
```

Gate derivation was measured, not guessed: across the full 36-event corpus **every** subject is
`LOCAL SERVICE`, `sql_svc`, or a machine account ending `$`. A non-service principal performing
a key operation had never occurred.

---

## 8. Forwarding — two false alarms

### 8.1 "5059 never reaches the indexer"

Reported twice, wrong both times. The events were shipping; my probe script had a syntax error
and died before printing results, so I read a crashed run as a measured zero. Retested cleanly:

```
local: 5059 x4, 5061 x2, 5058 x2
indexer: 5059 4, 5061 2, 5058 2     ← exact match
```

**The 5140 case was real** (§5.2). The 5059 case was not.

### 8.2 The eval read the wrong file

Scoring repeatedly returned `TP 25 / FN 8` regardless of what I changed. Cause: I was editing
`C:\...\wazuh-eval\tests.csv` while the scorer runs `--tests tests.csv` **on the manager**, in
`/home/vagrant`. Two copies; I edited the wrong one for several rounds.

After syncing, rows 46 and 48 scored TP and recall moved 75.8% → 84.4%. **Always verify which
copy of a file the tool actually reads.**

---

## 9. Corrections to earlier conclusions

This engagement produced several confident claims that measurement disproved. They are listed
here rather than quietly edited, because the pattern matters more than the individual errors.

| Earlier claim | Reality | Root cause |
|---|---|---|
| "ADCS is not installed, 0 templates" | Enterprise Root CA, **33 templates** | `Get-WindowsFeature` failed silently under a non-elevated context |
| "`CAType 0x0` = Standalone CA" | `0x0` = **Enterprise Root CA** | enum read backwards |
| "14 EXECUTION techniques missing" | **7 already detected** by `100151` | searched for tool names, not the rule |
| "no rule consumes 4741" | `100264` exists **and fired** on `EVILPC01$` | grepped `MachineAccountQuota`; the rule tests `\$$` |
| "shadow credentials uncovered" | `100260` lvl 16 exists | grepped `Whisker`, not `msDS-KeyCredentialLink` |
| "Certification Services auditing off" | already `Success and Failure` | asserted, never measured |
| "14 commandLine rules blocked, need 8 GB" | **13 of 14 do not exist**; `100500`'s deletion was the fix | inherited premise |
| "coercion `[UNPROVEN]`" | `pipeName` verified on 11,909 events; zero matches = never exercised | conflated "no data" with "not matched" |
| Rule inventory = 170 rules / 3 files | **185 rules / 12 files** | never listed the directory |
| "`RULE-PATCHES.md` was destroyed" | it had **moved to `docs/`** | diagnosed loss without listing the folder |

**One pattern explains nine of these ten:** checking for a name I expected to see, instead of
querying for the behaviour. The corrective that worked every time was to read a live event
document and enumerate the rule files first.

---

## 10. Recommendations

1. **`4886`/`4887` detect ESC7 *use*, not setup.** The grant is invisible (no SACL) but any
   enrolment with the elevated rights is audited. This is arguably the more valuable signal
   and needs its own rule — a future change, not a fix to the current ruleset.
2. **Require DS Access SACL propagation on `CN=Certification Authorities`** before treating
   `100563`/`100564` as coverage. Until then they are correct but unexercised.
3. **Gate on `100148`-style rules by measured composition, never by urgency.** A rule that
   fires on every event is worse than no rule: it costs storage and trains responders to
   ignore the dashboard.
4. **Always confirm a rule can fire before writing it.** `wazuh-analysisd -t` caught both the
   duplicate ID and the field-prefix bug; neither was visible by reading the XML.
5. **Never assume a file was destroyed before listing its directory.**

---

## 11. Artefacts

| Path | Contents |
|---|---|
| `docs/RULE-PATCHES.md` | full patch log with before/after alert counts |
| `docs/ENGAGEMENT-DOCUMENTATION.md` | environment, credential *setup* (no literals), measurements |
| `docs/ATTACK-COMMAND-MATRIX.md` | 162 techniques, per-technique verdicts and gaps |
| `docs/INSTALL-GUIDE-USER.md` | end-user agent install |
| `docs/USAGE-AND-CONFIGURATION.md` | operator usage |
| `tests.csv` | 48-row ground truth |
| `wazuh_eval.py` | confusion-matrix scorer |
| `rules/` | 14 rule files (185 rules) |

Repository: `github.com/karuppasamyk1411-collab/ravens-watch` (private) — branches `dev`,
`staging`, `master`. All credential literals were scrubbed from history with
`git filter-repo` before the first push.
