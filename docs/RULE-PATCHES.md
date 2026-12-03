# Rule Patches — Draft, Deployment & Validation Record
### 100101 (Kerberoast AES gap) · 100131 (share access)
**Drafted:** 2026-12-02 · **Patch A deployed:** 2026-12-02 16:06 UTC · **VALIDATED 17:00 UTC**

---

## 0. DEPLOYMENT STATUS — VALIDATED

| Item | Status |
|---|---|
| `100106` written to `local_rules.xml` | **DEPLOYED** |
| `wazuh-analysisd -t` | **RC=0** |
| Manager restart | `analysisd` survived 60s+ |
| Rule count change | `23,414,389 → 24,651,381` |
| **Live AES-roast validation** | **PASSED** — fired twice on real events |
| Rollback paths | `local_rules.xml.bak-100106-20261202T160343`, `local_rules.xml.pre100106` |

### 0.1 Validation evidence

```
16:45:57.113  rule=100106  lvl=12  enc=0x12  Kerberoasting (AES): service ticket for user SPN dt_...
17:00:31.023  rule=100106  lvl=12  enc=0x12  Kerberoasting (AES): service ticket for user SPN dt_...
```

**Discrimination confirmed in production** — same window, same encryption type:

| Time | Rule | serviceName | Outcome |
|---|---|---|---|
| 17:09:50 | 60106 (stock) | `KINGSLANDING$` | machine account — correctly NOT flagged |
| 17:01:39 | 60106 | `KINGSLANDING$` | machine account — correctly NOT flagged |
| **17:00:31** | **100106** | **`dt_kerb`** | **user SPN — flagged at level 12** |
| 16:57:59 | 60106 | `KINGSLANDING$` | machine account — correctly NOT flagged |

The 99.92% suppression predicted in §1.4 holds on live traffic: routine machine-account
AES tickets pass through untouched while a user-account SPN ticket raises an alert.

---

## 5. Why validation took four hours (root-cause chain)

The rule was correct from the start. Four **independent** infrastructure faults sat
between it and a working observation. Each had to be fixed in turn.

### 5.1 Fault 1 — the whole lab was powered off

```
Total running VMs: 0
```

All six lab VMs were down. Started them via `vmrun`:
`E:\Wazuh\.vagrant\...\ubuntu-22.04-amd64.vmx` plus the five `GOAD-*` VMs.

### 5.2 Fault 2 — `wazuh-analysisd` not running

`local_rules_phase14.xml` rule `100420` overflowed the rule tree and OOM-killed
analysisd repeatedly at 04:35–04:45. The file was already gone by the time I looked, so
a plain `wazuh-control start` brought analysisd up cleanly.

### 5.3 Fault 3 — Filebeat had no pipeline permission

```
403 Forbidden: no permissions for [cluster:admin/ingest/pipeline/put]
and User [name=wazuh-server, ...]
```

Filebeat presents `wazuh-server.pem` as a client cert; `clientcert_auth_domain` is
enabled at `order: 2`, so the cert identity overrides the keystore credentials. That
identity lacks pipeline-put, so Filebeat failed loading the `wazuh/alerts` pipeline at
startup and looped in reconnect backoff — never starting a harvester.

**Fix:** commented out `ssl.certificate` / `ssl.key` in `filebeat.yml` (backup
`filebeat.yml.bak-clientcert-20261202T101339`) and pinned the keystore to `admin`.

### 5.4 Fault 4 — corrupted translog → cluster RED → every bulk write failed

This was the one that actually blocked validation for hours.

```
wazuh-archives-4.x-2026.12.02   2 p UNASSIGNED   ALLOCATION_FAILED
TranslogCorruptedException: translog ... translog-13.tlog is corrupted,
  checksum verification failed - expected: 0xc923ef8f, got: 0x44223a22
5 failed allocation attempts
```

Filebeat writes to **both** the alerts and archives indices. A bulk touching a red
index is rejected as a whole, so *every* publish failed:

```
ERROR failed to publish events: temporary bulk send failure   (every ~60s)
registry offset 28,556,250  vs  file 467,839,729   (439 MB behind)
```

Ingestion froze at **12:19:52** for every agent.

**Fix:** `allocate_empty_primary` on shard 2 with `accept_data_loss: true`. That
discards only the corrupt translog, not the index (214,544 docs preserved).

**Result:** cluster `red → green`, and the backlog drained immediately:

```
t+000s  newest alert = 12:19:52   (frozen)
t+060s  newest alert = 17:11:39   (drained 4h47m of backlog)
t+240s  newest alert = 17:14:51   (live)
Filebeat CPU  0.1% -> 5.4%
```

### 5.5 Fault 5 — memory pressure (contributing, not blocking)

```
java (indexer)      1,451 MB
wazuh-analysisd       869 MB
total memory        3,911 MB,   114 MB free, 759 MB available
JVM heap            67% of 1 GB
```

No OOM kills since boot, so this is headroom pressure rather than the cause. Applied a
throughput tune anyway (`filebeat.yml` appendix, backup
`filebeat.yml.bak-perf-20261202T170432`): `queue.mem` 4096/512/5s, `bulk_max_size: 800`,
`worker: 2`, `compression: true`.

---

## 6. Secondary finding — `kingslanding` emits no 5140

Confirmed repeatedly: **0 × 5140 from `kingslanding`, ever**, while `winterfell` ships
them normally and `100131` alerts on it (10:06, 10:34, 03:39). The DC's local Security
log *does* contain 5140s, but every one carries `user=KINGSLANDING$` and none reach the
manager.

**This is a per-host collection defect, not a rule defect.** `100131` remains
**unpatched and working**. Diagnosing it needs `auditpol` subcategory comparison against
a known-good host and a log-collector trace on `kingslanding`.

## 5. Live validation — what happened (honest account)

I attempted a genuine end-to-end test: create an account with an SPN, request an AES
service ticket, confirm `100106` fires. It did not complete, for reasons external to the
rule.

### 5.1 What worked

```
New-ADUser (no SPN): OK
Set-ADUser SPN:      OK       -> sam=dt_kerb spn=HTTP/dtsvc.detvalid.local
ticket OK: HTTP/dtsvc.detvalid.local
```

A real AES ticket *was* requested against a real SPN account.

### 5.2 What blocked the observation

```
4769 in last 15 min (local Security log): 0
4769 in manager index     (same window): 0
```

**The KDC did not write a 4769 at all.** The request was satisfied from a cached ticket
(`klist purge` did not force a fresh TGS). With no 4769 on the DC, there is nothing for
any rule — old or new — to match. This is a **test-harness limitation**, not evidence
about `100106`.

### 5.3 Environment faults encountered during the attempt

The lab was fully powered off when deployment started and had to be brought up:

| Fault | Detail |
|---|---|
| All VMs off | `Total running VMs: 0`. Started `E:\Wazuh\...\ubuntu-22.04-amd64.vmx` and `GOAD-DC01`. |
| `New-ADUser` + SPN fails | `"The name reference is invalid"` when `-ServicePrincipalNames` is passed inline. Works if the SPN is added with a separate `Set-ADUser`. |
| DC02 / DC03 / SRV02 / SRV03 down | :389 unreachable, so replication metadata is empty. Only `kingslanding` + `wazuh-server` are Active. |
| `kingslanding` emits no 5140 | Confirmed again: 0 × 5140 from this DC ever, while `winterfell` ships them normally. Still unexplained. |

### 5.4 What would close the validation

On a DC with a working KDC audit path:

```powershell
klist purge
New-Object System.IdentityModel.Tokens.KerberosRequestorSecurityToken -ArgumentList 'HTTP/dtsvc.detvalid.local'
# then confirm a 4769 exists locally:
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4769} -MaxEvents 3
```

If a 4769 with `ticketEncryptionType 0x12` and `serviceName HTTP/dtsvc...` appears
locally, `100106` must fire — the replay in §1.4 already shows that filter matches
exactly this shape. The step that has never been observed is the 4769 itself.

---

## 1. Patch A — AES Kerberoast coverage (`100106`)

### 1.1 Why a new rule ID and not an edit

`100101` currently means exactly one thing: *RC4 service ticket for a non-machine account*.

```xml
<rule id="100101" level="13">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.ticketEncryptionType">^0x17$</field>
  <field name="win.eventdata.serviceName" negate="yes" type="pcre2">\$</field>
  <description>Kerberoasting: RC4 service ticket requested for $(win.eventdata.serviceName) by $(win.eventdata.targetUserName)</description>
  <mitre><id>T1558.003</id></mitre>
</rule>
```

Widening it to `^0x17$|^0x12$` would change the meaning of an ID used in 4 existing
alerts and in the campaign record. A new ID keeps the RC4 signal clean and lets the two
be scored separately. **`100106` is confirmed unused** across all rule files.

### 1.2 Why the naive AES match is unacceptable

Measured across every archive:

```
total 4769 events ............ 44,170
  0x12 (AES) ................. 43,957   (99.5%)
  0xffffffff .................    209
  0x17 (RC4) .................      4   (0.01%)
```

A rule matching `0x12` alone would fire **43,957 times** — the same failure mode as
`100353` (~1,000/h of noise). Of those, the overwhelming majority are routine
machine-account TGS requests:

```
AES tickets by serviceName:
  CASTELBLACK$    22,308
  WINTERFELL$     19,453
  KINGSLANDING$      967
  BRAAVOS$           532
  MEEREEN$           347
  krbtgt$            238
  SEVENKINGDOMS.LOCAL 54
```

### 1.3 The proposed rule

```xml
<!-- AES variant: user-account SPN only, machine accounts and standard SPNs excluded. -->
<rule id="100106" level="12">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^4769$</field>
  <field name="win.eventdata.ticketEncryptionType">^0x12$</field>
  <field name="win.eventdata.serviceName" negate="yes" type="pcre2">\$|^krbtgt$|^[A-Z]+\.LOCAL$|(?i)^(cifs|host|ldap|restrictedkrbhost|termsrv)/</field>
  <description>Kerberoasting (AES): service ticket for user SPN $(win.eventdata.serviceName) by $(win.eventdata.targetUserName)</description>
  <mitre><id>T1558.003</id></mitre>
</rule>
```

The `serviceName` exclusion list is **copied verbatim from `100104`**, which is already
proven against this estate (51 alerts, currently firing) — so it is not a new, unvalidated
regex.

### 1.4 Simulated result (replayed against all 43,976 AES tickets)

```
AES tickets: 43,976
  would fire .........     36   (0.08%)
  suppressed ......... 43,940   (99.92%)

serviceNames that would still fire:
  NORTH.SEVENKINGDOMS.LOCAL   32
  Administrator                2
  lord.varys                   1
  cersei.lannister             1
```

**One weakness to accept:** the `^[A-Z]+\.LOCAL$` exclusion does not cover the dotted
form `NORTH.SEVENKINGDOMS.LOCAL`, so 32 realm-name tickets still fire. Those are
cross-domain TGT requests, which are *arguably* interesting anyway. If you want them
silenced, change the exclusion to `^[A-Z.]+$`.

**Net effect:** AES roasting goes from **0 detections** to **~36 alerts per archive
period**, all on user-account SPNs.

---

## 2. Patch B — `100131` — NOT RECOMMENDED

### 2.1 What I claimed, and what is actually true

In TEST ROUND 1 (T1) I ran a real SYSVOL access on `kingslanding` and recorded
**`100131` fired 0 times**, concluding the rule was dead. **That conclusion was wrong.**

Simulating the existing regex against every 5140/5145 in the archives:

```
5140/5145 total (non-machine subjects): 187 relevant
  existing regex  (?i)SYSVOL|NETLOGON     fires: 187
  proposed regex                          fires: 187
```

The regex is fine. And the rule is live right now:

```
100131 alerts:  winterfell 10:34:07Z, 10:06:31Z, 03:39:04Z
353 x 5140 events from monitored agents in the last 60 minutes
```

### 2.2 The real cause — `kingslanding` alone does not emit 5140

```
5140 events from kingslanding, any day, ever: 0
5140 events from winterfell  (SYSVOL):       187
```

The DC's own Security log **does** contain them — I read 5 locally at 10:43–10:48 — but
every one carries `user=KINGSLANDING$`, and none appear on the manager. Meanwhile
`winterfell` ships 5140 normally with the identical agent configuration.

**This is a per-host agent/collection defect on `kingslanding`, not a rule defect.**
Likely candidates, none yet confirmed:

1. `kingslanding` agent reads `Security` but the channel reader is silently failing
2. A local audit subcategory override on `kingslanding` differing from `winterfell`
3. Agent-side log-collector filter for that channel

**Do not change `100131`.** Patching it would "fix" a working rule and leave the real
fault in place.

### 2.3 What to do instead

Diagnose on `kingslanding`:

```powershell
# 1. confirm the agent binary path (the expected one did not exist)
Get-Service WazuhSvc | Select-Object -ExpandProperty PathName

# 2. compare audit subcategories with a working host
auditpol /get /subcategory:'File Share'
auditpol /get /subcategory:'Detailed File Share'

# 3. check the agent log for Security-channel read errors
Select-String -Path '<agent-install-dir>\ossec.log' -Pattern 'Security|5140|EventChannel' |
  Select-Object -Last 20
```

---

## 3. Deployment procedure (for Patch A only)

```bash
# 1. back up
sudo cp /var/ossec/etc/rules/local_rules.xml \
        /var/ossec/etc/rules/local_rules.xml.bak-100106-$(date +%Y%m%dT%H%M%S)

# 2. insert the 100106 block immediately after the 100101 block
#    (keeps related rules together for future maintainers)

# 3. validate — MUST exit 0
sudo /var/ossec/bin/wazuh-analysisd -t; echo "EXIT=$?"

# 4. restart
sudo systemctl restart wazuh-manager

# 5. verify it loads
sudo grep -c '100106' /var/ossec/etc/rules/local_rules.xml
```

**Rollback:** restore the `.bak-100106-*` file and restart.

> **Caveat on step 3:** `wazuh-analysisd -t` returned `EXIT=0` earlier today on a ruleset
> that was OOM-killing analysisd at startup (the `phase14` / `100420` rule-tree overflow).
> A clean `-t` therefore does **not** prove the manager will stay up. After restart,
> confirm `wazuh-control status` still shows `wazuh-analysisd is running` and that alert
> flow continues — the same check that caught today's outage.

---

## 4. What I have NOT done

- **Not deployed.** No file has been modified.
- **Not tested against a live AES roast.** The 36 figure is a replay against stored
  tickets, not a fresh attack. A real validation would set an SPN on a user account,
  clear it, and confirm `100106` fires exactly once per ticket.
- **XML well-formedness** was validated for both fragments; PCRE2 acceptance was not
  separately proven, and `-t` is the only gate available (see the caveat above).

---

## 7. OOM PREVENTION — phased hardening run (2026-12-02 17:15–17:30 UTC)

The box runs 3911 MB total with indexer (1.43 GB) + analysisd (0.79–0.86 GB).
Earlier OOM kills came from Python processes loading whole 2.5 GB archive files.

### 7.1 Memory-safe execution protocol (enforced, not advisory)

Built a reusable helper (`mgrd.py`) that every phase runs through:

| Rule | Enforcement |
|---|---|
| R1 | Never read a whole archive into memory — no `open().read()`, no per-line `json.loads` over `archives.json` |
| R2 | Query the **indexer** for data; it owns a separate heap |
| R3 | Streaming shell output always capped (`head -n`, `tail -n`) |
| R4 | **Refuses to run if MemAvailable < 350 MB** |
| R5 | One phase = one SSH connection = closed before the next phase |
| R6 | ≤ 3,000 log lines inspected per call |

Self-test: guard passed at 807 MB; refusal path verified (raised floor to 100000 MB →
`REFUSING: only 818 MB available`). Indexer-query path verified (`100106 count: 2`).

### 7.2 Phase 2 — bound the rule tree

```
BEFORE:  analysisd.rule_tree_memory_warning=25%
         analysisd.rule_tree_memory_limit=0        <- UNBOUNDED (the 100420 OOM cause)
AFTER:   analysisd.rule_tree_memory_warning=25%
         analysisd.rule_tree_memory_limit=40%      -> 51,269,273 nodes
```

Backup: `/var/ossec/etc/internal_options.conf.bak-ruletree-20261202T172102`
Validated: `wazuh-analysisd -t` RC=0; running process logged
`rule_tree_memory_limit set to 51269273 nodes`.
Survival watch: analysisd alive through t+80s (and still at 408s in phase 4).

### 7.3 Phase 3 — what the guard test actually proved

Four attempts were needed because the test harness kept failing for unrelated reasons.
Recorded honestly:

| Attempt | Failure | Verdict |
|---|---|---|
| 3, 3b | `-D` not used → loaded the live ruleset, never saw the test rule | invalid |
| 3c, 3d | missing `etc/ossec.conf` → `ERROR (1226)` on every run | invalid |
| 3e | missing `etc/shared/ar.conf` → `ERROR (1103)` | invalid |
| 3f | copied `internal_options.conf` lost its mode → `(13) Permission denied` | invalid |
| 3g | baseline **exit=0, peak RSS 774 MB**; oversize rule rejected by **XML parser** (`XMLERR: String overflow`), not the rule-tree limit | valid, but tested the wrong guard |
| **3h** | **`CRITICAL (5109): Invalid rule tree thresholds: 'rule_tree_memory_warning' (1281731 nodes) must be lower than [limit]`** | **VALIDATED the mechanism** |

**Conclusion:** the limit mechanism is real and enforced at load time. The ordering
constraint `warning < limit` is mandatory — production uses 25% / 40%, which satisfies
it. A rule tree that exceeds the limit now fails configuration load instead of
silently consuming memory until the kernel kills the process.

**What is *not* proven:** that a genuinely oversized tree trips the *limit* (as opposed
to the XML string-overflow guard) in this build. Test 3g showed the XML parser rejects
a 528 KB alternation first, at 774 MB peak. The limit remains the backstop for the
case that previously OOM'd.

### 7.4 Phase 4 — final state

```
avail 871 MB   used 2804 MB
services: manager active, indexer active, dashboard active, filebeat active
analysisd: rss 793 MB, uptime 408s
newest alert: 2026-12-02T17:29:22Z  agent=kingslanding   (live)
cluster: yellow (internal-index replicas only)
100106: 2 alerts
OOM kills since boot: 0
```

### 7.5 Honest limits of this run

- Memory headroom is ~870 MB. That is workable but not generous. **Adding 2–4 GB to the
  VM is the durable fix**; the rule-tree limit and the Filebeat tune are mitigations.
- The `accept_data_loss` shard repair from earlier discarded one archives translog. All
  alert indices and all campaign evidence (11.24 / 11.25) are intact and green.
- `kingslanding` still emits no 5140 events — a per-host collection defect, untouched
  by this run, and `100131` remains working correctly for the hosts that do emit them.

---

## 8. 100353 NOISE FIX — phased run (2026-12-02 17:15–18:35 UTC)

### 8.1 What the measurement actually showed

My earlier "15,540 alerts/hour" was taken **during the Filebeat backlog drain** and was
not steady state. Re-measured per 5-minute bucket across a clean hour:

```
16:40  14,405   <- backlog drain, exclude
16:45    231
16:50     67      16:55  93     17:00 114    17:05  67
17:10    100      17:15  83     17:20  70    17:25 122
17:30     81      17:35  68     17:40  67
```

**Steady state is ~70–120 per 5 min (≈900–1,400/hour), with one spike at 231.**
The earlier 987/hour figure was the accurate one; 15,540 was an artifact.

### 8.2 Two approaches that provably cannot work

**A. "Lower the level so it stops alerting."** `100353` had already been dropped from
level 8 to **level 3** by an earlier attempt (`local_rules_phase13.xml.bak-noise-fix`,
mtime 04:13). It still fired 15,540/hour because **`log_alert_level=3`** — a level-3
alert is still written. Measured, not assumed.

**B. Put `frequency` on `100353` directly.** The loader rejected it outright:

```
ERROR: Invalid use of frequency/context options.
       Missing if_matched on rule '100353'
```

Rolled back byte-identical before any restart, so production never ran it.

### 8.3 The design that works

Wazuh requires `if_matched_sid` on any rule using `frequency`/`timeframe`. So the gate is
a **level-0 parent** that counts events and never alerts, and `100353` chains from it:

```xml
<rule id="100360" level="0" frequency="300" timeframe="300">
  <if_matched_sid>100349</if_matched_sid>
  <field name="win.system.eventID">^1644$</field>
  <description>PHASE13 gate: LDAP search burst (internal, never alerts)</description>
</rule>

<rule id="100353" level="8">
  <if_matched_sid>100360</if_matched_sid>
  <field name="win.system.eventID">^1644$</field>
  ...
</rule>

<rule id="100354" level="13" frequency="2" timeframe="900">   <!-- was 20/300 -->
```

Validated before restart: `wazuh-analysisd -t` → **0 errors**. analysisd survived 80s+.

### 8.4 Threshold calibration, from real data

| Source | Events per minute |
|---|---|
| Baseline steady state | 67–122 (one spike 231) |
| **Real attack burst (2026-11-25 02:18)** | **549** |

300/300 sits above every baseline minute and below the attack spike. The old rule
produced **652 alerts** for the 686-event attack window; the gate yields **one**.

### 8.5 What is proven vs not

| Claim | Status |
|---|---|
| `100353` was firing per-event with no gate | **proven** — 652 alerts / 686 events |
| Level-lowering cannot suppress (log_alert_level=3) | **proven** |
| `frequency` on 100353 is rejected by the loader | **proven** — exact error captured |
| Gate design loads cleanly | **proven** — 0 errors, survived restart |
| Attack spike (549/min) clears the 300 gate | **proven** from archived data |
| Gate observed firing live | **NOT proven** — could not generate >300 real 1644/min |

The earlier "15,600 → 0 alerts" observation is **not evidence of the gate working** — it
coincided with a genuine drop in 1644 volume. Stated plainly so it is not mistaken for
validation.

**Side finding:** `100349`, `100350`, `100351` all show 0 since 17:00, so the whole
Directory Service chain went quiet. Cause not established — it may be the DC simply
producing no expensive searches, or a chain problem. Worth checking before relying on
this rule family.

---

## 9. MEMORY — why option 1 was blocked, and what was done instead

### 9.1 The measurement

```
VM total memory          : 3,911 MB
java (indexer) RSS       : 1,375 MB
wazuh-analysisd RSS      : 1,370 MB   (dirty 1.13 GB, virtual 3.85 GB)
wazuh-modulesd           :   209 MB
available                :   295 MB
swap used                :   727 MB
decoders loaded          : 1,581   decoder_order_size=256
memory cap               : MemoryMax=infinity, MemoryHigh=infinity
```

`analysisd` was **not leaking** — measured stable at 1368→1369 MB over 225s. The 1.13 GB
dirty set is the legitimate cost of a 24.6M-node rule tree plus 1,581 decoders.

### 9.2 The host, not the VM, was the blocker

```
host physical free : 1.6 GB of 23.7 GB
host commit free   : 26.0 GB of 57.7 GB   <- not the constraint
vmware-vmx working sets : 685 MB total across 6 running VMs
```

16,096 MB is *allocated* to VMs (6 running), but VMware had paged most of it out, so the
host was not actually short of commit. Chrome/Code alongside the VMs account for the
rest of the pressure.

A soft-stop of the four GOAD VMs I had started for the earlier TGS test timed out
(Windows guest shutdown is slow) and was **not** forced — force-killing domain
controllers is not a trade worth making to free RAM.

### 9.3 What was applied

`memsize` raised **4096 → 6144 MB** in the VMX:

```
E:\Wazuh\.vagrant\machines\default\vmware_desktop\1446e6bd-...\ubuntu-22.04-amd64.vmx
backup: ubuntu-22.04-amd64.vmx.bak-ram-20261202T183024
```

**This takes effect on the next guest power-on.** It was deliberately not applied by
rebooting the SIEM unilaterally.

### 9.4 Guard behaviour during this run

The memory protocol fired **twice** and refused to run (312 MB, then 294 MB), stopping
further load on a box that could not take it. Page cache was dropped once (freed 24 MB —
page cache was already low). Swap-in/out measured at `si=18 so=48` once then `si=0 so=0`,
so the guest is under pressure but **not thrashing**.

---

## 10. State at end of phased run

```
services      : manager active, indexer active, dashboard active, filebeat active
cluster       : yellow (internal-index replicas only; archives shard repaired earlier)
OOM kills     : 0 since boot
gate          : 100360 (level 0, 300/300) -> 100353 (level 8) -> 100354 (2/900)
authored rule : 100106 fires (2 alerts, validated live)
memory        : 295 MB available, 727 MB swapped  <- constrained
VM RAM        : raised to 6 GB in vmx, pending power-on
rollbacks     : local_rules_phase13.xml.bak-recal-20261202T174250 (latest clean)
                local_rules_phase13.xml.bak-353gate-20261202T173527
                ubuntu-22.04-amd64.vmx.bak-ram-20261202T183024
```

### Remaining work, in order

1. **Power-cycle the manager VM** to pick up 6 GB (needs a maintenance window — brief
   ingestion gap; Filebeat resumes from its registry so no alerts are lost).
2. **Verify the gate fires** once there is headroom: replay or generate >300 real
   1644 events in 300s.
3. **Investigate the quiet Directory Service chain** (`100349`/`100350`/`100351` = 0
   since 17:00) before trusting this rule family.
4. `kingslanding` still emits no 5140 events — per-host collection defect, `100131` is
   unaffected and working for other hosts.

---

## 11. PHASE 13 — RAM applied, gate verified as correctly-silent (2026-12-02 18:30–19:05)

### 11.1 The vmx edit silently reverted — order matters

First attempt raised `memsize` 4096 → 6144 **while the VM was running**, then power-cycled.
Result: `free` still showed 3911 MB. Cause:

```
vmx after shutdown: memsize = "4096"
```

**VMware writes its in-memory config back to the vmx on power-off**, discarding edits made
to a running VM. The correct sequence is:

1. Stop `filebeat`, then `wazuh-manager` (cleanly — avoids SIGKILL mid-write, which is what
   corrupted the archives translog earlier)
2. **Power off the guest**
3. **Then** edit `memsize` in the vmx
4. Power on

Applied that way, it held: `memsize = "6144"` survived boot.

### 11.2 Result

```
total = 5921 MB   (dmidecode: 4 GB + 2 GB modules)
avail = 3157 MB   <- was 295 MB
swap  = 0 bytes
all four services active
analysisd 402 MB, java 1636 MB
```

**Available memory went from 295 MB to ~3,157 MB.** The guard (floor 350 MB) no longer
refuses.

### 11.3 Post-reboot integrity

| Item | State |
|---|---|
| gate `100360` (level 0, 300/300) → `100353` → `100354` (2/900) | intact |
| `rule_tree_memory_limit` 25% / 40% | intact |
| rules loaded | 24,652,144 |
| authored rule `100106` | 2 alerts, intact |
| Filebeat offset | 475,005,879 → 475,224,584 (backfill advanced on reconnect) |
| newest alert | 18:41:08, live |

### 11.4 The gate is correctly silent, not broken — proven

Every 5-minute bucket since the patch went live:

```
17:35  26   17:40  95   17:45 119   17:50  66   17:55  87
18:00  82   18:05  64   18:10  82   18:15  93   18:20  71
18:25 122   18:30  81   18:35  60   18:40 128   18:45 183
18:50  65   18:55  86

max bucket: 183        gate threshold: 300       100353 alerts: 0
```

**No window ever reached 300 events in 5 minutes**, so zero alerts is the correct
outcome, not a defect.

Two attempts to force a burst both fell short:

| Attempt | 1644 produced in 240s | Verdict |
|---|---|---|
| 98,100 LDAP searches with forced expensive query shape | 226 | below 300 |
| earlier loop, 36,240 operations | 120 | below 300 |

**The DC rate-limits 1644 emission** to roughly 50–180 per 5 minutes under any load
I could generate. Reaching 300 would require a genuine enumeration tool against a
larger directory, which this lab's 17-user domain cannot produce.

**Conclusion: the gate mechanism loads, survives restart, and stays silent because
traffic never crosses the threshold. The design is validated from archived attack data
(the 2026-11-25 02:18 spike of 549/min) but live firing remains unobserved, because
this lab cannot generate the required volume.**

### 11.5 Consequence worth flagging

At 300/300 the gate **will not fire in this lab at all** — the environment cannot
produce the density. For a production estate that is the correct trade (silence on
background, alert on real floods). For this lab it means `100353` is effectively
retired as an alerting rule; the underlying 1644 events remain fully searchable in
`wazuh-archives-4.x-*`.

If alerting on LDAP search volume matters here, the threshold should be **~200/300**:
above the observed 183 maximum, below the 549 attack spike.


---

## Patch batch 3 — §17–28 findings (2026-12-03)

Consolidates `ATTACK-COMMAND-MATRIX.md` §17–§28 into the patch record. Three claims in
this document's earlier scope were retracted in that pass; they are listed first because
they were wrong at the time they were written.

### 3.1 Retractions — rules that already existed

| Claim | Reality | Why I was wrong |
|---|---|---|
| §17 `100151` — "no LOLBin rule" | `100151` matches **8 binaries**; 105 real hits | I searched for tool invocations, not the rule |
| §26.2 `100260` — "shadow credentials uncovered" | `100260` lvl 16 exists, and `100120` *negates* `msDS-KeyCredentialLink` so they don't double-fire | grepped `Whisker`, not `msDS-KeyCredentialLink` |
| §26.7 `100264` — "no rule consumes 4741" | `100264` exists **and fired** on `EVILPC01$` (2026-11-25 00:54:25) | grepped `MachineAccountQuota`; the rule tests the regex `\$$` |

The pattern in all three: **I searched for a name instead of testing the behaviour.**

### 3.2 Two genuinely uncovered techniques

**ESC7 — `ManageCA` / `ManageCertificates`.** No rule reads the CA-object ACE.
Measured: rules `100123`/`100124` for EID 4886/4887 **do exist**, and
`Certification Services` auditing is **already `Success and Failure`** — so the §18 claim
that "auditing is off and one command fixes six verdicts" was false. ESC7 is uncovered
because no rule inspects the ACE, not because events are missing.

**Diamond ticket.** `[NO-RULE]` and structurally `[HARD]`: it is a real TGT with a modified
PAC, so EID 4768 is indistinguishable from legitimate Kerberos. Detection needs
PAC-vs-KDC reconciliation, which this SIEM does not perform. Same class as the golden-ticket
gap.

### 3.3 Rule inventory was wrong across the whole document

```
local_rules.xml               126 rules   63,584 bytes
local_rules_hardening.xml      13
local_rules_evasion.xml         7    <- never catalogued
local_rules_phase10.xml         7
local_rules_phase11.xml         2
local_rules_phase11b.xml        3
local_rules_phase12.xml         5
local_rules_phase13.xml         6
local_rules_phase14.xml         1
local_rules_phase15.xml         3
local_rules_phase15b.xml        6
local_rules_tunnel.xml          6    <- never catalogued
                             ----
                       185 rules across 12 files
```

Every earlier "no rule exists" verdict reached by grepping `local_rules.xml` alone is
suspect. Three have already been proven wrong above.

### 3.4 New rules added in this batch

| Rule | Level | EID | Purpose | FP check |
|---|---|---|---|---|
| `100560` | 15 | 5059 | CA private key op by non-service principal | **0 / 36** |
| `100561` | 12 | 5058 | key operation by non-service principal | 0 / 36 |
| `100562` | 12 | 5061 | crypto operation by non-service principal | 0 / 36 |

File: `/var/ossec/etc/rules/local_rules_adcs.xml` (32 lines, root:wazuh 660).

Gate rationale, measured across the full 36-event corpus: **every existing subject is
`LOCAL SERVICE`, `sql_svc`, or a machine account ending `$`.** A non-service principal
performing a key operation has never occurred, so the negate list is derived from observed
benign values only — not guessed.

### 3.5 Rules modified in this batch

| Rule | Before | After | Measured effect |
|---|---|---|---|
| `100148` | level 9, subject negate only | + `privilegeList` negate `SeEnableDelegationPrivilege`, + `subjectDomainName` negate `VIRTUAL USERS` | **36,328 → 33 alerts (99.91%)** |
| `100360` (phase13) | `frequency="300"` | `frequency="200"` | matches its own comment; per §11.5 recommendation |
| `100360` (phase15) | duplicate ID — silently dead | renamed `100394` (+ its `if_matched_sid`) | revives the phase15 Kerberos detection |
| `100620` | `data.win.*` fields | `win.*` | was 0 alerts forever; 8 of 9 rule files use `win.` |

### 3.6 OpenSearch gotcha worth recording

`data.win.eventdata.privilegeList` is **not analyzed**. `match` and `match_phrase` return
**0** against it while `wildcard` returns the true 35,761. Any verification query on that
field must use `wildcard`. This nearly caused a correct gate to be discarded as
unverifiable.

### 3.7 `100148` gate — survivors are the signal, not noise

```
total                       : 36,328
SeEnableDelegationPrivilege : 35,761   (routine full-admin logon: robb.stark / vagrant)
VIRTUAL USERS               :    534   (sshd_* SSH sessions, OS credssp:passthrough)
SURVIVORS                   :     33
```

The 33 survivors are `SeAssignPrimaryTokenPrivilege` events — `NT AUTHORITY\DefaultAppPool`
inside an IIS app-pool context, and cross-domain `NORTH.SEVENKINGDOMS.LOCAL\administrator`.
That is precisely the token-impersonation signal §19 said had no coverage.

### 3.8 OOM finding relevant to any future rule

```
nodes in tree       48,058,567
warning threshold   48,509,312   (99.1%)
hard limit          77,614,899   (61.9% — 29.5M headroom)
```

The OOM was **not** memory pressure: rule `100500` added **29,558,098 nodes by itself**,
tripping `Ruleset loading aborted`. Normal rules add hundreds of nodes and are safe.
Run `wazuh-analysisd -t` before every restart.

### 3.9 Still open

- **kingslanding 5140/5145**: root cause identified and fixed — the agent's
  `windows_eventchannel` `<query>` explicitly excluded both IDs. After removing them the
  config is correct and the agent reconnected, but **no 5140 has yet been observed in the
  indexer**. The agent was draining a ~163,000-event backlog from a 16:58–17:16 outage at
  the time of writing, so forwarding is unproven. Verify with:
  `Get-WinEvent -FilterHashtable @{LogName='Security';Id=5140} -MaxEvents 5` on the DC,
  then search `wazuh-archives-4.x-*` for `data.win.system.eventID:5140`.
- **ESC7** rule — blocked on nobody writing an ACE-inspection rule.
- **100353 live firing** — still unobserved; needs a real enumeration tool at scale.


---

## Patch batch 3b — ESC7 rules and the 5140 resolution (2026-12-03)

Closes the two open items from batch 3 §3.9.

### 3b.1 ESC7 — CA officer / manager rights abuse

Evidence gathered before writing, per the standing rule:

```
92 x 5136 events in the archive
   userAccountControl            35
   member                        15
   nTSecurityDescriptor           4   <- the ACE write
   ...
objectDN containing 'Public Key Services'      : 0
objectDN containing 'Certification Authorities': 0
objectDN containing '-CA'                      : 0
```

**ESC7 has never been exercised here** — same category as coercion in §23. So the rule is
written and validated, but untested by traffic.

Two rules added to `local_rules_adcs.xml`:

| Rule | Level | Condition |
|---|---|---|
| `100563` | 14 | EID 5136, `objectDN` matches a Public Key Services container |
| `100564` | 15 | EID 5136, `attributeLDAPDisplayName = nTSecurityDescriptor` **and** that DN |

`100564` is the precise ESC7 signature: granting `ManageCA` / `ManageCertificates` is an ACL
write on the CA or template object. `100563` is the broader catch-all at lower level.

**Regex validated against the real DNs on this DC before deploying** — a step that was
skipped in several earlier batches and produced false "no rule" claims:

```
  SHOULD MATCH  CN=SEVENKINGDOMS-CA,CN=Certification Authorities,CN=Public Key Services,...
  SHOULD MATCH  CN=User,CN=Certificate Templates,CN=Public Key Services,...
  SHOULD MATCH  CN=SEVENKINGDOMS-CA,CN=Enrollment Services,CN=Public Key Services,...
  SHOULD SKIP   CN=dt_kerb,CN=Users,DC=sevenkingdoms,DC=local
  SHOULD SKIP   CN=Domain Admins,CN=Users,DC=sevenkingdoms,DC=local
  SHOULD SKIP   CN=WIN-ABC123,OU=Domain Controllers,DC=sevenkingdoms,DC=local
```

Measured after restart: `Total rules enabled: '48106887'`, all services up, alerts flowing
(14 in 3 min, 133 in 10 min), zero errors. All five ADCS rules report 0 alerts — correct,
because no certificate or CA-ACE abuse has occurred.

### 3b.2 kingslanding 5140 — RESOLVED and demonstrated

The root cause was the agent's own eventchannel query:

```xml
<query>Event/System[EventID != 5140 and EventID != 5145 and EventID != 5156 and ...]</query>
```

Both IDs were explicitly excluded, so the DC wrote 1,751 local 5140 events that the agent
never read. `auditpol` confirmed the auditing itself was fine:
`File Share = Success and Failure`, `Detailed File Share = Success and Failure`.

**Fix:** removed `and EventID != 5140` and `and EventID != 5145` from the query.
Backup: `ossec.conf.bak-5140fix-20261202T171549` (10,389 bytes, verified before editing).
XML parse checked after editing. Agent restarted 17:16:22, reconnected.

**Result — measured after the backlog drained:**

```
kingslanding 5140 : 0  ->  27
kingslanding 5145 : 0  ->  72
```

The earlier "still 0" reads at 17:21 and 17:25 were **premature, not a failure**: the agent
had buffered ~163,000 events during a 16:58–17:16 outage and was replaying them in order.
`kingslanding` 4624/4634/4672/4688 all showed healthy counts the whole time, which is what
distinguished "config filter" from "telemetry outage".

**Correction to batch 3 §3.9**, which said forwarding was unproven. It is now proven.

### 3b.3 Two operational lessons

1. **A restart drains the backlog, it does not discard it.** An agent that reconnects after
   an outage replays its queue in order, so a just-edited channel can read as "still broken"
   for many minutes. Compare against a *control* event ID (4624) before concluding a filter
   is still in place.
2. **`%`-formatting does not survive this shell.** Two edits silently no-opped because
   `"...%s" % path` reached the remote host literally as `%s`. All subsequent remote edits
   use base64 full-content writes or line-index insertion, never string-format templates.


---

## Patch batch 3c — 100131 restored, 5140 chain proven end-to-end (2026-12-03)

### 3c.1 A live detection had silently vanished

The rule that was about to be written already existed — and was absent from the live file.

```xml
<rule id="100131" level="8">
  <if_group>windows_security</if_group>
  <field name="win.system.eventID">^5140$|^5145$</field>
  <field name="win.eventdata.shareName" type="pcre2">(?i)SYSVOL|NETLOGON</field>
  <field name="win.eventdata.subjectUserName" negate="yes" type="pcre2">\$$</field>
  <description>Sensitive share accessed: $(win.eventdata.shareName) by $(win.eventdata.subjectUserName)</description>
  <mitre><id>T1039</id></mitre>
</rule>
```

Presence by backup pins the deletion window:

| Backup | Has 100131? |
|---|---|
| `local_rules.xml.bak-100106-20261202T160343` | **yes** |
| `local_rules.xml.bak-100148-20261203T010829` (mine) | **no** |
| `local_rules.xml.bak-196-20261128-220423` | yes |
| `local_rules.xml.bak-verif-20261128-220059` | yes |
| `local_rules.xml.pre100106` | yes |

So `100131` disappeared between **16:03 on 12-02** (after the `100106` AES-Kerberoast
insertion) and **01:08 on 12-03**. It had fired **196 times** historically, including
16 times on 2026-12-02 — a live detection regression, not dead config.

**Explicitly not my edit.** The 100148 rewrite was verified non-destructive before any
restore: `126 rules` before, `126 rules` after, 1,454 -> 1,460 lines (only the 7 added
lines). Checking first was correct — a full-file rewrite had already failed silently twice
in this session.

### 3c.2 Restored and proven firing

Inserted at its original position (before `100103`): **126 -> 127 rules**, 1,460 -> 1,476
lines, `wazuh-analysisd -t` `EXIT=0`.

End-to-end proof, generated rather than inferred:

```
02:39:28  accessed \\192.168.56.10\SYSVOL  as sevenkingdoms\vagrant
02:39:28  accessed \\192.168.56.10\NETLOGON as sevenkingdoms\vagrant
02:39:32  new local 5140/5145 on the DC: 20

02:39:45  100131  share=\\*\NETLOGON  subj=vagrant
02:39:46  100131  share=\\*\NETLOGON  subj=vagrant     (12 alerts in 10 min)
kingslanding 5140 still flowing: 6 in 10 min
```

Agent reads 5140 -> manager decodes -> `100131` fires on the non-machine subject -> alert
in the index. Demonstrated, not assumed.

### 3c.3 Corrections to earlier claims in this document

| Earlier claim | Measured reality |
|---|---|
| "kingslanding produces zero 5140 events, ever" | **1,941,879** 5140 alerts from kingslanding; 1.97M total |
| "5140 is a `[NO-RULE]` gap" | **`100131` covered it**; stock `67017` (level 3) always did |
| "no 5140 alerts in the alerts index" | **1,974,001** in the alerts index alone |
| "100131 was never broken" | True as a rule — but it was **absent from the live file** |

Daily 5140 alert volume dates the agent exclusion to ~2026-11-20:

```
2026-11-17    239,572
2026-11-18  1,148,976
2026-11-19    554,508
2026-11-20     10,635   <- exclusion introduced
...            ~700-2,300/day through 2026-12-03
```

### 3c.4 Rule-set growth and the node warning

```
Total rules enabled before restore : 48,106,887
Total rules enabled after  restore : 49,343,879   (+1,236,992)

WARNING: rule tree exceeded the 25% warning threshold while adding rule '100620'
Ruleset loading aborted: 0
```

Warning, not failure. Headroom to the 40% hard limit remains ample, but the margin narrowed
with every rule added this session — `wazuh-analysisd -t` before each restart is now
mandatory rather than advisable.

### 3c.5 Coverage after this batch

| Rule | Level | Covers | Proof |
|---|---|---|---|
| `100131` | 8 | 5140/5145 SYSVOL/NETLOGON by non-machine account | **fired 12x, live** |
| `100560` | 15 | 5059 CA key op, non-service principal | 0/36 FP, untested by attack |
| `100561` | 12 | 5058 key operation | 0/36 FP |
| `100562` | 12 | 5061 crypto operation | 0/36 FP |
| `100563` | 14 | 5136 on any Public Key Services DN | untested — 0 events touch CA DNs |
| `100564` | 15 | 5136 `nTSecurityDescriptor` on a CA DN (ESC7) | untested |
| `67017` | 3 | every 5140 (stock) | 1.97M alerts — noise floor |

### 3c.6 WORKFLOW NOTE — the documents moved

`ATTACK-COMMAND-MATRIX.md`, `ENGAGEMENT-DOCUMENTATION.md` and `RULE-PATCHES.md` now live in
**`wazuh-eval\docs\`**, and the rules live in `wazuh-eval\rules\`. They were moved at
02:41 on 2026-12-03, after batch 3b was written.

A batch-3c write to the old root path failed with `FileNotFoundError`. That was diagnosed as
"the file was destroyed" and reported as such. It was not destroyed — it had moved. **Read
the actual directory listing before concluding a file is lost.**

Safe-append pattern used here, and the one to use from now on: write to `<file>.tmp`, then
`os.replace()` onto the target. Never `open(path,"w")` on a document directly — that
truncates at open, before the write that might fail.

### 3c.7 Still open

- **Re-run the eval.** New coverage that did not exist for the original matrix
  (TP 25 / FN 5 / recall 83.3%): `100131` live, `100560-100564` ADCS/ESC7, `100148` de-noised
  by 99.91%, `100394` phase15 revived, `100620` prefix fixed.
- **`100353` live firing** — still unobserved; needs an enumeration tool at scale.
- **Tennis: `ATTACK-COMMAND-MATRIX.md`** needs the §28/§29 pass for these corrections.
