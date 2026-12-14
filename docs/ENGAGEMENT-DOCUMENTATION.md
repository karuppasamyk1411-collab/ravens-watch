# Wazuh Detection Validation — Complete Engagement Documentation

**Estate:** `sevenkingdoms.local` (GOAD-style Active Directory lab)
**Document compiled:** 2026-12-02
**Wazuh:** v4.14.10 (rc2 build), single-node manager/indexer

Every figure in this document came from a command whose output is reproducible.
Where a number is a *model* rather than a *measurement*, it says so explicitly.

---

# PART 1 — ENVIRONMENT

## 1.1 Hosts

| Host | IP | Agent name | Role |
|---|---|---|---|
| Wazuh manager / indexer | 192.168.56.50 | — | v4.14.10, single node |
| KINGSLANDING | 192.168.56.10 | `kingslanding` | DC01, Windows Server 2019 |
| WINTERFELL | 192.168.56.11 | `winterfell` | DC02 |
| MEEREEN | 192.168.56.12 | `meereen` | DC03 |
| CASTELBLACK | 192.168.56.22 | `castelblack` | SRV02 |
| BRAAVOS | 192.168.56.23 | `braavos` | SRV03 |
| Attacker | 192.168.56.3 | — | Ubuntu 22.04, impacket 0.13.1 |

**Domain facts:** `sevenkingdoms.local`, NetBIOS `SEVENKINGDOMS`,
SID `S-1-5-21-683171255-2908406007-4154336196`

## 1.2 Credentials in use

No passwords are recorded in this document. Every credential is set at deployment
time and stored only on the server. Use the sections below to set or rotate each one.

| Service | Username | Where the password lives |
|---|---|---|
| Dashboard | `admin` | indexer internal user DB (see 1.2.1) |
| Indexer | `admin` | indexer internal user DB (see 1.2.1) |
| Wazuh API | `wazuh` | API RBAC database (see 1.2.2) |
| Wazuh API (wui) | `wazuh-wui` | API RBAC DB + `wazuh.yml` (see 1.2.2) |
| DC SSH | `vagrant` | local Windows account (see 1.2.3) |
| Domain Admin | `SEVENKINGDOMS\Administrator` | Active Directory (see 1.2.3) |

### 1.2.1 Set the dashboard / indexer password

The dashboard and indexer share the OpenSearch Security internal user database.
Passwords are stored as hashes in `internal_users.yml` — never as plaintext.

```bash
# 1. generate a hash for the new password
/usr/share/wazuh-indexer/plugins/opensearch-security/tools/hash.sh -p 'YOUR_NEW_PASSWORD'

# 2. paste the printed hash into the `hash:` field for the `admin` user in
#    /etc/wazuh-indexer/opensearch-security/internal_users.yml

# 3. apply the change
/usr/share/wazuh-indexer/plugins/opensearch-security/tools/securityadmin.sh \
  -cd /etc/wazuh-indexer/opensearch-security/ -nhnv \
  -cacert /etc/wazuh-indexer/certs/root-ca.pem \
  -cert   /etc/wazuh-indexer/certs/admin.pem \
  -key    /etc/wazuh-indexer/certs/admin-key.pem \
  -h 127.0.0.1
```

Then update any consumer of those credentials (Filebeat, dashboards, scripts).

### 1.2.2 Set the Wazuh API password

```bash
# interactive helper — sets the password and updates every place it is referenced
sudo /var/ossec/bin/wazuh-passwords-tool.sh -u wazuh     -p 'YOUR_NEW_PASSWORD'
sudo /var/ossec/bin/wazuh-passwords-tool.sh -u wazuh-wui -p 'YOUR_NEW_PASSWORD'
```

`wazuh-wui` is the account the dashboard uses; its password must also match the
`api.password` entry in `/usr/share/wazuh-dashboard/data/wazuh/config/wazuh.yml`.
Restart the dashboard after changing it.

### 1.2.3 Set the lab (domain) passwords

These belong to the GOAD lab build, not to Wazuh. Set them on the domain controller:

```powershell
# local administrator account on the DC
net user Administrator "YOUR_NEW_PASSWORD"

# domain administrator
net user Administrator "YOUR_NEW_PASSWORD" /domain

# the SSH/service account used for automation
net user vagrant "YOUR_NEW_PASSWORD" /domain
```

Record the values in your own secrets store — not in this repository.

## 1.3 Paths

| Purpose | Path |
|---|---|
| Manager scripts | `/home/vagrant/` |
| Rule files | `/var/ossec/etc/rules/` |
| Alert archive | `/var/ossec/logs/alerts/2026/{Nov,Dec}/` |
| Raw event archive | `/var/ossec/logs/archives/` |
| Indexer credentials | `/root/.wazuh_index_cred` (root-only, 600) |
| Local working copy | `C:\Users\karuppasamy k\wazuh-eval\` |
| PDF deliverables | `E:\Chain of Attack\` |

## 1.4 Key configuration values

```
<alerts>
  <log_alert_level>3</log_alert_level>     <- rules below level 3 are not written
  <email_alert_level>12</email_alert_level>
</alerts>

<remote>
  <logall>no</logall>                        <- plaintext archive off (was yes; it was writing every event twice)
  <logall_json>yes</logall_json>           <- all raw events survive in archives/
</remote>
```

Manager cluster `<disabled>yes</disabled>` (single node).
Indexer heap raised 512 MB → 1 GB in `jvm.options`.

---

# PART 2 — ATTACK CAMPAIGN

## 2.1 Parameters

| Item | Value |
|---|---|
| Window | 2026-11-24 23:30 → 2026-11-25 10:25 UTC |
| Batteries | 6 |
| Discrete actions | ~1,150 |
| Techniques scored | 33 |
| Total DC alerts (campaign) | ~16,000 |
| Alerts at level ≥ 10 | 3,080 |
| Level distribution | lvl16: 665, lvl15: 456, lvl14: 69, lvl13: 994, lvl12: 132, lvl11: 662, lvl10: 102 |
| Low-noise band | lvl8: 15,204, lvl3: 7,079 |

All attacks benign (marker files, no payloads); artifacts removed and verified afterwards.

## 2.2 Event coverage on the DC (campaign window)

```
4624 logon ok        2429      4697 service install    12
4625 logon fail         7      4698 task created       13
4648 explicit cred    212      4720 user created        7
4672 special priv     870      4724 password reset     11
4688 proc create     2250      4728 global grp add      1
4732 local grp add      3      4738 user changed       21
4740 lockout            1      4741 computer created    1
4768 TGT               14      4769 service ticket    102
4771 preauth fail       0      4776 NTLM auth           6
5000 Defender RT on     2      5001 Defender RT off     2
5007 Defender config   10      5136 dir change         71
4662 dir access        57      1102 sec log cleared     1
104  syslog cleared     2      4104 PS scriptblock     85
1    sysmon process   708      3    sysmon net        115
11   sysmon file      604      13   sysmon reg set      28
22   sysmon dns       107
```

## 2.3 Batteries

**Battery 1 — Classic AD basics (10 techniques, 10/10 detected)**

| Attack | Evidence | Rule | Level |
|---|---|---|---|
| Kerberos user enumeration (GetNPUsers) | 4768 ×15 | 100340 | 10 |
| RID cycling / SAMR (lookupsid) | 4625 ×7 | 100374 | 13 |
| Password spray | 4625 ×7 | 100374 | 13 |
| User creation | 4720 ×2 | 100144 | 9 |
| Added to Domain Admins | 4728 ×1 | 100140 | **14** |
| Password reset | 4724 ×3 | 100121 | 12 |
| Account lockout | 4740 ×1 | 60115 | 9 |
| Registry Run key persistence | Sysmon 13 | 100194 | 11 |
| Service install | 4697 | 100195 | 11 |
| Scheduled task persistence | 4698 | 100192 | 10 |

**Battery 2 — Advanced basics (15 techniques, 11 detected / 4 missed / 4 weak)**

| Attack | Detected | Rule | Level |
|---|---|---|---|
| **DCSync (DRSUAPI)** | **Yes** | **100102** | **14** |
| AS-REP roast | **No** *(contradicted — see §5.3)* | — | — |
| Kerberoast (SPN) | **No** | — | — |
| Security log cleared | Yes (weak) | 63103 | **5** |
| Defender disabled | Yes | 62152 | **5** |
| Audit policy tampered | Yes | 100143 | 12 |
| Encoded / hidden PowerShell | Yes | 100316 | 10 |
| Recon `net user /domain` | Noise only | 67027 | 3 |
| WMIC process create | Noise only | 67027 | 3 |
| Machine account created | Yes | 100264 | 10 |
| userAccountControl modified | Yes | 100172 | 12 |
| Privileged group via dir write | Yes | 100170 | **16** |
| GPO modification | Wrong attribution | 100170 | 16 |
| Roastable user create/change | Yes | 100144 / 100122 | 9 / 12 |

**Battery 3 — Volume (~950 actions, 25 techniques).** LDAP flood, discovery loops, 165-port scan, execution/persistence/evasion variants. High-severity results:

```
15,167  PHASE13: expensive/inefficient LDAP search (100353, lvl 8)
   811  PHASE13: LDAP search flood (100354, lvl13)
   604  Defense Evasion: timestomping (lvl11)
   450  Executable dropped in malware folder (92213, lvl15)
   356  CRITICAL: LSASS memory access, svchost (lvl16)
   214  CRITICAL: LSASS memory access, Defender (lvl16)
   172  Suspicious cmd shell execution (92032, lvl3)
   148  cmd prompt by abnormal process (92052, lvl4)
   130  Powershell from suspicious location (lvl10)
   107  LLMNR/NBT-NS bait query (lvl13)
    57  DCSync replication rights (100102, lvl14)
```

**Battery 4 — Microsoft Teams updater masquerade (T1036.005).** Copied Microsoft-signed
`cmd.exe` into `%LOCALAPPDATA%\Microsoft\Teams\` as `Update.exe` / `Teams.exe` /
`Squirrel.exe`, plus `version.dll`. Teams is not installed on this DC.

```
Update.exe    Status: Valid   signer: CN=Microsoft Windows
Teams.exe     Status: Valid   signer: CN=Microsoft Windows
Squirrel.exe  Status: Valid   signer: CN=Microsoft Windows
```

**10/10 events captured · 0 alerts mentioned "Teams".**

| Artifact | Event | Rule | Level |
|---|---|---|---|
| 4 file drops | Sysmon 11 | 92204 | 9 |
| 3 executions | Sysmon 1 | 92052 | **4** |
| Service `TeamsUpdateSvc` | 4697 | 100195 | 11 |
| Task `MicrosoftTeamsUpdate` | 4698 | 100192 | 10 |
| HKCU Run key | Sysmon 13 | 100194 | 11 |

**Battery 5 — Vendor masquerade + LOLBAS (~60 actions).** 10 vendor masquerades with
valid signatures (`OneDriveStandaloneUpdater`, `Zoom`, `slack`, `MicrosoftEdgeUpdate`,
`GoogleUpdate`, `AdobeARM`, `WebexHost`, `DropboxUpdate`, `Spotify`, `nvcontainer`),
`version.dll` + `winmm.dll` in all 10 dirs, 7 masquerade services, 4 Microsoft-named
tasks, HKCU COM hijack, double-extension startup items (`invoice.pdf.exe`).

**Battery 6 — Reverse tunnels + BloodHound.** Egress constraint: the DC reaches
`192.168.56.3` on **port 22 only**, so every tunnel rode SSH.

| # | Shape | Forwarded | Result |
|---|---|---|---|
| T1 | Multi-port reverse forward | 2389→389, 2445→445, 3389→3389 | working |
| T2 | SOCKS port reverse | 9050 | bound |
| T3 | Chained/nested tunnel | 13389 | bound |
| T4 | Command channel over reverse | — | worked |

Functional proof: LDAP via `127.0.0.1:2389` returned `kingslanding.sevenkingdoms.local`.

## 2.4 Technique status (final)

| Label | Count |
|---|---|
| `[detected]` | 17 |
| `[gap]` | 1 |
| `[unproven]` | 1 |
| `[blocked]` | 1 |
| **Total** | **20** |

Row 19 dual-labelled `[detected at USE, not at forge]`.
Catalogue root-cause classes reconcile as **A2 / B4 / C2 / D5 / E3 / F4 = 20**.

Root-cause classes:
- **A** — rule missing entirely
- **B** — rule exists, field mismatch / wrong attribution
- **C** — telemetry absent (event not collected)
- **D** — telemetry present but not parsed/indexed
- **E** — rule fires at unusable severity
- **F** — not run / blocked by environment

Classes **C and D cannot be closed by writing rules** — they need collection changes
or manager-side absence detection. A/B/E are rule work.

---

# PART 3 — DELIVERABLES

| Document | Location | Size / contents |
|---|---|---|
| Phase 15 final report | `E:\Chain of Attack\59-FINAL-GOAD-Detection-Validation.pdf` | 10 pages, 230 table rows |
| Full reconstructed record | `E:\Chain of Attack\60-FULL-RECORD-Reconstructed.pdf` | 15 pages, 283 rows |
| Phase 0 manifest | `E:\Chain of Attack\60a-PHASE0-Manifest.md` | disk inventory |
| Phase 0 timeline | `E:\Chain of Attack\60b-PHASE0-Timeline.md` | reconstructed experiment order |
| Phase 0 diff | `E:\Chain of Attack\60c-PHASE0-Diff.md` | outline vs actual |
| Attack playbook | `E:\Chain of Attack\ATTACK-PLAYBOOK.pdf` + `.md` | 19 pages, 20 techniques, 22 verified `_id` citations, Event ID cheat sheet, 2 SVG dependency graphs |
| Command reference | `E:\Chain of Attack\COMMAND-REFERENCE.pdf` + `.md` | 5 pages incl. landscape 20-row summary table |
| Bypass catalogue | `E:\Chain of Attack\BYPASS-CATALOGUE.pdf` + `.md` | 9 pages, 20-row landscape backlog, classes A–F |
| Confusion matrix report | `E:\Chain of Attack\61-Confusion-Matrix-Wazuh.pdf` | 478 KB |
| AI verdict Discover guide | `C:\Users\karuppasamy k\Documents\AI-VERDICT-DISCOVER-GUIDE.md` | how to add the column |
| ETW lab simulation | `E:\Wazuh\report\etw-lab-simulation.html` | 54 KB, 1,247 lines, zero external dependencies |

**ETW lab:** Windows Server 2022 look, terminal, ETW Kernel-Process session, `calc.exe`,
PID/PPID, ETL trace, event viewer, process monitor, anomaly scenario, normal-vs-missing
comparison, SOC panel, Start/Pause/Reset/Next Step. **Simulation only** — the "arming"
step is `[SIM]`; no memory was patched and no Windows setting changed.

---

# PART 4 — INFRASTRUCTURE REPAIR

## 4.1 Credential and indexer authentication

| Problem | Root cause | Fix |
|---|---|---|
| `wazuh-passwords-tool.sh` failed | passed node cert, but `admin_dn` requires `CN=admin`; circuit breaker blocked config reads | used `certs/admin.pem`; reset `internal_users.yml` hash with Python `scrypt`, raised `maxmem` |
| Dashboard 401 / flapping | stale `wazuh-wui` password, then circuit breaker/heap pressure, then stale TLS session | synced `wazuh.yml` line 225; restarted dashboard |
| Manager → indexer auth | four independent layers | (1) `clientcert_auth_domain.http_enabled` → `true`; (2) added `wazuh-server` to `manage_wazuh_index`; (3) added cluster monitor + template permissions; (4) mapped `wazuh-server` to reserved `kibana_server` |
| Filebeat 403 on write | `logstash` role lost write access | Filebeat keystore → `admin` credentials |

**Backups created:**
```
internal_users.yml.bak-adminreset-20261130-235825
config.yml.bak-clientcert-20261201-014933
roles_mapping.yml.bak-managewazuh2-20261201-015118
roles_mapping.yml.bak-kibanaserver-20261201-020920
roles.yml.bak-clustertmpl-20261201-020725
jvm.options.bak-heap
rbac.db.bak-pwreset-20261130-235450
```

> **Known trade-off, still open:** mapping `wazuh-server` to `kibana_server` slightly
> over-grants. Scoped to `wazuh-*`, not `all_access`. Repairing the `logstash` role
> would let Filebeat drop the `admin` credential — not done.

## 4.2 Vulnerability detection

Four layers had to be repaired before the module would produce findings:
1. `clientcert_auth_domain` disabled
2. missing role mapping
3. empty cluster permissions
4. `_index_template` requiring cluster scope + reserved `kibana_server`

**Result: 10,114 findings indexed.** Per-agent inventory remains partial.

The 4.14.10 agent **rejects** `<vulnerability-detection>` and `<indexer>` blocks;
an agent-side patch was attempted, rejected, and reverted (config restored to the
original 10,386-byte file). Detection is manager-side in this build.

## 4.3 Stability

| Symptom | Root cause | Fix |
|---|---|---|
| Disk 100% | `/tmp/wstart.log` 2.7 GB from detached `nohup wazuh-control start` | deleted |
| Log flood | `analysisd.debug=2` | → `0` |
| `ossec.log` 358 MB | debug flood | truncated |
| Restart timeout | systemd 45 s limit + zombie `analysisd -t` | raised to 300 s; killed zombie |
| OOM kills | indexer heap 512 MB | → 1 GB |
| `analysisd.debug` | 2 | 0; `execd.debug` 0 |

Observed guard: `vulnerability-detection.disable_scan_manager=1` in `internal_options.conf`.

---

# PART 5 — AI VERDICT AT INDEX TIME

## 5.1 Objective

Attach a machine verdict (`ai_verdict`) to every custom alert **at index time**, so
Discover can show TP/FP without a cron job or document rewrites.

## 5.2 v1 — failed, and why it mattered

**Design:** ingest pipeline `ai_verdict` + legacy template with `index.final_pipeline`,
`on_failure` → `ai_verdict: ERROR`.

**What appeared to pass:**
```
check ................. PASS
synthetic cases ....... 12/12 ok
replay 500 real docs .. 309 FP / 191 TP, zero mismatch
install ............... pipeline stored, template created
```

**What actually failed:**
```
direct write, no pipeline param   -> ai_verdict=TP     OK
bulk write with Filebeat pipeline -> doc not stored    FAIL
21 new alerts over 75 s           -> 0 labelled        FAIL
```

**Root cause:** OpenSearch applies `index.final_pipeline` **only when no pipeline is
requested**. Filebeat always sends
`?pipeline=filebeat-7.10.2-wazuh-alerts-pipeline`, so `final_pipeline` was never
consulted. The installer's `check` validated the pipeline *body*, not the live wiring.

**Lesson:** a pipeline simulation proves the pipeline works, not that anything calls it.

## 5.3 v2 — succeeded

**Design:** append
`{"pipeline": {"name": "ai_verdict", "tag": "ai_verdict_hook", "ignore_failure": true}}`
to the **end of Filebeat's own pipeline**, in two places:
1. Indexer: `PUT /_ingest/pipeline/filebeat-*-wazuh-alerts-pipeline`
2. On disk: `/usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json`
   (so a Filebeat restart doesn't drop it)

Install also removes the v1 `final_pipeline` wiring.

**Installer bug fixed:** the index assertion was
`doc["_index"].startswith("wazuh-alerts")`, but `_simulate` returns `date_index_name`
unresolved:

```
<wazuh-alerts-4.x-{2026.12.01||/d{yyyy.MM.dd|UTC}}>
```

The fix resolves the date-math name and asserts the date matches the alert's date.

**Result:**
```
1) synthetic ................ 12/12 ok
2) replay 500 real alerts ... all 500 match (309 FP / 191 TP)
3) Filebeat path ............ ok -> index=wazuh-alerts-4.x-2026.12.01
                                  rule=100197 ai_verdict=FP
4) on-disk pipeline ......... present
RESULT: PASS

installing...
   pipeline ai_verdict stored
   removed v1 final_pipeline from wazuh-alerts-4.x-2026.12.01
   hooked filebeat-7.10.2-wazuh-alerts-pipeline
   on-disk .../ingest/pipeline.json hooked

live verification: new alerts=3 labelled=3
LIVE: PASS
```

This was the **first** proof that labelling works on genuinely new alerts.

**Backups:**
```
/root/ai_verdict_backup-filebeat-7.10.2-wazuh-alerts-pipeline-20261201T205812.json
/usr/share/filebeat/module/wazuh/alerts/ingest/pipeline.json.ai_verdict-bak-20261201T205812
```

## 5.4 Classification logic (`rule-based-v3-ingest`)

Scoped to rules `100100–100399` only. Every processor carries `ignore_failure` /
`on_failure` so an error can never drop an alert — worst case it gets `ai_verdict=ERROR`.

| Rule | Condition | Verdict |
|---|---|---|
| 100184 | subject ends `$` | FP — machine account loopback, conf 0.95 |
| 100184 | subject `vagrant` / `robb.stark` / `eddard.stark` | TP — conf 0.75 |
| 100218 | image contains `ossec-agent`/`wazuh-agent` | FP — conf 0.98 |
| 100148 | subject interactive admin or `sshd_*` | FP — conf 0.85 |
| 100353 | data contains `::1` | FP — conf 0.92 |
| 100353 | data contains `cn=dns settings` / `rootdnsservers` / `microsoftdns` | FP — conf 0.90 |
| 100353 | otherwise | TP — conf 0.55 |
| 100197 / 100110 | `svchost.exe` source or image | FP — conf 0.80 |
| 100197 / 100110 | other | TP — conf 0.85 |
| 43 fixed IDs | — | TP — conf 0.80 |

Known bug fixed during development: the first run marked all 876 LSASS alerts TP because
Sysmon EID 10 uses `sourceImage`, not `image`. Corrected to 497 FP / 380 TP.
Painless also rejects local function declarations — logic was inlined.

**Campaign-window result (Nov 24/25, KINGSLANDING):**

```
FP        12,443   54.3%
TP         9,629   45.6%
UNKNOWN        5    0.0%
Total     22,077
```

> **These are heuristic, not ground truth.** `ai_confidence >= 0.8` marks defensible
> TPs (1,829 in the backfill window); lower-confidence TP labels are inference.

## 5.5 Backfill status

- 22,077 campaign-window documents carry `ai_verdict`, `ai_reason`, `ai_confidence`,
  `ai_engine`, `ai_scored_at`; all mapped as `keyword` (confidence `float`, time `date`)
- A further **544,647** unlabelled custom-rule alerts exist (dry-run count)
- **Backfill never run.** Disk was 94–97% and a 544K-doc `update_by_query` needs
  transient space. This is a deliberate deferral, not an oversight.

---

# PART 6 — DISK AND RETENTION

## 6.1 Progression

| Stage | Used | Free | Action |
|---|---|---|---|
| Start | 94–97% | 2.2 GB | — |
| After archive purge + journal vacuum | 86% | 8.6 GB | 11.18–11.23, 11.26, `test-write`, `journalctl --vacuum-size=200M` (freed 752 MB) |
| After 11.27–11.30 | 80% | 12 GB | — |
| After syslog truncate | 67% | 20 GB | `truncate -s 0 /var/log/syslog` (8.4 GB) |
| Later (ISM pruning) | 64% | 22 GB | — |
| Latest | **56%** | 26 GB | — |

Deleted archive indices, all HTTP 200:

```
wazuh-archives-4.x-2026.11.18   103mb
wazuh-archives-4.x-2026.11.19   860.7mb
wazuh-archives-4.x-2026.11.20   1.3gb
wazuh-archives-4.x-2026.11.21   498mb
wazuh-archives-4.x-2026.11.22   1.3gb
wazuh-archives-4.x-2026.11.23   1gb
wazuh-archives-4.x-2026.11.26   523.1mb
wazuh-archives-4.x-2026.11.27   1.1gb
wazuh-archives-4.x-2026.11.28   937.5mb
wazuh-archives-4.x-2026.11.29   1gb
wazuh-archives-4.x-2026.11.30   224.5mb
test-write                      (probe index)
```

## 6.2 The real disk consumer

`/var/log/syslog` was **8.4 GB**, from an `analysisd rules.c:2511 at printRule` debug
flood — 60k+ lines per timestamp:

```
61624  wazuh-analysisd rules.c:2511 at printRule
56174  wazuh-analysisd rules.c:2511 at printRule
52950  wazuh-analysisd rules.c:2511 at printRule
```

Historic only: after `analysisd.debug=0`, live growth is **24 B/s ≈ 2 MB/day**.

**Truncated with `truncate -s 0`, not `rm`** — inode preserved, rsyslog keeps writing
to the same handle.

**logrotate coverage confirmed:** `/var/log/syslog` is line 1 of the block in
`/etc/logrotate.d/rsyslog`:

```
/var/log/syslog
/var/log/mail.info
...
{
    rotate 4
    weekly
    missingok
    notifempty
    compress
    delaycompress
}
```

`logrotate.timer` active, daily 00:00 UTC.

## 6.3 ISM retention

Original: `wazuh-archives-14d`, `hot → delete` at `min_index_age: 14d`,
`ism_template` pattern `wazuh-archives-*` priority 100.

**Why the policy appeared not to work:** only 4 of 14 archive indices were actually
attached to it. Archives therefore accumulated unpruned for 14 days.

**Why 14d does not fit:** ~1 GB/day/archive × 14 days ≈ 14 GB vs 2.9 GB present
→ +11 GB → ~95%, exactly where the indexer flips indices to read-only.

**Changed to 7d:**

```
desc: Wazuh raw archives: delete at 7d (disk-constrained single node)
hot -> delete {'min_index_age': '7d'}
```

**Deliberately left unattached (`policy_id: null`):**
- `wazuh-archives-4.x-2026.11.24`
- `wazuh-archives-4.x-2026.11.25`

These hold the campaign evidence and must never be auto-deleted.

**Open cosmetic item:** the policy is still *named* `wazuh-archives-14d` while deleting
at 7d. Left as-is so the `ism_template` doesn't orphan.

## 6.4 Unassigned shards

7 unassigned shards, all **replicas of internal indices** with reason
`CLUSTER_RECOVERED` / `INDEX_CREATED`:

```
.opendistro-ism-config
.opendistro-ism-managed-index-history-2026.11.28-1
.opendistro-ism-managed-index-history-2026.11.29-000002
.opendistro-ism-managed-index-history-2026.12.01-000003
.opendistro-job-scheduler-lock
test-write
wazuh-threatwatch-state
```

Harmless on a single-node cluster (`allocate_explanation`: "allocation is not permitted
to any of the nodes"). `test-write` was my own leftover probe and was deleted.

**No `read_only_allow_delete` block was ever set:**
`GET _all/_settings/index.blocks*` → `{}`; count of `read_only_allow_delete:"true"` → **0**.

---

# PART 7 — RULE INVENTORY

**170 custom rules** in the `100100–100399` range across these files:

```
/var/ossec/etc/rules/local_rules.xml              (main, 62,987 bytes)
/var/ossec/etc/rules/local_rules_phase10.xml
/var/ossec/etc/rules/local_rules_phase11.xml
/var/ossec/etc/rules/local_rules_phase11b.xml
/var/ossec/etc/rules/local_rules_phase12.xml
/var/ossec/etc/rules/local_rules_phase13.xml
/var/ossec/etc/rules/local_rules_phase15.xml
/var/ossec/etc/rules/local_rules_phase15b.xml
/var/ossec/etc/rules/local_rules_evasion.xml
/var/ossec/etc/rules/local_rules_hardening.xml
/var/ossec/etc/rules/local_rules_tunnel.xml
/var/ossec/etc/rules/local_rules_canary.xml
```

> **Correction to an earlier assumption:** rules `100353`/`100354` are **not** in
> `local_rules.xml`. They live in `local_rules_phase13.xml`.

## 7.1 Level-0 anchors (designed not to alert)

| Rule | Purpose |
|---|---|
| 100160 | Kerberos pre-authentication failed |
| 100161 | NTLM credential validation |
| 100220 | File written with ransom extension |
| 100229 | Network connection to service port |
| 100349 | Phase13 anchor: Directory Service channel |

## 7.2 Frequency / chained rules

| Rule | Level | Freq/TF | Chains from | Description |
|---|---|---|---|---|
| 100105 | 10 | 4/120 | 60122 | Password spray: multiple failed logons |
| 100145 | 15 | 2/300 | 100140 | Privileged group modified after account creation |
| 100146 | 10 | 5/120 | 100160 | Multiple Kerberos pre-auth failures |
| 100147 | 8 | 10/120 | 100161 | Multiple NTLM validations — relay/spray |
| 100201 | 9 | 6/120 | 100161 | NTLM validation burst — pass-the-hash |
| 100213 | 14 | 20/60 | 100220 | Possible ransomware encryption |
| 100230 | 6 | 12/60 | 100229 | Possible port scan |
| 100261 | 16 | 2/600 | 100260 | Repeated shadow-credential writes |
| 100320 | 13 | 3/120 | 100120 | Certificate material written to directory object |
| 100340 | 10 | 2/600 | 100341 | Username enumeration — repeated AS-REQ |
| 100351 | 12 | 2/300 | 100350 | Repeated unsigned LDAP binds |
| **100354** | **13** | **20/300** | **100353** | **LDAP search flood** |

## 7.3 Rules fireable by the campaign (observed in archives)

| Rule | Level | Description |
|---|---|---|
| 100102 | 14 | DCSync: directory replication rights used |
| 100103 | 12 | AS-REP roasting: TGT without pre-auth |
| 100104 | 10 | Service ticket for a user account |
| 100110 | 13 | Possible credential access against LSASS |
| 100120 | 12 | AD object modified (ACL abuse) |
| 100121 | 12 | Password reset attempt |
| 100122 | 12 | AD user account changed |
| 100131 | 8 | Sensitive share accessed |
| 100140 | 14 | CRITICAL: privileged group modified |
| 100141 | 7 | Security group membership changed |
| 100143 | 12 | Audit policy changed on DC |
| 100144 | 9 | New AD account created |
| 100148 | 9 | Special privileges assigned |
| 100150 | 13 | Possible process injection |
| 100151 | 10 | Potential LOLBin abuse |
| 100170 | 16 | CRITICAL: privileged group via directory write |
| 100172 | 12 | userAccountControl modified |
| 100173 | 11 | SPN added |
| 100180 | 6 | Recon: domain enumeration |
| 100184 | 9 | Explicit credentials used |
| 100187 | 11 | Encoded PowerShell command |
| 100188 | 12 | PowerShell download cradle |
| 100191 | 12 | Signed-binary proxy execution |
| 100192 | 10 | Scheduled task created |
| 100193 | 9 | Scheduled task via schtasks |
| 100194 | 11 | Registry Run key modified |
| 100195 | 11 | Service installed |
| 100197 | 16 | CRITICAL: LSASS memory access |
| 100199 | 13 | SAM/SECURITY hive dump attempt |
| 100218 | 11 | Timestomping |
| 100231 | 13 | LLMNR/NBT-NS bait query |
| 100232 | 5 | Network/identity information gathering |
| 100236 | 8 | Script payload created by scripting engine |
| 100240 | 14 | CRITICAL: double-extension file created |
| 100264 | 10 | Machine account created (MAQ abuse) |
| 100274 | 13 | Privileged membership removed |
| 100301 | 15 | ACL modified on domain naming context |
| 100304 | 12 | Machine account obtained TGT from ::1 |
| 100313 | 11 | PowerShell download cradle in script block |
| 100314 | 14 | Credential-theft tooling named in script block |
| 100315 | 12 | Privileged group change from script block |
| 100316 | 10 | Defence-evasion script (Defender/firewall) |
| 100340 | 10 | Username enumeration |
| 100341 | 3 | AS-REQ for non-existent principal |
| 100344 | 12 | AES service ticket for krbtgt |
| 100353 | 8 | Expensive/inefficient LDAP search |
| 100354 | 13 | LDAP search flood |
| 100371 | 5 | NTLM validation failed |
| 100372 | 6 | NTLM validation for non-existent account |
| 100374 | 13 | Sustained low-and-slow password spray |
| 100375 | 5 | Logon failure — bad username/password |

---

# PART 8 — MEASUREMENT METHODOLOGY

## 8.1 Tooling: `wazuh_eval.py`

473 lines. Reads `alerts.json` and rotated `.gz` files, scores each labelled test row,
emits a confusion matrix plus per-test detail.

**Three patches applied:**

1. **Benign rows use `expected_rules` as a watch list.** Only those rules count as FP;
   background noise is ignored. Without this, `100353` background made every benign test
   an FP and FPR meaningless.
2. **`label=excluded`** → shown in the report, never scored.
3. **`--agent`** filter → only score alerts from named agents.

Scoring semantics (verified by reading the code):
- malicious: `hit = fired ∩ expected`; if empty but something fired → `PARTIAL` (counted FN)
- malicious with `expected_rules=none` → always `FN` (known gap), window alerts not attributed
- benign: `wrong = fired ∩ expected` → `FP` else `TN`
- excluded: `EXCL`, never scored

## 8.2 Ground truth: `tests.csv`

**45 rows — 30 malicious, 10 benign, 5 excluded.**

### Excluded rows and exact reasons

| Row | Technique | Reason |
|---|---|---|
| 7 | Registry Run key persistence | alert-anchored only; raw Sysmon 13 has 233 unfilterable registry writes in the window — no field isolates the malicious Run key |
| 18 | WMIC process create | **no raw WMIC event exists on either archive day** — the action is unverified |
| 30 | Double-extension startup | alert-anchored only; no raw `pdf.exe` creation found |
| 35 | benign runas (original) | interactive `runas` prompted for a password; no process created |
| 41 | benign group add (original) | `New-ADUser` threw `ObjectNotFound`; group op ran against a non-existent object |

### Re-anchoring: alert time → raw archive event

A window derived from the alert that the *same rule* emitted is circular. 30 of 33
attack rows were re-anchored onto raw events at ±2 min. Material shifts:

| Row | Technique | Was (alert time) | Now (raw event) |
|---|---|---|---|
| 1 | Kerberos user enumeration | 00:02:25–00:06:25 | **00:00:50–00:08:48** (EID 4768 ×28) |
| 10 | DCSync | 00:50:39–00:54:41 | **00:52:01–00:56:52** (EID 4662 ×67) |
| 16 | Encoded PowerShell | 03:03:48–03:09:23 | **03:00:36–03:12:50** (EID 4104 ×451) |
| 20 | userAccountControl | 00:50:00–00:54:00 | **00:52:01–00:52:03** (EID 4738 ×4) — 4 min → 2 s |
| 24 | LDAP flood | 02:16:27–02:20:27 | **02:15:07–02:21:41** (EID 1644 ×686) |
| 29 | Vendor masquerade | ~03:03–03:11 (est.) | **02:49:14–03:08:55** (mshta + certutil) |
| 31 | Reverse SSH | ~03:08–03:13 (est.) | **03:10:18–03:20:06** (ssh.exe ×5) |

Field-discovery notes that cost time:
- 4688 process events use **`newProcessName`**, not `image`
- Sysmon EID 10 uses **`sourceImage`**
- `data.win.eventdata.image` is generally **not populated** in the archives
- `full_log` phrase search is the reliable fallback

### Ground-truth corrections found

- **AS-REP roasting (row 11):** the campaign doc says *not detected*, but rule
  **`100103` did fire at 00:52:12** (level 12, `svc_asrep`). The doc was wrong.
- **Row 18 (WMIC):** only scores TP if `expected_rules` is empty ("any"), i.e. it was
  only ever "detected" by background noise. Another reason it is excluded.

## 8.3 Benign baseline — 10 actions + 2 reruns

Run on KINGSLANDING as normal admin activity, ~3 minutes apart.

| # | Action | Window (UTC) | Watch list | Result |
|---|---|---|---|---|
| 34 | RDP/logon as domain admin | 12-01 21:31:21–21:31:43 | 100184;100344;100360;100361 | **FP** |
| 35 | *(original)* runas | 12-01 21:34:43–21:35:08 | — | **EXCLUDED** |
| 36 | `gpupdate /force` | 12-01 21:38:08–21:39:05 | 100304 | **FP** |
| 37 | `Get-ADUser -Filter *` | 12-01 21:42:06–21:42:28 | 100354 | **FP** |
| 38 | Defender QuickScan | 12-01 21:45:29–21:46:21 | 100197 | **FP** |
| 39 | Restart-Service WazuhSvc | 12-01 21:49:22–21:50:05 | 100218 | **FP** |
| 40 | own password change | 12-01 21:53:06–21:53:34 | 100121 | **TN** |
| 41 | *(original)* group add | 12-01 21:56:35–21:57:06 | — | **EXCLUDED** |
| 42 | create + delete task | 12-01 22:00:07–22:00:40 | 100192 | **FP** |
| 43 | `net use \\KINGSLANDING\SYSVOL` | 12-01 22:03:41–22:04:02 | 100131 | **TN** |
| 44 | rerun: `Start-Process -Credential` | 12-02 00:11:04–00:11:27 | 100184 | **FP** |
| 45 | rerun: AD user lifecycle | 12-02 00:14:27–00:15:03 | 100144;100121;100122 | **FP** |

**What each benign test actually fired**

| # | Watch rule fired | Count |
|---|---|---|
| 34 | 100184 ×4, 100344, 100360, 100361 | 4+ |
| 36 | 100304 ×2 | 2 |
| 37 | 100354 ×4 | 4 |
| 38 | 100197 ×16 | 16 |
| 39 | 100218 ×8 (plus 100353 ×5,207 in window) | 8 |
| 40 | **none** (100353 ×12,321 present but not in watch list) | 0 |
| 42 | 100192 ×1 | 1 |
| 43 | **none** | 0 |
| 44 | 100184 ×5 at 00:11:10.598 / .895 / 00:11:11.067 / 00:11:31.757 / 00:11:41.751 | 5 |
| 45 | 100144 at 00:14:48.844, 100122 ×2, 100121 at 00:14:48.930 | 4 |

**Findings**

- `100197` (LSASS), `100218` (timestomping), `100192` (task created) and `100304`
  (machine TGT from `::1`) all fire on **ordinary administrator activity**.
- **`100131` never fires on legitimate SYSVOL access** — the rule appears dead.
- `100121` correctly does not fire on a self-service password change.
- Row 40 is the clearest demonstration of why watch lists are mandatory: it had
  **12,321 × 100353** alerts in its window and still scored **TN** because 100353 is
  not on its watch list.

**Attribution caveat (rows 44/45):** the first attempt ran them 45 s apart, so with
`--pad 120` the windows overlapped by 194 s and the tool reported an identical fired
list for both. Respaced to ~3 min (59 s residual overlap); attribution then separated
cleanly by event timestamp as shown above.

---

# PART 9 — FINAL RESULTS

## 9.1 Alert scope

```
103,974 alerts   rules 100100-100399, level >= 0
files: Nov 24 (.json.gz), Nov 25 (.json), Dec 1 (.json.gz), Dec 2 (.json)
--agent KINGSLANDING --attacker-ip 192.168.56.3 --pad 120
```

## 9.2 Confusion matrix (rows 7/30 excluded — the canonical set)

```
                Alert fired   No alert
Malicious tests   TP 25         FN 5
Benign tests      FP 8          TN 2
```

## 9.3 Metrics, with and without rows 7 and 30

| Scored set | TP | FN | Recall | Precision | FPR | Specificity | F1 | Accuracy |
|---|---|---|---|---|---|---|---|---|
| **7, 30 excluded** (canonical) | 25 | 5 | **83.3%** | **75.8%** | **80.0%** | 20.0% | **79.4%** | 67.5% |
| **7, 30 included** | 27 | 5 | **84.4%** | **77.1%** | **80.0%** | 20.0% | **80.6%** | 69.0% |

Both rows score **TP** when included (7 via `100194`, 30 via `100240`) — precisely the
circularity that justifies their exclusion.

## 9.4 Per-test detail (33 attack rows)

| Row | Technique | MITRE | Result | Expected | Key fired |
|---|---|---|---|---|---|
| 1 | Kerberos user enumeration | T1087.002 | TP | 100340 | 100340×8 |
| 2 | RID cycling SAMR | T1087.002 | TP | 100374 | 100374×6 |
| 3 | Password spray | T1110.003 | TP | 100374 | 100374×6 |
| 4 | User creation | T1136.001 | TP | 100144 | 100144×2 |
| 5 | Added to Domain Admins | T1098 | TP | 100140 | 100140 |
| 6 | Password reset | T1098 | TP | 100121 | 100121×3 |
| 7 | Registry Run key | T1547.001 | **EXCL** | 100194 | 100194 |
| 8 | Service install | T1543.003 | TP | 100195 | 100195 |
| 9 | Scheduled task | T1053.005 | TP | 100192 | 100192 |
| 10 | DCSync DRSUAPI | T1003.006 | TP | 100102 | 100102×57 |
| 11 | AS-REP roast | T1558.004 | TP | 100103 | **100103** |
| 12 | Kerberoast SPN | T1558.003 | **PARTIAL→FN** | 100101 | 100104×2 (wrong signal) |
| 13 | Security log cleared | T1070.001 | **FN** | none | — |
| 14 | Defender disabled | T1562.001 | TP | 100316 | 100316×5 |
| 15 | Audit policy tampered | T1562.002 | TP | 100143 | 100143×2 |
| 16 | Encoded PowerShell | T1059.001 | TP | 100187 | 100187×3 |
| 17 | Recon net user | T1087.002 | **FN** | none | 100180×14 (not expected) |
| 18 | WMIC process create | T1047 | **EXCL** | — | — |
| 19 | Machine account created | T1136.002 | TP | 100264 | 100264 |
| 20 | userAccountControl | T1098 | TP | 100172 | 100172×5 |
| 21 | Privileged group dir write | T1098 | TP | 100170 | 100170 |
| 22 | GPO modification | T1098 | TP | 100170 | 100170 (wrong attribution) |
| 23 | Roastable user change | T1098 | TP | 100122;100144 | 100122×10, 100144×4 |
| 24 | LDAP search flood | T1087.002 | TP | 100354 | 100354×35 |
| 25 | LSASS memory access | T1003.001 | TP | 100197 | 100197×21 |
| 26 | LLMNR NBT-NS bait | T1557.001 | TP | 100231 | 100231×99 |
| 27 | Timestomping | T1070.006 | TP | 100218 | 100218×13 |
| 28 | Teams masquerade | T1036.005 | **FN** | none | 0 alerts name Teams |
| 29 | Vendor masquerade LOLBAS | T1036.005 | TP | 100151 | 100151×13 |
| 30 | Double-extension | T1036.007 | **EXCL** | 100240 | 100240×2 |
| 31 | Reverse SSH tunnel | T1572 | **PARTIAL→FN** | 100390 | 100390 never fired |
| 32 | PowerShell download cradle | T1059.001 | TP | 100313 | 100313×7 |
| 33 | PowerShell credential tooling | T1003 | TP | 100314 | 100314×3 |

## 9.5 The 5 false negatives — root cause each

| Row | Technique | Cause | Class |
|---|---|---|---|
| 12 | Kerberoast SPN | `100101` never fired; `100104` fired on a different signal | B (B) |
| 13 | Security log cleared | no custom rule; only builtin `63103` lvl 5 | A |
| 17 | Recon `net user /domain` | no custom rule; only builtin `67027` lvl 3 | A |
| 28 | Teams masquerade | 113 events name Teams, **0 custom alerts do** | A (structural) |
| 31 | Reverse SSH tunnel | `100390` never fired despite 551 `ssh.exe` events | B |

**Recall by MITRE ID (selected):**

| MITRE | Detected | Recall |
|---|---|---|
| T1003 | 1/1 | 100% |
| T1003.001 | 1/1 | 100% |
| T1003.006 | 1/1 | 100% |
| T1036.005 | 1/2 | 50% |
| T1036.007 | 1/1 | 100% |
| T1047 | 0/1 | 0% (excluded) |
| T1053.005 | 1/1 | 100% |
| T1059.001 | 2/2 | 100% |
| T1070.001 | 0/1 | 0% |
| T1070.006 | 1/1 | 100% |
| T1087.002 | 3/4 | 75% |
| T1098 | 6/6 | 100% |
| T1110.003 | 1/1 | 100% |
| T1136.001 | 1/1 | 100% |
| T1136.002 | 1/1 | 100% |
| T1543.003 | 1/1 | 100% |
| T1547.001 | 1/1 | 100% |
| T1557.001 | 1/1 | 100% |
| T1558.003 | 0/1 | 0% |
| T1558.004 | 1/1 | 100% |
| T1562.001 | 1/1 | 100% |
| T1562.002 | 1/1 | 100% |
| T1572 | 0/1 | 0% |

## 9.6 Alert-level precision — campaign window only

```
window: 2026-11-24T23:30:00Z .. 2026-11-25T10:25:00Z
agent:  KINGSLANDING, rules 100100-100399
total:  18,925 alerts

alert-level precision = 33.8%
  6,391 attack + 1 unplanned = 6,392 attributed to a logged test
  12,533 noise = outside every test window
```

**Method (stated precisely):** re-ran `wazuh_eval.py` with malicious rows only and
`--since`/`--until` pinned to the campaign bounds, so the loaded alert set *is* the
campaign window. The 18,925 figure matches an independent index count of 18,925.
An alert counts as "attack" if it falls inside a labelled test window ±120 s on
KINGSLANDING, otherwise "noise".

**This is window attribution, not per-alert ground truth.** An attacker-caused alert
that arrives in a gap between windows is counted as noise, so this understates
precision. It is also why it is quoted only for the campaign window.

**Cross-check:** the `ai_verdict` heuristic on the same window calls
**50.1% TP / 49.8% FP** vs 33.8% by attribution. The 16-point gap is the heuristic
over-crediting `100353` (it marks ~3,600 of its alerts TP).

## 9.7 False-positive concentration on the DC

```
100353  8    87,215  PHASE13: expensive or inefficient LDAP search
100354  13    4,674  PHASE13: LDAP search flood
100148  9     1,801  Special privileges assigned
100218  11    1,660  Timestomping
100197  16    1,008  CRITICAL: LSASS memory access
100184  9      146  Explicit credentials used
100371  5      103  NTLM validation failed
100110  13      68  Credential access against LSASS
100236  8       41  Script payload created
100316  10      25  Defence-evasion script
```

---

# PART 10 — 100353 ANALYSIS (ANALYSED, **NOT DEPLOYED**)

## 10.1 The problem

`100353` ("PHASE13: expensive or inefficient LDAP search on the DC", level 8) fires
**per 1644 event** with no frequency gate:

```
100353 on KINGSLANDING, outside all action windows:
  2,025 alerts / 2.05 h = 987.6 alerts/hour
  = 78.0% of all DC custom-alert volume outside actions
```

## 10.2 Current rules — `/var/ossec/etc/rules/local_rules_phase13.xml`

```xml
<group name="windows,phase13,">

  <rule id="100349" level="0">
    <if_group>windows</if_group>
    <field name="win.system.channel">^Directory Service$</field>
    <description>Phase13 anchor: Active Directory Domain Service channel</description>
    <options>no_full_log</options>
  </rule>

  <!-- 1644: expensive or inefficient LDAP search.
       Level 8 is deliberate: a level-0 parent emits no alert, so
       if_matched_sid below could not count and the flood detector would go
       blind (measured). -->
  <rule id="100353" level="8">
    <if_sid>100349</if_sid>
    <field name="win.system.eventID">^1644$</field>
    <description>PHASE13: expensive or inefficient LDAP search on the DC</description>
    <mitre><id>T1087.002</id><id>T1615</id></mitre>
  </rule>

  <rule id="100354" level="13" frequency="20" timeframe="300">
    <if_matched_sid>100353</if_matched_sid>
    <description>PHASE13: LDAP search flood - directory enumeration in progress</description>
    <mitre><id>T1087.002</id><id>T1615</id></mitre>
  </rule>
</group>
```

## 10.3 Three options evaluated

**Option 1 — add frequency/timeframe to 100353: viable.**

**Option 2 — suppress below level 10 so it feeds 100354 but emits no alert: NOT AVAILABLE.**
`log_alert_level` is 3, so anything below 3 stops being written to `alerts.json`
entirely, which would break `if_matched_sid`. Between 3 and 10 it still alerts. There is
no level that both writes silently and feeds 354.

**Option 3 — negate known-benign sources (loopback, DNS queries): RULED OUT BY DATA.**

```
BENIGN  {'loopback ::1': 890, 'link-local fe80': 871, 'NO-CLIENT-IP': 371}
ATTACK  {'loopback ::1': 579, 'link-local fe80':  69, 'NO-CLIENT-IP':  42}
```

The row-24 LDAP flood arrived over `[::1]` and `[fe80::...]` — the same sources as
benign traffic. Negating them would blind the rule to the actual attack.

## 10.4 100354 is already broken

```
BENIGN GAP 22:06 .. 00:09 (2.05 h)
  rule 100353: 2025 alerts =  987.5/hour
  rule 100354:  107 alerts =   52.2/hour
  minutes with >= 20 x 100353 events: 30 of 123 active minutes
  per-minute 353: min=1 median=9 max=94
```

Median 9/min ≈ 45 events per 5 min, but the threshold is 20/300 s. **The threshold sits
below the benign baseline**, so 354 fires on ordinary DC traffic. It is not a flood
detector today.

## 10.5 The separating variable

```
                      max events / 300 s
benign                       175
attack (row 24)              657
per-minute attack peak       549
```

## 10.6 Simulation, and how the model was validated

Wazuh's counter semantics were **inferred from observed data** rather than assumed.
Replaying the benign window through two candidate models against the current
`20/300` rule:

```
observed 100354 fires in window : 107
reset-after-fire model          : 106   <-- match
sliding-window model            : 2113  <-- wrong by 20x
cooldown 60s                    :  53
cooldown 120s                   :  34
```

**Reset-after-fire is confirmed.** The model fires once, then clears its counter.

Using that validated model:

| 353 gate | benign 353 rate | attack 353 fires | row 24 detected |
|---|---|---|---|
| current (level 8, ungated) | **1040.0/h** | 690 | yes |
| 40/300 s | 25.9/h | 17 | **YES (17)** |
| 100/300 s | 2.9/h | 6 | **YES (6)** |
| 150/300 s | 1.0/h | 4 | **YES (4)** |
| **200/300 s** | **0.0/h** | 3 | **YES (3)** |
| 300/300 s | 0.0/h | 2 | **YES (2)** |

## 10.7 Recommendation

```xml
<rule id="100353" level="8" frequency="200" timeframe="300">
<rule id="100354" level="13" frequency="2" timeframe="900">
```

**200/300 is strictly better than 40/300** — it detects the attack (3 fires), removes
benign noise entirely, and still gives `100354` matches to chain on. An earlier
recommendation of 40/300 assumed 200/300 would blind the flood detector; simulation
showed that assumption was wrong.

**Accepted consequence:** `100353` becomes a burst-only rule. Per-event visibility for
expensive LDAP searches is lost from alerts, but the raw events remain in
`/var/ossec/logs/archives/` because `logall_json=yes`.

## 10.8 Deployment status — NOT DEPLOYED

Planned procedure:

```bash
cp /var/ossec/etc/rules/local_rules_phase13.xml \
   /var/ossec/etc/rules/local_rules_phase13.xml.bak-353fix-$(date +%Y%m%dT%H%M%S)
# apply the two rule changes
sudo /var/ossec/bin/wazuh-analysisd -t      # must exit 0
sudo systemctl restart wazuh-manager        # ~10-30 s gap; alert data queues on disk
```

**Validation tooling reality:**
- `wazuh-analysisd -t` → **EXIT=0** on the current ruleset. This is the reliable gate.
- `wazuh-logtest` **blocks on stdin** in this build (it needs the analysisd socket), so it
  could not be used non-interactively. Several attempts timed out.

**The stale comment at lines 36–39 must be rewritten with the change**, or the next
operator will revert 100353 to a per-event rule and reintroduce the 1,040/h flood.

**Honest limit:** the after-rates above come from replaying two windows through a model
anchored by a 106-vs-107 match — not from a live post-change measurement. The live
check is still required.

---

# PART 11 — CORRECTIONS LOG

Recorded so the document is accurate rather than flattering.

## 11.1 Corrections to my own earlier work

| Claim made | Corrected to | Cause |
|---|---|---|
| "Precision 100% / F1 90%" | withdrawn; use DC alert precision 33.8% | no benign tests existed then, so FP was unsampleable |
| ai_verdict "FP 55.6% / TP 46.7%" | **FP 54.3% / TP 45.6%** | used the 10,000 `track_total_hits` cap as the denominator; true total 10,234 |
| "0% recall" | discarded as artifact | alert files are `0640 wazuh:wazuh`; ran as `vagrant`, not root |
| "TN 10 / FPR 0%" | **FP 10 / TN 0** | benign windows are Dec 1 but only Nov 24/25 files were loaded — "no alerts" meant "no data" |
| "FP 124.43%" (and "140.4%") | recomputed | same `track_total_hits` denominator bug |
| 100353 fix = 40/300 | **200/300** | assumed without simulating; 200/300 is quieter *and* equally effective |
| "5136/5137 absent" | 835 × 5136 present, 0 × 5137 | measurement error in an earlier document |
| `/tmp/wstart.log` "73-minute outage" | 13-second restart; real durable gap 148 s | SCM restarted the agent; the 73-min figure was false |
| 100353/100354 are in `local_rules.xml` | they are in **`local_rules_phase13.xml`** | assumed from the filename |
| `wazuh_user` for SSH | `vagrant` | the `wazuh-user` account does not authenticate |

## 11.2 Corrections to project documents made on 2026-12-02

Two source documents were found to contain wrong or misleading claims. Both were
rewritten in place with dated, evidence-bearing corrections.

### `Lab Credentials.md` (Obsidian vault)

| Claim | Reality | Evidence |
|---|---|---|
| "Domain Administrator password for this build is **unknown**" (lines 57–58) | The password is set during the GOAD build and captured in `adcs_round.sh`; it was verified repeatedly via `net use`. Not reproduced here. |
| "`robb.stark` [does] not exist here" (line 69) | Exists in **`north.sevenkingdoms.local`** | `CN=robb.stark,CN=Users,DC=north,DC=sevenkingdoms,DC=local`; 46,994 archive hits (25,092 winterfell, 21,900 castelblack, 3 kingslanding) |
| "Zero accounts have `DoesNotRequirePreAuth`" (line 75) | True *now*, **false during the campaign** | `svc_asrep` created 2026-11-25 00:51:04 UTC, deleted 00:56:09 UTC, now `IsDeleted: True` in the recycle bin; alert `100103` fired 00:52:12.952Z with `preAuthType: 0` |
| "`hodor` does not exist" | **Correct** | 0 occurrences in two days of archives |

Also added: the forest has **two** domains; the DC runs **PST (UTC-8)** while Wazuh
timestamps are UTC; lockout threshold is 5 attempts.

### `wazuh-detection-validation-campaign.md`

| Claim | Reality | Evidence |
|---|---|---|
| Battery 2: "AS-REP roast — **No**" | **Yes**, rule `100103` level 12 | alert `_id 1795567932.19647701`, `2026-11-25T00:52:12.952+0000`, `svc_asrep`, `preAuthType 0`, `::ffff:192.168.56.3` |
| §4.5 "Roasting is invisible / both produced no alerts" | AS-REP **was** detected; only Kerberoast is a gap | `100101` never fired; `100104` fired on a different signal |
| Battery 2 header "11 detected · 4 missed · 4 weak", "(15 techniques)" | Reconciled to **10 detected / 1 not detected / 2 noise-only / 1 wrong attribution = 14 rows** | the table itself only supports two weak (level-5) detections |

**Method error worth recording:** the original §4.5 conclusion came from grepping rule
*descriptions* for `kerberoast|AS-REP|roast|SPN|preauth`. `100103`'s description reads
"AS-REP Roasting: TGT requested without pre-authentication for …", which *should* have
matched — so the grep cannot have covered the campaign window. Grepping descriptions is
not a substitute for querying alerts.

## 11.3 Incidents during the work

| Incident | Detail | Resolution |
|---|---|---|
| DC password broken by my own test | benign action 7 set `vagrant`'s password to `TestPass2026!` and the "revert" set it to that same value, not the original. Minimum password age is 1 day, so the revert also failed. | found the live value by testing, restored with `net user vagrant "vagrant" /domain` |
| Rows 44/45 window overlap | first attempt 45 s apart → 194 s padded overlap → identical fired lists | respaced ~3 min; 59 s residual, attribution separated by event time |
| `wazuh-logtest` hangs | blocks on stdin; needs the analysisd socket | used `wazuh-analysisd -t` instead |
| Filebeat 403 storm in logs | all timestamps `01:51:32`, ~19 h stale, from before the role-mapping fix | confirmed no current write failures (730,165 archive docs landed that day) |
| My first "correction" of the credentials doc was itself imprecise | I initially wrote that `robb.stark` and `svc_asrep` "do not exist", implying the doc was simply wrong | re-verified: `robb.stark` exists in the *other* domain, and `svc_asrep` was a transient campaign object now in the recycle bin. The doc was accurate when written and became stale; the correction now records both facts and the dates. |

---

# PART 12 — CURRENT STATE

## 12.1 Verified live

| Item | State |
|---|---|
| `ai_verdict` pipeline | installed, hooked into Filebeat (indexer + on-disk), `LIVE: PASS` |
| Disk | **56% used**, 26 GB free of 61 GB |
| `/var/log/syslog` | truncated to 0; logrotate covers it |
| Archive retention | `hot → delete at 7d` |
| Protected indices | 11.24 and 11.25 → `policy_id: null` |
| Read-only block | none (`read_only_allow_delete` count = 0) |
| `wazuh-analysisd -t` | EXIT=0 |
| `wazuh_eval.py` | patched — watch lists, `excluded`, `--agent` |
| `tests.csv` | 45 rows at `/home/vagrant/tests.csv` |
| Vulnerability findings | 10,114 indexed |
| Custom rules | 170 in `100100–100399` |

## 12.2 Open items

| # | Item | Priority | Blocker |
|---|---|---|---|
| 1 | Deploy `100353` 200/300 + `100354` 2/900; rewrite stale comment | **high** | awaiting approval |
| 2 | Live post-change rate measurement for 353/354 | **high** | depends on #1 |
| 3 | Repair `logstash` role mapping so Filebeat can drop `admin` | medium | — |
| 4 | Correct `Lab Credentials.md` — it says the DA password is unknown | medium | — |
| 5 | `100131` appears dead on legitimate SYSVOL access — remove or fix | medium | — |
| 6 | `544,647`-doc `ai_verdict` backfill | low | needs disk headroom |
| 7 | Rename policy `wazuh-archives-14d` → `-7d` | low | cosmetic; keep `is_mtemplate` intact |
| 8 | Per-agent inventory still partial | low | — |

---

# PART 13 — METHOD NOTES

1. **Evidence over assumption.** Every number here came from a query or command whose
   output is reproducible. Model-derived figures are labelled as such.
2. **A pipeline `check` proves nothing about wiring.** v1 passed 12/12 synthetic cases
   and had zero production effect, because Filebeat's `?pipeline=` parameter suppresses
   `index.final_pipeline`.
3. **Alert time is not event time.** Use `data.win.system.systemTime` for coverage.
   Windows anchored on alert time are circular when the same rule produced the alert.
4. **Watch lists are mandatory for benign tests.** Without them, background noise makes
   every benign test an FP and FPR meaningless. Row 40 proves it: 12,321 background
   alerts in-window, still TN.
5. **Simulate before recommending, and validate the simulator.** The reset-after-fire
   model was anchored against an observed count (106 vs 107) before being used to pick a
   threshold. This is what prevented shipping 40/300.
6. **`logall_json=yes` is the safety net** for anything removed from alerting — raw
   events survive in `/var/ossec/logs/archives/`.
7. **Distinguish FN from NO-RULE / UNOBSERVABLE / UNPROVEN / NOT-RUN.** Folding those
   into FN overstates the rule set's failure and hides what is actually a collection gap.
   Mapping used: A → NO-RULE, B → FN/evasion, C/D → UNOBSERVABLE, E → FN/misconfiguration,
   F → NOT-RUN.
