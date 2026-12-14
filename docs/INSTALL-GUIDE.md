# Installation Guide — Wazuh Server and GOAD Lab

Wazuh **4.14.10** all-in-one on Ubuntu 22.04, plus the Windows agent, Sysmon, the custom
rule set and index retention.

Every value in this document was measured on the running deployment on 2026-12-05, not
copied from vendor defaults. Where a figure is environment-specific it is marked.

> For **agent-only** installation on an end user's workstation, see
> [`INSTALL-GUIDE-USER.md`](./INSTALL-GUIDE-USER.md). This document covers the server.

---

## 1. Prerequisites

### Hardware

| Component | vCPU | RAM | Disk |
|---|---|---|---|
| Wazuh all-in-one (Ubuntu 22.04) | 2 | **8 GB** | 60 GB |
| GOAD domain controller | 2 | 4 GB | 40 GB |
| VirtualBox host | 4+ | 16 GB | 150 GB free |

**8 GB is a functional requirement, not a comfort margin.** Wazuh's analysisd allocates 40%
of physical RAM to the rule tree at 32 bytes per node. On the 5.9 GB VM this lab actually
runs on, the ceiling is **77,614,848 nodes** and the warning line is **48,509,280**. The
current rule set sits above the warning line. Moving to 8 GB raises both thresholds by
**~1.4×** (8 / 5.9 = 1.36): the warning line to ~67M nodes and the limit to ~107M nodes.
Whether the current rule tree clears the warning depends on how far it currently exceeds
48.5M — check with `wazuh-analysisd -t` (§6), do not assume it clears.

### Software

| Tool | Version | Note |
|---|---|---|
| VirtualBox | 6.1+ | Create the host-only adapter **before** the first `vagrant up` |
| Vagrant | 2.3+ | |
| Ubuntu 22.04 LTS | any | For the Wazuh VM |
| Python | 3.7+ | Only for `wazuh_eval.py`, and only on the machine that runs it (`datetime.fromisoformat` needs 3.7) |

### Network

Static addressing throughout — nothing is DHCP. Create a VirtualBox host-only adapter on
`192.168.56.0/24` before provisioning anything.

| Host | IP |
|---|---|
| Wazuh manager | `192.168.56.50` |
| KINGSLANDING (DC01) | `192.168.56.10` |

---

## 2. GOAD Lab Deployment

```bash
git clone https://github.com/Orange-Cyberdefense/GOAD.git
cd GOAD
vagrant up
```

Provisioning takes roughly 25 minutes. The most common failure is a missing host-only
adapter — create it in VirtualBox → File → Tools → Network Manager before `vagrant up`.

Confirm the DC answers from the manager before continuing:

```bash
ping -c 3 192.168.56.10
```

---

## 3. Wazuh All-in-One Install

```bash
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash wazuh-install.sh -a -v 4.14.10
```

This installs and starts `wazuh-indexer`, `wazuh-manager`, `wazuh-dashboard` and `filebeat`.

> **`-v` sets verbose output, not the version.** The script's version comes from the URL it
> was downloaded from (`/4.14/` pins major.minor only), so the patch version depends on when
> you downloaded it. Confirm what actually got installed:
>
> ```bash
> sudo /var/ossec/bin/wazuh-control info | grep version
> ```

### Load the indexer credential once

Every indexer call needs authentication. The installer writes the credential to a
root-only file; read it into a variable rather than typing a password:

```bash
CRED=$(sudo cat /root/.wazuh_index_cred)     # format: user:password
```

### Verify the install

```bash
sudo systemctl status wazuh-indexer wazuh-manager wazuh-dashboard filebeat --no-pager
curl -sk -u "$CRED" 'https://localhost:9200/_cluster/health?pretty'
```

> **A single-node cluster reports `yellow`, not `green`.** Unauthenticated calls return
> **401** — omitting `-u "$CRED"` looks like a broken indexer when the indexer is fine.
>
> Expected on this build: `"status": "yellow"`, 112 active shards, 7 unassigned. Replica
> shards cannot be assigned on a one-node cluster; this is normal and does not block
> ingestion. Do not wait for `green` — it will never arrive.

### Keep JSON archiving on

`logall` writes raw events in plaintext and is normally off. `logall_json` writes them to the
`wazuh-archives-*` index and is what the verification steps in §5 and §8 query against:

```bash
grep -E '<logall|<logall_json' /var/ossec/etc/ossec.conf
# <logall>no</logall>
# <logall_json>yes</logall_json>
```

That combination is correct — plaintext off, JSON archives on.

> **Do not set `logall_json` to `no`.** It is a common "save disk space" reflex and it
> silently breaks every archives-based check in this guide, plus retrospective validation —
> there is no way to re-create an event that was never archived. If disk is the concern,
> fix retention (§7) instead.
>
> Archives cost roughly **1 GB per day** on this lab (measured: 11.24 → 943 MB,
> 11.25 → 1,017 MB, 12.04 → 1.1 GB), so ~7 GB/week. A 60 GB volume has room; a 40 GB one
> does not.

### Confirm Filebeat is shipping the archives

`logall_json` only writes `archives.json` **on disk**. Filebeat has to be told to ship that
file, or nothing ever reaches `wazuh-archives-*` and every archives-based check in §5 and §8
returns 0 on a fresh install.

```bash
grep -A5 'archives' /etc/filebeat/filebeat.yml
# enabled: true is required under the archives section
```

The archives input must read `/var/ossec/logs/archives/archives.json` and carry
`json.message_key: message` plus the same pipeline as the alerts input. After editing:

```bash
sudo filebeat test config
sudo systemctl restart filebeat
```

---

## 4. Windows Agent on KINGSLANDING

Install the matching 4.14.10 MSI on the DC:

```powershell
# Elevated PowerShell on KINGSLANDING
msiexec /i wazuh-agent-4.14.10-1.msi WAZUH_MANAGER="192.168.56.50" /quiet
Start-Service WazuhSvc
Get-Service WazuhSvc | Select-Object Status, StartType
```

Confirm the agent is listed as **Active** under Agents management before going further.
Expected ingest lag is a few seconds.

### Restore SMB telemetry — the 5140/5145 exclusion

Some agent builds carry a Security-channel `<query>` that explicitly excludes share-access
events:

```xml
<query>EventID != 5140 and EventID != 5145</query>
```

While present, **no 5140 or 5145 event ever reaches the manager** and every rule matching
share access is permanently silent — rule `100131` in this rule set included. This cost a
wrong TN during evaluation before it was found.

> **The exclusion lives in the agent's own `ossec.conf` on the DC — not in the manager's
> shared `agent.conf`.**
>
> On this deployment `/var/ossec/etc/shared/default/agent.conf` contains only stub comments
> and has no query block at all. Editing that stub by hand changes nothing. The file to edit
> is:
>
> ```
> C:\Program Files (x86)\ossec-agent\ossec.conf
> ```
>
> **Exception — the repo ships a real one.** `deploy/agent.conf` is not a stub: it carries
> the full seven-channel policy including a Security `<query>` of
> `Event/System[EventID != 5156]`, which keeps 5140/5145. Nothing installs it automatically,
> so this warning holds until an administrator deliberately copies it to
> `/var/ossec/etc/shared/default/agent.conf`. Once installed, the shared copy wins over the
> agent's local entries for a duplicate `<location>` — which is exactly how you would fix the
> exclusion centrally instead of host by host.

Edit the DC's local `ossec.conf`, delete the `EventID != 5140` / `EventID != 5145` clauses
from the Security channel `<query>`, then:

```powershell
Restart-Service WazuhSvc
```

Verify (§8) that 5140 and 5145 now appear in the archives index.

---

## 5. Sysmon

Install Sysmon with the configuration that ships in this repository —
`deploy/windows/sysmon-goad.xml`. (`sysmonconfig.xml` appears in older notes and is **not**
a file in this repo; substituting an upstream default config silently drops whole event
classes.)

```powershell
.\Sysmon64.exe -accepteula -i sysmon-goad.xml
Get-Service Sysmon64
```

### Required event IDs

The rule set references these Sysmon groups, ordered by how many rules depend on them:

| EID | Group | Rules | Purpose |
|---|---|---|---|
| **1** | `sysmon_event1` | **40** | Process create — the bulk of detection |
| **11** | `sysmon_event_11` | **13** | File create — payload drops, LSASS dump artefacts |
| 3 | `sysmon_event3` | 4 | Network connect |
| 22 | `sysmon_event_22` | 4 | DNS query |
| 10 | `sysmon_event_10` | 2 | Process access — credential dumping |
| 13 | `sysmon_event_13` | 2 | Registry set |
| 2 | `sysmon_event2` | 1 | File creation time changed — timestomping |
| 7 | `sysmon_event7` | 1 | Image load |
| 8 | `sysmon_event8` | 1 | CreateRemoteThread |
| 15 | `sysmon_event_15` | 1 | FileCreateStreamHash — ADS |
| 19 | `sysmon_event_19` | 1 | WMI event filter |
| 20 | `sysmon_event_20` | 1 | WMI consumer |
| 21 | `sysmon_event_21` | 1 | WMI consumer → filter binding |

> Sysmon defaults do **not** emit all of these. EID 11 in particular is the second most
> heavily used group here (13 rules) and is easy to disable by leaving file-create events
> out of the config. Missing EIDs do not error — the dependent rules just never fire.

Confirm which event types are actually active on the host, rather than assuming the file
was applied:

```powershell
Sysmon64.exe -c
```

Confirm Sysmon events are arriving:

```bash
curl -sk -u "$CRED" 'https://localhost:9200/wazuh-archives-4.x-*/_count' \
  -H 'Content-Type: application/json' -d '{
    "query": {"bool": {"must": [
      {"exists": {"field": "data.win.system.eventID"}},
      {"term": {"data.win.system.channel": "Microsoft-Windows-Sysmon/Operational"}}
    ]}}}'
```

---

## 6. Custom Rules

The `rules/` directory holds 14 files — **13 active `.xml` and one `.disabled`**. A plain
`cp rules/*.xml` copies only the 13 active files, which is the intent.

```bash
sudo cp rules/*.xml /var/ossec/etc/rules/
sudo chown root:wazuh /var/ossec/etc/rules/*.xml
sudo chmod 640 /var/ossec/etc/rules/*.xml
```

The set totals **197 rules** across those 13 files.

### Validate before restarting

```bash
sudo /var/ossec/bin/wazuh-analysisd -t
```

This parses the whole rule tree and prints the thresholds plus any warning. On this
deployment it returns:

```
INFO: Rule tree threshold 'analysisd.rule_tree_memory_warning' set to 48509280 nodes:
      25% of 5921 MiB of physical memory, 32 bytes per node.
INFO: Rule tree threshold 'analysisd.rule_tree_memory_limit' set to 77614848 nodes:
      40% of 5921 MiB of physical memory, 32 bytes per node.
WARNING: (7621): The rule tree exceeded the warning threshold of 48509280 nodes while
      adding rule '100620' from 'etc/rules/local_rules_phase14.xml'.
```

A warning is a warning. Exceeding the **limit** aborts startup and analysisd will not run.

> **There is no "total rules enabled: N nodes" line in 4.14.10.** `ossec.log` never prints
> the loaded node count, so `grep "Total rules enabled"` returns nothing and proves nothing.
> `wazuh-analysisd -t` is the only way to see where the tree actually stands — its threshold
> lines plus any `(7621)` warning are the signal.
>
> **Treat the 40% limit as a hard wall.** One regex rule with many `|` alternatives on a
> field not already in the tree can add tens of millions of nodes. Rule `100500` added
> 29,558,098 by itself — 38% of the entire limit — and aborted startup. It was deleted.
> You cannot see node cost before loading, so add large PCRE rules one at a time and run
> `-t` after each.

Then restart and confirm analysisd stays up:

```bash
sudo systemctl restart wazuh-manager
sleep 45
sudo /var/ossec/bin/wazuh-control status | grep analysisd
sudo grep -a 'Ruleset loading' /var/ossec/logs/ossec.log | tail -3
```

> Use `systemctl restart wazuh-manager`, not `wazuh-control restart wazuh-analysisd`.
> The latter restarts the whole stack and drops collection for ~90 seconds.

---

## 7. Index Retention (ISM)

Disk fills faster than expected: the volume is at **77% (47 GB of 61 GB)** with archives
growing ~1 GB/day. Retention is not optional.

The deployment already has two policies:

| Policy | Applies to |
|---|---|
| `wazuh-alerts-90d` | `wazuh-alerts-*` — detection output, kept long enough for review |
| `wazuh-archives-14d` | `wazuh-archives-*` — raw events, large and bulky |

Check what is actually attached:

```bash
curl -sk -u "$CRED" 'https://localhost:9200/_plugins/_ism/explain/wazuh-archives-4.x-*' \
  | python3 -c "import sys,json;d=json.load(sys.stdin);[print('%-42s %s'%(k,(v or {}).get('policy_id'))) for k,v in d.items() if k!='total_managed_indices']"
```

> **Indices created before a policy is attached have `policy_id: null` and are never
> deleted.** ISM does not retroactively pick them up. Verified on this deployment:
> `wazuh-archives-4.x-2026.11.24` and `…2026.11.25` both report `policy=None`.
>
> For campaign evidence that must survive, that is the desired state — leave them detached.
>
> **Do not attach this policy to indices that hold campaign or evaluation evidence.** Leave
> those detached (`policy_id: null`). Check `_ism/explain` before running anything here.
>
> For anything that should age out, attach explicitly — and scope the pattern to indices
> created **after** the campaign. The 2–5 December evaluation data lives in
> `wazuh-archives-4.x-2026.12.*`; attaching to that whole glob starts deleting it around
> 16–19 December:
>
> ```bash
> # post-campaign indices only (20 Dec onward) - NOT the whole 2026.12.* glob
> curl -sk -u "$CRED" -X POST \
>   'https://localhost:9200/_plugins/_ism/add/wazuh-archives-4.x-2026.12.{20..31}*' \
>   -H 'Content-Type: application/json' -d '{"policy_id": "wazuh-archives-14d"}'
> ```
>
> `{20..31}` is shell brace expansion. If your shell passes it through literally, issue the
> request unquoted or send one request per index.

The ISM plugin answers on both `_plugins/_ism/...` and the legacy `_opendistro/_ism/...`
path — either works on 4.14.10.

---

## 8. Verification Checklist

| Check | Command | Pass |
|---|---|---|
| All services up | `systemctl status wazuh-indexer wazuh-manager wazuh-dashboard filebeat` | ✅ / ❌ |
| Indexer answers **with** auth | `curl -sk -u "$CRED" https://localhost:9200/_cluster/health` → 200 | ✅ / ❌ |
| Cluster yellow, not red | same call → `"status":"yellow"` | ✅ / ❌ |
| Agent active | Dashboard → Agents management | ✅ / ❌ |
| Event lag < 15 s | Discover → last event timestamp | ✅ / ❌ |
| 5140 flowing | count query on `data.win.system.eventID = 5140` | ✅ / ❌ |
| 5145 flowing | count query on `5145` | ✅ / ❌ |
| Sysmon EID 1 flowing | count query on channel `Sysmon/Operational`, EID `1` | ✅ / ❌ |
| Sysmon EID 11 flowing | count query on EID `11` | ✅ / ❌ |
| Rules parse cleanly | `wazuh-analysisd -t` → no `ERROR` | ✅ / ❌ |
| Rule tree under limit | `-t` → no `Ruleset loading aborted` | ✅ / ❌ |
| analysisd running after restart | `wazuh-control status \| grep analysisd` | ✅ / ❌ |
| `logall` off, `logall_json` on | `grep -E '<logall' /var/ossec/etc/ossec.conf` | ✅ / ❌ |
| Filebeat ships the archives | `grep -A5 'archives' /etc/filebeat/filebeat.yml` → `enabled: true` | ✅ / ❌ |
| Archives index is non-empty | `curl … /wazuh-archives-4.x-*/_count` → count > 0 | ✅ / ❌ |
| ISM attached to live indices | `_ism/explain/wazuh-alerts-4.x-*` | ✅ / ❌ |
| Dashboard reachable | browse `https://192.168.56.50` | ✅ / ❌ |

Field paths differ between indices — **archives use `data.win.system.eventID`, not
`win.system.eventID`**. The flat form returns 0 on archives (verified: 0 hits flat vs
342,408 nested on the same index).

---

## 9. Credentials

No passwords are stored in this repository. Each is set during deployment.

```bash
# Dashboard + indexer superuser
sudo cat /root/.wazuh_index_cred        # user:password, mode 600
```

Rotation commands for the indexer, dashboard, API (`wazuh`, `wazuh-wui`) and lab domain
accounts are in [`ENGAGEMENT-DOCUMENTATION.md`](./ENGAGEMENT-DOCUMENTATION.md) §1.2.1–1.2.3.

> Change the default `admin` password before first use. It is the single weakest point in
> the deployment, and it is what a management tunnel would expose if one is ever opened.

`.gitignore` already blocks `.env`, `*.pem`, `*.key`, `*.p12`, `*.pfx`, `*.jks`,
`*wazuh_index_cred*`, `secrets/` and `credentials*`. Do not commit key material regardless.

---

## Appendix — Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `analysisd` exits at startup | Rule tree exceeded the 40% limit | `wazuh-analysisd -t`, find the `(7621)` rule, remove that file |
| `curl` to `:9200` returns 401 | No `-u "$CRED"` | Every indexer call needs it |
| Cluster stuck yellow | Single node, replica shards unassignable | Expected — do not block on green |
| Agent active, zero custom alerts | 5140/5145 exclusion in the DC's local `ossec.conf` | Remove the clauses, `Restart-Service WazuhSvc` |
| Sysmon rules never fire | Config omits EID 11 (or 3/8/13/15/19–21) | Add those EIDs to `sysmon-goad.xml`, re-apply, then confirm with `Sysmon64.exe -c` |
| Archives queries return 0 | Flat `win.system.*` field path | Use `data.win.system.*` |
| Disk >95%, indexer read-only | Retention not attached to indices created earlier | Attach ISM; delete old indices to free space |
| Dashboard unreachable | Wrong start order | indexer → manager → filebeat → dashboard |
| `grep "Total rules enabled"` empty | No such log line in 4.14.10 | Use `wazuh-analysisd -t` |
