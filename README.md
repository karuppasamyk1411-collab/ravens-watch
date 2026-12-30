# wazuh-eval

**Wazuh detection-engineering evaluation kit for Active Directory lab environments.**

Built and validated against [GOAD](https://github.com/Orange-Cyberdefense/GOAD) (`sevenkingdoms.local`), but the scorer and CSV format work against any Wazuh deployment.

> **Lab-scoped material.** Credentials were scrubbed from the working tree and from git history;
> the docs describe *where* a password lives, never its value. Lab IPs are shown as placeholders
> (`<wazuh-host>`, `<dc01-ip>`, `<attacker-ip>`, `<lab-subnet>`) — substitute your own addresses.

> **📁 Evidence is included.** [`evidence/`](./evidence/) holds a read-only export of the 297
> Wazuh alerts that support the 42 scored rows of `tests.csv`, plus the reconstructed matrix.
> The confusion matrix below can be re-derived from those files without access to the lab.

---

## What's here

| File | Purpose |
|------|---------|
| `wazuh_eval.py` | Confusion-matrix scorer — reads Wazuh `alerts.json` and a ground-truth CSV, outputs TP/FP/FN/TN + metrics |
| `tests.csv` | Ground-truth test log — one row per attack or benign action performed in the lab |
| `evidence/` | **Sanitised alert export** + reconstructed matrix, per-row counts, export manifest |
| `docs/TECHNICAL-WRITEUP.md` | Deep write-up: environment, rule development, campaign, metrics, gaps |
| `docs/ATTACK-COMMAND-MATRIX.md` | Full attack runbook: 162 technique sections with telemetry and verdicts |
| `docs/RULE-PATCHES.md` | Per-phase rule-change log with before/after alert counts |
| `docs/ENGAGEMENT-DOCUMENTATION.md` | Environment facts, audit-policy measurements, canonical matrix |
| `docs/GOAD-LAB-REBUILD.md` | Lab rebuild guide: VM topology, Vagrantfiles, rebuild steps, access cheat-sheet, cleanup record |

---

## Requirements

- Python **3.7+** — no third-party packages needed
- Read access to Wazuh's `alerts.json` (default: `/var/ossec/logs/alerts/alerts.json`)
- Run the scorer **on the Wazuh manager** or copy the alert log to your workstation

---

## Quick start

### Score the current state

```bash
# On the Wazuh manager (default alert path)
python3 wazuh_eval.py score --tests tests.csv

# Against a local copy, or multiple rotated archives
python3 wazuh_eval.py score \
    --tests tests.csv \
    --alerts /var/ossec/logs/alerts/alerts.json \
              "/var/ossec/logs/alerts/2026/*/*.json.gz"
```

### Live dashboard (refreshes every 10 seconds)

```bash
python3 wazuh_eval.py score --tests tests.csv --watch 10
```

### Score a specific rule range

```bash
# Custom rules only (default covers the full custom range)
python3 wazuh_eval.py score --rules 100100-100625

# All rules
python3 wazuh_eval.py score --rules all
```

### Export results

```bash
python3 wazuh_eval.py score \
    --out-csv results.csv \
    --out-json results.json
```

---

## Adding test cases

### Manually (after the fact)

```bash
python3 wazuh_eval.py add \
    --label malicious \
    --technique "DCSync" \
    --mitre T1003.006 \
    --host KINGSLANDING \
    --expect 100102 \
    --start "2026-12-03T10:00:00+00:00" \
    --end   "2026-12-03T10:00:05+00:00"
```

### Automatically (wrap a command)

```bash
python3 wazuh_eval.py run \
    --label malicious \
    --technique "Kerberoasting" \
    --mitre T1558.003 \
    --host KINGSLANDING \
    --expect 100101 \
    -- python3 GetUserSPNs.py -request sevenkingdoms.local/jon.snow
```

This records start and end time automatically and appends a row to `tests.csv`.

---

## CSV format

```
id, label, technique, mitre, host, start, end, expected_rules, notes
```

| Column | Values |
|--------|--------|
| `label` | `malicious` / `benign` / `excluded` |
| `expected_rules` | Rule IDs to match (semicolons). `none` = known gap, always FN |
| `host` | Wazuh agent name (case-insensitive) or IP |
| `start` / `end` | ISO-8601 with timezone (`+00:00` or `Z`) |

---

## Lab topology (GOAD sevenkingdoms.local)

| Host | IP | Role |
|------|----|------|
| Wazuh manager | `<wazuh-host>` | Ubuntu 22.04, Wazuh 4.14 |
| KINGSLANDING | `<dc01-ip>` | DC01, Windows Server 2019 |
| WINTERFELL | `<dc02-ip>` | DC02 |
| MEEREEN | `<dc03-ip>` | DC03 |
| CASTELBLACK | `<srv02-ip>` | SRV02 |
| BRAAVOS | `<srv03-ip>` | SRV03 |
| Attacker | `<attacker-ip>` | Ubuntu 22.04, impacket 0.13.1 |

---

## Final eval results (2026-12-05)

Reproduced from [`evidence/`](./evidence/) — see `evidence/matrix.md` and `evidence/comparison.md`.

| Metric | Value |
|--------|-------|
| Scored rows | 42 of 48 (6 excluded) |
| TP | 27 |
| FN | 5 |
| FP | 9 |
| TN | 1 |
| **Recall** | **84.4%** |
| Precision | 75.0% |
| False-positive rate | 90.0% |
| F1 | 79.4% |
| Background alert rate | 988 alerts/hour (rule 100353 baseline) |

The same campaign scored on an earlier 45-row set gave TP 25 / recall 83.3%; the progression
and the two excluded rows are documented in `docs/TECHNICAL-WRITEUP.md` §6.5. Recall is not
comparable across row counts — the denominators differ (30 vs 32 malicious).

Remaining gaps: ESC7 (PKI objects carry no SACL in this estate), machine-account DCSync
(negated by design in `100102`), silver ticket (no detector built), and `100131`'s SYSVOL
false positives (needs a volume gate, not a permission gate).

---

## Rule tree node limit

Wazuh's analysisd allocates 40% of physical RAM to a DFA rule tree, at 32 bytes per node. On this 5.9 GB VM:

- **Top-level rules:** normal field-match rules add a few hundred nodes (safe). Regex rules with many `|` alternatives on fields not already in the tree can add 28–30 M nodes each.
- **Measured:** warning at 48,509,280 nodes, hard limit 77,614,848 (32 B/node).
- **Fix:** increase VM RAM to 8 GB — both thresholds scale with physical memory.

---

## Verifying the numbers without the lab

The 84.4% matrix is independently checkable from this repo alone:

1. `evidence/manifest.json` — export timestamp, full index snapshot, SHA256 of `tests.csv` and of the exporter.
2. `evidence/rows.json` — for each scored row: expected rule IDs, exact alert counts, and the derived verdict.
3. `evidence/matrix.json` — TP/FN/FP/TN recomputed from those counts.
4. `evidence/comparison.md` — per-row table: export vs `tests.csv` vs the documented matrix.
5. `evidence/sanitise-check.json` — machine-readable proof that no `full_log`, `eventdata`, IP, UPN or hash survived the export.

> **The `tests.csv` hash is line-ending dependent.** The SHA256 recorded in
> `manifest.json` (`f69cb846…`) was computed on a Windows checkout, where the file has
> CRLF endings. A Linux clone checks the file out with LF and hashes to `093d9fa3…`
> instead. On Linux, run `dos2unix tests.csv` before verifying — otherwise the checksum
> "fails" on a file that is byte-identical apart from the line endings.

To re-derive the matrix yourself, count `rows.json` entries with `verdict == "TP"` etc.:

```bash
python3 -c "import json,collections;r=json.load(open('evidence/rows.json'));\
print(collections.Counter(x['verdict'] for x in r))"
# Counter({'TP': 27, 'FP': 9, 'FN': 5, 'TN': 1})
```

The exporter itself (`evidence/export_evidence.py` in `docs/TECHNICAL-WRITEUP.md` §17, or the
staged copy) re-runs against any Wazuh that still holds the alert indices.

### What the export does not contain

No `full_log`, no `data.win.eventdata`, no command lines, no internal IPs, no account UPNs, no
hashes. Only provenance-grade fields: `timestamp`, `rule.id`, `rule.level`, `rule.description`,
`rule.groups`, `rule.mitre`, `agent.id`, `agent.name`, the Windows `eventID` and channel, and
the document `_id`. Alert **counts are exact**; sample documents are capped at 40 per row.

> Note: Wazuh interpolates `$(field)` values into `rule.description`, so descriptions can carry
> account and address detail even when `eventdata` is never fetched. The exporter redacts UPNs,
> IPv6, IPv4 and `DOMAIN\user` before writing. `sanitise-check.json` records the result.

---

## Porting to another Wazuh deployment

1. Copy `wazuh_eval.py` — no installation needed.
2. Create a new `tests.csv` for your environment using `wazuh_eval.py add` or `run`.
3. Run `wazuh_eval.py score --alerts <path>` pointing at your alert file.
4. Rule IDs in `expected_rules` should match your deployment's custom rule numbering.
5. Copy `rules/*.xml` into `/var/ossec/etc/rules/` and validate with `wazuh-analysisd -t`.

---

## Licence

MIT. Lab environment only. Do not run attack commands outside authorised test environments.
