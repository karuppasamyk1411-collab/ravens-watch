# wazuh-eval

**Wazuh detection-engineering evaluation kit for Active Directory lab environments.**

Built and validated against [GOAD](https://github.com/Orange-Cyberdefense/GOAD) (`sevenkingdoms.local`), but the scorer and CSV format work against any Wazuh deployment.

> **⚠ PRIVATE REPO REQUIRED** — `ENGAGEMENT-DOCUMENTATION.md` contains lab credentials. Keep this repository private.

---

## What's here

| File | Purpose |
|------|---------|
| `wazuh_eval.py` | Confusion-matrix scorer — reads Wazuh `alerts.json` and a ground-truth CSV, outputs TP/FP/FN/TN + metrics |
| `tests.csv` | Ground-truth test log — one row per attack or benign action performed in the lab |
| `ATTACK-COMMAND-MATRIX.md` | Full attack runbook: 185 rules × 28 technique sections, every MITRE ID covered or gapped |
| `RULE-PATCHES.md` | Per-phase rule-change log with before/after alert counts |
| `ENGAGEMENT-DOCUMENTATION.md` | Environment facts, credentials, audit-policy measurements, final confusion matrix |

---

## Requirements

- Python **3.6+** — no third-party packages needed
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
# Custom rules only (default)
python3 wazuh_eval.py score --rules 100100-100399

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
    --expect 100610 \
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
| Wazuh manager | 192.168.56.50 | Ubuntu 22.04, Wazuh 4.14 |
| KINGSLANDING | 192.168.56.10 | DC01, Windows Server 2019 |
| WINTERFELL | 192.168.56.11 | DC02 |
| MEEREEN | 192.168.56.12 | DC03 |
| CASTELBLACK | 192.168.56.22 | SRV02 |
| BRAAVOS | 192.168.56.23 | SRV03 |
| Attacker | 192.168.56.3 | Ubuntu 22.04, impacket 0.13.1 |

---

## Final eval results (2026-12-03)

| Metric | Value |
|--------|-------|
| TP | 25 |
| FN | 5 |
| FP | 8 |
| TN | 2 |
| **Recall** | **83.3%** |
| False-positive rate | 80.0% |
| F1 | 79.4% |
| Background alert rate | 988 alerts/hour (rule 100353 baseline) |

Remaining gaps: ESC7 (pending `auditpol` for Certification Services), Diamond ticket (structurally undetectable at the host level), 13 commandLine/named-pipe rules blocked by rule-tree node limit on 5.8 GB VM.

---

## Rule tree node limit

Wazuh's analysisd allocates 25% of RAM for a DFA rule tree. On 5.8 GB RAM:

- **Hard limit:** 77,614,899 nodes
- **Cost per rule:** normal field-match rules add a few hundred nodes (safe). Regex rules with many `|` alternatives on fields not already in the tree can add 28–30 M nodes each.
- **Fix:** increase VM RAM to 8 GB to load the remaining commandLine/named-pipe rules (100500–100531, 100610–100650).

---

## Porting to another Wazuh deployment

1. Copy `wazuh_eval.py` — no installation needed.
2. Create a new `tests.csv` for your environment using `wazuh_eval.py add` or `run`.
3. Run `wazuh_eval.py score --alerts <path>` pointing at your alert file.
4. Rule IDs in `expected_rules` should match your deployment's custom rule numbering.

---

## Licence

MIT. Lab environment only. Do not run attack commands outside authorised test environments.
