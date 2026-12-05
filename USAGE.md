# `wazuh_eval.py` — Usage

Self-contained confusion-matrix scorer for Wazuh alert validation. Reads a ground-truth CSV
of actions performed, matches each against the alerts Wazuh actually raised, and prints
TP / FP / FN / TN plus recall, precision, F1 and false-positive rate.

**Python 3.6+, standard library only — no `pip install`, no virtualenv, no dependencies.**

---

## 1. Requirements

- **Python 3.6+** — every import is stdlib
- **Read access** to Wazuh's `alerts.json`, or a copy of it
- Runs on the **Wazuh manager**, or on a workstation with the alert files copied over

Nothing is installed — `wazuh_eval.py` is one file. Copy it and run it.

If Python is missing: `apt install python3` (Debian), `dnf install python3` (RHEL),
`brew install python3` (macOS), `winget install Python.Python.3.12` (Windows).
Verify with `python3 --version`, or `py --version` on Windows.

---

## 2. Quick start

**Linux / macOS (on the Wazuh manager)**

```bash
# Defaults: tests.csv and the Linux alert path
python3 wazuh_eval.py score

# Explicit, including rotated archives
python3 wazuh_eval.py score --tests tests.csv \
    --alerts /var/ossec/logs/alerts/alerts.json "/var/ossec/logs/alerts/2026/*/*.json.gz"
```

**Windows** — the default `--alerts` path is Linux-only, so pass it explicitly:

```powershell
py wazuh_eval.py score --tests tests.csv --alerts C:\alerts\alerts.json
```

Live refresh: `python3 wazuh_eval.py score --watch 10`

---

## 3. Subcommands

| Subcommand | Purpose |
|---|---|
| `score` | Build the confusion matrix. **This is the default** if no subcommand is given |
| `add` | Append one test row to `tests.csv` by hand, after the fact |
| `run` | Execute a command, record its start/end automatically, append a row |

`score` is the default, so `wazuh_eval.py --tests tests.csv` is equivalent.

---

## 4. `score` — flag reference

| Flag | Default | Meaning |
|---|---|---|
| `--tests` | `tests.csv` | Path to the ground-truth CSV |
| `--alerts` | `/var/ossec/logs/alerts/alerts.json` | Alert NDJSON file(s). Accepts `.json.gz` and globs. Multiple values allowed |
| `--rules` | `100100-100399` | Rule-ID range to score, e.g. `100100-100699`. `all` disables the filter |
| `--min-level` | `0` | Ignore alerts below this level |
| `--agent` | *(none)* | Filter to these agent names or IPs. Case-insensitive; accepts several |
| `--attacker-ip` | *(none)* | Source IP(s) of attack traffic. Alerts mentioning them outside a test window are not counted as false positives |
| `--pad` | `300` | Seconds added to **each side** of a test window |
| `--partial-as-tp` | off | Count a wrong-custom-rule hit as TP instead of FN |
| `--since` | *(none)* | Override the start of the alert scope (ISO 8601) |
| `--until` | *(none)* | Override the end of the alert scope (ISO 8601) |
| `--watch` | *(none)* | Re-score every N seconds — live dashboard |
| `--top` | `15` | Top-N noisy rules listed in the summary |
| `--out-csv` | *(none)* | Write per-test results to a CSV file |
| `--out-json` | *(none)* | Write the full result set to a JSON file |

```bash
python3 wazuh_eval.py score --tests tests.csv --rules 100100-100699 --agent KINGSLANDING \
    --attacker-ip 192.168.56.3 --pad 120 --out-csv results.csv --out-json results.json
```

Example output:

```
Wazuh detection scorecard  -  2026-12-05 01:19:07
alerts in scope: 570461 (rules 100100-100699, level >= 0)   tests: 48   window pad: +/-120s

                    Alert fired   No alert
  Malicious tests   TP 27         FN 5
  Benign tests      FP 9          TN 1
  (2 partial: a custom rule fired but not the expected one; counted as FN)

  Recall/detection rate 84.4%    Precision 75.0%    F1 79.4%
  False-positive rate   90.0%    Specificity 10.0%  Accuracy 66.7%
  Alert-level precision 1.0%  (5728 attack, 108 unplanned-attack, 48 benign-test, 564596 noise alerts)
  (excluded, not scored: 7,18,30,35,41,47)
```

A `PARTIAL` is a malicious row where *a* custom rule fired, but not the one listed in
`expected_rules`. It is counted as FN by default — use `--partial-as-tp` to count it as TP.

---

## 5. `add` — flag reference

| Flag | Default | Meaning |
|---|---|---|
| `--label` | **required** | `malicious` or `benign` |
| `--technique` | empty | Free-text description, e.g. `"DCSync"` |
| `--mitre` | empty | MITRE ATT&CK ID, e.g. `T1003.006` |
| `--host` | empty | Wazuh agent name or IP |
| `--start` | now | Window start, ISO 8601 |
| `--end` | same as `--start` | Window end, ISO 8601 |
| `--expect` | *(none)* | Expected rule IDs. Several allowed. Omit only for a known gap |
| `--notes` | empty | Free text |
| `--id` | auto | Row ID; generated if omitted |
| `--tests` | `tests.csv` | CSV to append to |

```bash
python3 wazuh_eval.py add \
    --label malicious \
    --technique "DCSync" \
    --mitre T1003.006 \
    --host KINGSLANDING \
    --expect 100102 \
    --start "2026-12-03T10:00:00+00:00" \
    --end   "2026-12-03T10:00:05+00:00" \
    --notes "secretsdump -just-dc as vagrant"
```

`add` cannot set `label=excluded` — write that into the `label` column by hand.

---

## 6. `run` — flag reference

| Flag | Default | Meaning |
|---|---|---|
| *(same as `add`)* | | `--label`, `--technique`, `--mitre`, `--host`, `--expect`, `--notes`, `--id`, `--tests` |
| `--settle` | `0` | Seconds to wait after the command finishes before closing the window |
| `--` | — | Everything after this is the command to execute |

```bash
python3 wazuh_eval.py run \
    --label malicious \
    --technique "Kerberoasting" \
    --host KINGSLANDING \
    --expect 100101 \
    -- python3 GetUserSPNs.py -request sevenkingdoms.local/jon.snow
```

Timestamps are recorded automatically and one row is appended to `tests.csv`.

> **⚠️ WARNING — `run` is only valid on the machine running the script.**
>
> `run` uses `subprocess`. It executes the command **wherever the script is running**, which is
> normally the Linux Wazuh manager. A Windows-side action such as
> `net use \\HOST\SYSVOL` will not work there — it fails as a shell error, not as a test.
>
> For anything that must execute on a DC, run the command at the DC and record the window
> afterwards with `add --start ... --end ...`. `run` is suitable only for commands that
> genuinely belong on the host executing the script (indexer queries, `journalctl`, `curl`).

---

## 7. `tests.csv` format

Nine columns, in this order:

| Column | Values |
|---|---|
| `id` | Integer, unique per row |
| `label` | `malicious` / `benign` / `excluded` |
| `technique` | Free text |
| `mitre` | MITRE ATT&CK ID, or empty |
| `host` | Wazuh agent name or IP; matched case-insensitively |
| `start` | ISO 8601 with timezone (`+00:00` or `Z`) |
| `end` | ISO 8601 with timezone; may equal `start` |
| `expected_rules` | Semicolon-separated rule IDs (`100102;100103`), or `none` |
| `notes` | Free text; must be quoted if it contains a comma |

`expected_rules=none` marks a known gap — no custom rule exists. Such a row is always scored
FN, which keeps the gap visible instead of passing as TN.

Example row:

```
10,malicious,DCSync DRSUAPI,T1003.006,KINGSLANDING,2026-11-25T00:52:01+00:00,2026-11-25T00:56:52+00:00,100102,RAW-EID4662 x67
```

---

## 8. Common errors

| Symptom | Cause | Fix |
|---|---|---|
| `warning: alerts file not found` on every run, `alerts in scope: 0` | default `--alerts` is the Linux path; Windows/macOS has no `/var/ossec` | pass `--alerts <your path>` explicitly |
| `tests: 0`, or `label must be malicious\|benign\|excluded` | malformed CSV — usually an unquoted comma in `technique` or `notes` | quote the offending field, then confirm every row has exactly 9 fields |
| Every row scores FN, `alerts in scope: 0` | `--since`/`--until` or the test windows fall outside the alert file's range | widen the range, or pass the rotated `.json.gz` files too |
| All malformed rows, `Permission denied` on the alert file | `alerts.json` is `0640 wazuh:wazuh`; you are not `wazuh` or root | run with `sudo`, or copy the file to a path you can read |
| Matrix never changes however you edit | two copies of `tests.csv` — see §10 | confirm which copy is read, then sync |

---

## 9. Platform notes

| | Linux | macOS | Windows |
|---|---|---|---|
| Interpreter | `python3` | `python3` | `py` or `python` (**not** `python3`) |
| Path separator | `/` | `/` | `\` (quote paths containing spaces) |

```bash
python3 wazuh_eval.py score --alerts /var/ossec/logs/alerts/alerts.json   # Linux/macOS
```
```powershell
py wazuh_eval.py score --alerts "C:\Users\me\alerts.json"                 # Windows
```

---

## 10. The two-copy trap

> **⚠️ WARNING — the scorer reads `tests.csv` relative to *its own* working directory.**
>
> On a typical setup there are two copies of the same file. You edit
> `C:\...\wazuh-eval\tests.csv` on Windows; the scorer reads `/home/vagrant/tests.csv` on the
> manager. Editing the Windows copy changes nothing — the matrix will not move, every re-run
> looks identical, and the code looks broken when it is not. This cost hours of wasted
> debugging during the engagement that produced this tool.

**Check which copy is read**, before concluding anything is broken:

```bash
ssh vagrant@192.168.56.50 md5sum /home/vagrant/tests.csv   # what the scorer sees
md5sum tests.csv                                           # what you edited
```

If they differ, sync and re-verify — both values must match before you score:

```bash
scp tests.csv vagrant@192.168.56.50:/home/vagrant/tests.csv
md5sum tests.csv && ssh vagrant@192.168.56.50 md5sum /home/vagrant/tests.csv

python3 wazuh_eval.py score --tests tests.csv --alerts /var/ossec/logs/alerts/alerts.json
```

Related trap: `--tests` resolves against the **current working directory**, not the script's
location. Run from the directory holding both files, or pass an absolute `--tests` path.
