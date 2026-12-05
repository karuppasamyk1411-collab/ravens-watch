# Campaign evidence export

Read-only export of the Wazuh alerts supporting the 42 scored rows of `tests.csv`.

## Files

| File | Contents |
|---|---|
| `manifest.json` | export time, index snapshot, input hashes, tool hash |
| `evidence.jsonl` | one trimmed alert record per line, tagged with `test_id` |
| `rows.json` | per-row expected rules, exact counts, verdict |
| `matrix.json` / `matrix.md` | reconstructed TP/FN/FP/TN and metrics |
| `comparison.md` | export vs `tests.csv` vs documented matrix |

## Not exported

`full_log`, `data.win.eventdata`, command lines, hashes and internal IPs are excluded by design. Counts are exact; sample documents are capped at 40 per row.
