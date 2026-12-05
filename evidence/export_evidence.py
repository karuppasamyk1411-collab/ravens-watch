#!/usr/bin/env python3
"""
export_evidence.py - READ-ONLY evidence exporter for the 48-row validation campaign.

Queries wazuh-alerts-4.x-* for the alerts that support each scored row of tests.csv,
exports a minimal sanitised record per alert, reconstructs the confusion matrix,
and compares the result against tests.csv.

SAFETY
  * Read-only. Only _search is called. No index, document or setting is modified.
  * Writes only inside --out (default /tmp/evidence).
  * Does NOT touch wazuh-monitoring-*, wazuh-states-*, or any inventory index.

WHAT IS EXPORTED  (provenance grade only)
  timestamp, rule.id, rule.level, rule.description, rule.groups, rule.mitre,
  agent.id, agent.name, data.win.system.eventID, data.win.system.channel,
  and the hit's _index / _id.

WHAT IS DELIBERATELY NOT EXPORTED
  full_log, data.win.eventdata, command lines, hashes, internal IPs.
  These carry credentials and infrastructure detail that a public repo must not hold.
"""
import argparse
import base64
import csv
import datetime as dt
import gzip
import hashlib
import json
import os
import re
import ssl
import sys
import urllib.request

ES = "https://localhost:9200"
CRED_FILE = "/root/.wazuh_index_cred"
ALERT_WILDCARD = "wazuh-alerts-4.x-*"

KEEP_SOURCE = [
    "timestamp",
    "rule.id", "rule.level", "rule.description", "rule.groups", "rule.mitre",
    "agent.id", "agent.name",
    "data.win.system.eventID", "data.win.system.channel",
]

# --- redaction -------------------------------------------------------------
# NOTE: rule.description interpolates $(field) values from the ORIGINAL event,
# so it can carry accounts and addresses even though we never fetch eventdata.
# Redaction therefore runs over every exported string, description included.
RE_IPV4 = re.compile(r"\b(?:10|127|172|192)\.\d{1,3}\.\d{1,3}\.\d{1,3}\b")
RE_IPV6 = re.compile(r"\b(?:fe80|fec0|fc|fd|2001:db8)[0-9a-f:]*:[0-9a-f:]+\b|"
                     r"\b(?=[0-9a-f:]{6,}::)[0-9a-f:]{4,}\b", re.I)
RE_HEX = re.compile(r"\b[0-9a-fA-F]{32,}\b")
RE_UPN = re.compile(r"\b[A-Za-z0-9._-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
# only DOMAIN\account for short, ALL-CAPS domain prefixes; Windows paths
# (C:\Program Files\..., C:\Windows\...) must survive intact or descriptions become unreadable
RE_DOMUSER = re.compile(r"\b[A-Z][A-Z0-9]{2,14}\\\\(?!Program|Windows|Users|System32|Temp|"
                        r"ProgramData|inetpub|.*\s)[A-Za-z0-9._$-]{2,32}\b")


class ESClient:
    def __init__(self):
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        self.ctx = ctx
        cred = open(CRED_FILE).read().strip()
        self.auth = "Basic " + base64.b64encode(cred.encode()).decode()

    def search(self, index, body):
        req = urllib.request.Request(
            "%s/%s/_search" % (ES, index),
            data=json.dumps(body).encode(),
            method="POST",
        )
        req.add_header("Authorization", self.auth)
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, context=self.ctx, timeout=120) as r:
            return json.loads(r.read())

    def cat_indices(self, pattern):
        req = urllib.request.Request(
            "%s/_cat/indices/%s?h=index,docs.count,store.size&format=json&s=index" % (ES, pattern)
        )
        req.add_header("Authorization", self.auth)
        with urllib.request.urlopen(req, context=self.ctx, timeout=60) as r:
            return json.loads(r.read())


def iso(s):
    s = s.strip().replace("Z", "+00:00")
    return s if "+" in s[10:] else s + "+00:00"


def window(row, pad):
    a = dt.datetime.fromisoformat(iso(row["start"])) - dt.timedelta(seconds=pad)
    b = dt.datetime.fromisoformat(iso(row["end"])) + dt.timedelta(seconds=pad)
    return a.isoformat(), b.isoformat()


def dig(doc, path):
    cur = doc
    for part in path.split("."):
        if not isinstance(cur, dict):
            return None
        cur = cur.get(part)
    return cur


def redact(value):
    if isinstance(value, str):
        value = RE_IPV6.sub("[internal-ipv6]", value)
        value = RE_IPV4.sub("[internal-ip]", value)
        value = RE_UPN.sub("[upn]", value)
        value = RE_DOMUSER.sub("[domain-account]", value)
        value = RE_HEX.sub("[redacted-hex]", value)
        return value
    if isinstance(value, list):
        return [redact(v) for v in value]
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items()}
    return value


def trim(hit):
    src = hit.get("_source", {})
    out = {"index": hit.get("_index"), "doc_id": hit.get("_id")}
    for f in KEEP_SOURCE:
        v = dig(src, f)
        if v is not None:
            out[f] = redact(v)
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tests", default="tests.csv")
    ap.add_argument("--out", default="/tmp/evidence")
    ap.add_argument("--pad", type=int, default=120)
    ap.add_argument("--sample", type=int, default=40,
                    help="max alert documents exported per row (counts are always exact)")
    ap.add_argument("--include-window-context", action="store_true",
                    help="for rows with no expected rule, add a rule-count histogram")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    es = ESClient()

    rows = list(csv.DictReader(open(args.tests, encoding="utf-8", errors="replace")))
    scored = [r for r in rows if r["label"] in ("malicious", "benign")]
    excluded = [r for r in rows if r["label"] == "excluded"]

    # ---- provenance: index snapshot at export time
    indices = es.cat_indices(ALERT_WILDCARD)
    manifest = {
        "exported_utc": dt.datetime.utcnow().isoformat() + "Z",
        "tool": "export_evidence.py",
        "tool_sha256": hashlib.sha256(open(__file__, "rb").read()).hexdigest(),
        "endpoint": ES,
        "index_pattern": ALERT_WILDCARD,
        "pad_seconds": args.pad,
        "tests_csv": os.path.abspath(args.tests),
        "tests_csv_sha256": hashlib.sha256(open(args.tests, "rb").read()).hexdigest(),
        "rows_total": len(rows),
        "rows_scored": len(scored),
        "rows_excluded": [r["id"] for r in excluded],
        "indices_at_export": indices,
        "note": "Read-only. full_log and eventdata are NOT exported.",
    }

    ev_path = os.path.join(args.out, "evidence.jsonl")
    results = []

    with open(ev_path, "w", encoding="utf-8") as ev:
        for r in scored:
            rules = [x.strip() for x in (r["expected_rules"] or "").split(";")
                     if x.strip() and x.strip() != "none"]
            a, b = window(r, args.pad)
            host = r["host"].lower()          # keyword field is lowercase
            rec = {
                "test_id": r["id"], "label": r["label"], "technique": r["technique"],
                "mitre": r["mitre"], "host": r["host"],
                "window_start": a, "window_end": b,
                "expected_rules": rules,
                "total_alerts": 0, "rule_counts": {}, "sample_exported": 0,
            }

            if rules:
                body = {
                    "size": args.sample,
                    "track_total_hits": True,
                    "_source": KEEP_SOURCE,
                    "query": {"bool": {"filter": [
                        {"term": {"agent.name": host}},
                        {"range": {"timestamp": {"gte": a, "lte": b}}},
                        {"terms": {"rule.id": rules}},
                    ]}},
                    "aggs": {"byrule": {"terms": {"field": "rule.id", "size": 50}}},
                }
                d = es.search(ALERT_WILDCARD, body)
                rec["total_alerts"] = d["hits"]["total"]["value"]
                rec["rule_counts"] = {x["key"]: x["doc_count"]
                                      for x in d["aggregations"]["byrule"]["buckets"]}
                for hit in d["hits"]["hits"]:
                    ev.write(json.dumps({"test_id": r["id"], **trim(hit)},
                                        sort_keys=True) + "\n")
                    rec["sample_exported"] += 1
            elif args.include_window_context:
                body = {
                    "size": 0, "track_total_hits": True,
                    "query": {"bool": {"filter": [
                        {"term": {"agent.name": host}},
                        {"range": {"timestamp": {"gte": a, "lte": b}}},
                    ]}},
                    "aggs": {"byrule": {"terms": {"field": "rule.id", "size": 15}}},
                }
                d = es.search(ALERT_WILDCARD, body)
                rec["total_alerts"] = d["hits"]["total"]["value"]
                rec["context_rule_counts"] = {
                    x["key"]: x["doc_count"]
                    for x in d["aggregations"]["byrule"]["buckets"]}

            hit = rec["total_alerts"] > 0
            if r["label"] == "malicious":
                rec["verdict"] = "TP" if hit else "FN"
            else:
                rec["verdict"] = "FP" if hit else "TN"
            results.append(rec)
            print("  %-3s %-9s %-34s %-4s n=%d"
                  % (r["id"], r["label"], r["technique"][:34], rec["verdict"],
                     rec["total_alerts"]), flush=True)

    # ---- matrix
    tp = sum(1 for x in results if x["verdict"] == "TP")
    fn = sum(1 for x in results if x["verdict"] == "FN")
    fp = sum(1 for x in results if x["verdict"] == "FP")
    tn = sum(1 for x in results if x["verdict"] == "TN")

    def pct(n, d):
        return round(100.0 * n / d, 1) if d else 0.0

    matrix = {
        "TP": tp, "FN": fn, "FP": fp, "TN": tn,
        "recall_pct": pct(tp, tp + fn),
        "precision_pct": pct(tp, tp + fp),
        "fpr_pct": pct(fp, fp + tn),
        "specificity_pct": pct(tn, fp + tn),
        "accuracy_pct": pct(tp + tn, tp + fn + fp + tn),
        "f1": round(2.0 * tp / (2 * tp + fp + fn), 3) if tp else 0.0,
        "scored_rows": len(results),
    }
    json.dump(matrix, open(os.path.join(args.out, "matrix.json"), "w"), indent=1)
    json.dump(results, open(os.path.join(args.out, "rows.json"), "w"), indent=1)
    json.dump(manifest, open(os.path.join(args.out, "manifest.json"), "w"), indent=1)

    with open(os.path.join(args.out, "matrix.md"), "w", encoding="utf-8") as f:
        f.write("# Reconstructed confusion matrix\n\n")
        f.write("Derived from live `%s` indices at %s, pad +/-%ds.\n\n"
                % (ALERT_WILDCARD, manifest["exported_utc"], args.pad))
        f.write("```\n              Alert fired   No alert\n")
        f.write("Malicious     TP %-11d FN %d\n" % (tp, fn))
        f.write("Benign        FP %-11d TN %d\n```\n\n" % (fp, tn))
        f.write("| Metric | Value |\n|---|---|\n")
        for k in ("recall_pct", "precision_pct", "fpr_pct", "specificity_pct",
                  "accuracy_pct", "f1"):
            f.write("| %s | %s |\n" % (k, matrix[k]))

    print("\n=== RECONSTRUCTED ===")
    print("  TP %d  FN %d / FP %d  TN %d" % (tp, fn, fp, tn))
    print("  recall %.1f%%  precision %.1f%%  FPR %.1f%%"
          % (matrix["recall_pct"], matrix["precision_pct"], matrix["fpr_pct"]))

    # ---- comparison against the documented figures
    DOC = {"TP": 27, "FN": 5, "FP": 9, "TN": 1}
    with open(os.path.join(args.out, "comparison.md"), "w", encoding="utf-8") as f:
        f.write("# Export vs tests.csv vs documented matrix\n\n")
        f.write("| | exported | documented | match |\n|---|---|---|---|\n")
        for k in ("TP", "FN", "FP", "TN"):
            f.write("| %s | %d | %d | %s |\n"
                    % (k, matrix[k], DOC[k], "YES" if matrix[k] == DOC[k] else "**NO**"))
        f.write("\n## Per-row detail\n\n| id | label | technique | expected | fired | n | verdict |\n")
        f.write("|---|---|---|---|---|---|---|\n")
        for x in results:
            f.write("| %s | %s | %s | %s | %s | %d | %s |\n"
                    % (x["test_id"], x["label"], x["technique"][:40],
                       ";".join(x["expected_rules"]) or "none",
                       ";".join("%s x%d" % (k, v) for k, v in x["rule_counts"].items()) or "-",
                       x["total_alerts"], x["verdict"]))

    with open(os.path.join(args.out, "README.md"), "w", encoding="utf-8") as f:
        f.write("# Campaign evidence export\n\n")
        f.write("Read-only export of the Wazuh alerts supporting the %d scored rows of "
                "`tests.csv`.\n\n" % len(results))
        f.write("## Files\n\n")
        f.write("| File | Contents |\n|---|---|\n")
        f.write("| `manifest.json` | export time, index snapshot, input hashes, tool hash |\n")
        f.write("| `evidence.jsonl` | one trimmed alert record per line, tagged with `test_id` |\n")
        f.write("| `rows.json` | per-row expected rules, exact counts, verdict |\n")
        f.write("| `matrix.json` / `matrix.md` | reconstructed TP/FN/FP/TN and metrics |\n")
        f.write("| `comparison.md` | export vs `tests.csv` vs documented matrix |\n\n")
        f.write("## Not exported\n\n")
        f.write("`full_log`, `data.win.eventdata`, command lines, hashes and internal IPs "
                "are excluded by design. Counts are exact; sample documents are capped at %d "
                "per row.\n" % args.sample)

    # ---- sanitisation self-check (runs over the evidence file ONLY,
    #      excluding manifest/README which legitimately name the fields we omit)
    blob = open(ev_path, encoding="utf-8").read()
    findings = {
        "internal_ipv4_hits": len(RE_IPV4.findall(blob)),
        "internal_ipv6_hits": len(RE_IPV6.findall(blob)),
        "upn_hits": len(RE_UPN.findall(blob)),
        "domain_account_hits": len(RE_DOMUSER.findall(blob)),
        "long_hex_hits": len(RE_HEX.findall(blob)),
        "full_log_present": '"full_log"' in blob,
        "eventdata_present": '"eventdata"' in blob or "win.eventdata" in blob,
        "bytes": os.path.getsize(ev_path),
        "records": blob.count("\n"),
    }
    json.dump(findings, open(os.path.join(args.out, "sanitise-check.json"), "w"), indent=1)
    print("\n=== sanitisation self-check (evidence.jsonl only) ===")
    leaks = 0
    for k, v in findings.items():
        if isinstance(v, int) and k.endswith("_hits") and v:
            leaks += v
        print("  %-22s %s" % (k, v))
    print("  %-22s %s" % ("LEAK TOTAL", "CLEAN" if leaks == 0 else "%d HIT(S)" % leaks))


if __name__ == "__main__":
    main()
