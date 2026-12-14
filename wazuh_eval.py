#!/usr/bin/env python3
"""
wazuh_eval.py - score Wazuh detections live as TP / FP / FN / TN.

Ground truth comes from a tests CSV (one row per action you performed, labelled
malicious or benign, with its time window and the rule IDs you expect).
Alerts come straight from Wazuh's alerts.json (and rotated .json.gz files), so
every run, or every --watch tick, recomputes the matrix from current data.

Subcommands
  score  build the confusion matrix + metrics (default)
  run    execute a command and log its start/end as a test row automatically
  add    append a test row by hand

No third-party dependencies. Python 3.7+.
"""
import argparse
import csv
import glob
import gzip
import json
import os
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone

DEFAULT_ALERTS = "/var/ossec/logs/alerts/alerts.json"
FIELDS = ["id", "label", "technique", "mitre", "host", "start", "end",
          "expected_rules", "notes"]


# ---------------------------------------------------------------- time ------
def parse_ts(value):
    """Parse ISO-8601 / Wazuh timestamps to aware UTC. Naive = local time."""
    s = value.strip().replace(" ", "T", 1)
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    m = re.match(r"^(.*T\d\d:\d\d(?::\d\d(?:\.\d+)?)?)([+-]\d\d):?(\d\d)$", s)
    if m:  # +0000 -> +00:00 (Wazuh writes the former)
        s = "%s%s:%s" % m.groups()
    # older fromisoformat only accepts 3 or 6 fractional digits
    s = re.sub(r"\.(\d+)", lambda f: "." + (f.group(1) + "000000")[:6], s, count=1)
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.astimezone()  # interpret as this machine's local time
    return dt.astimezone(timezone.utc)


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def fmt(dt):
    return dt.astimezone().strftime("%Y-%m-%d %H:%M:%S")


# ---------------------------------------------------------------- tests -----
class Test(object):
    def __init__(self, row, lineno):
        self.id = (row.get("id") or str(lineno)).strip()
        self.label = (row.get("label") or "").strip().lower()
        if self.label not in ("malicious", "benign", "excluded"):
            raise ValueError("line %d: label must be malicious|benign|excluded, got %r"
                             % (lineno, self.label))
        self.technique = (row.get("technique") or "").strip()
        self.mitre = (row.get("mitre") or "").strip()
        self.host = (row.get("host") or "").strip().lower()
        self.start = parse_ts(row["start"])
        self.end = parse_ts(row.get("end") or row["start"])
        raw_exp = (row.get("expected_rules") or "").strip()
        # "none" = no custom rule exists for this technique: a known gap, always FN
        self.gap = raw_exp.lower() in ("none", "-", "gap")
        self.expected = set(int(x) for x in re.findall(r"\d+", raw_exp))
        self.notes = (row.get("notes") or "").strip()
        self.result = None
        self.fired = Counter()


def load_tests(path):
    with open(path, newline="", encoding="utf-8-sig") as f:
        rows = [r for r in csv.DictReader(f)
                if any((v or "").strip() for v in r.values())
                and not (r.get("id") or "").lstrip().startswith("#")]
    return [Test(r, i + 2) for i, r in enumerate(rows)]


def append_test(path, row):
    new = not os.path.exists(path) or os.path.getsize(path) == 0
    if not row.get("id"):
        row["id"] = str(len(load_tests(path)) + 1) if not new else "1"
    with open(path, "a", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        if new:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in FIELDS})
    return row["id"]


# ---------------------------------------------------------------- alerts ----
class Alert(object):
    __slots__ = ("ts", "rid", "level", "desc", "agent", "agent_ip", "blob",
                 "claim")

    def __init__(self, a):
        self.ts = parse_ts(a["timestamp"])
        r = a.get("rule", {})
        self.rid = int(r.get("id", 0))
        self.level = int(r.get("level", 0))
        self.desc = r.get("description", "")
        ag = a.get("agent", {})
        self.agent = str(ag.get("name", "")).lower()
        self.agent_ip = str(ag.get("ip", "")).lower()
        self.blob = json.dumps(a.get("data", {})) + " " + a.get("full_log", "")
        self.claim = None  # 'attack' | 'benign' | 'unplanned' | 'noise'


def parse_range(spec):
    if spec.lower() == "all":
        return 0, 10 ** 9
    lo, _, hi = spec.partition("-")
    return int(lo), int(hi or lo)


def load_alerts(patterns, rule_range, min_level, since, until, agents=None):
    lo, hi = rule_range
    agents = set(x.lower() for x in agents or [])
    files = []
    for p in patterns:
        files.extend(sorted(glob.glob(p)) or [p])
    out, seen = [], set()
    for path in files:
        if not os.path.exists(path):
            sys.stderr.write("warning: alerts file not found: %s\n" % path)
            continue
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as f:
            for line in f:
                line = line.strip()
                if not line.startswith("{"):
                    continue
                try:
                    raw = json.loads(line)
                    a = Alert(raw)
                except (ValueError, KeyError, TypeError):
                    continue
                if not (lo <= a.rid <= hi) or a.level < min_level:
                    continue
                if agents and a.agent not in agents and a.agent_ip not in agents:
                    continue
                if a.ts < since or a.ts > until:
                    continue
                key = raw.get("id") or (raw.get("timestamp"), a.rid, a.agent)
                if key in seen:  # same alert in alerts.json and an archive
                    continue
                seen.add(key)
                out.append(a)
    out.sort(key=lambda x: x.ts)
    return out


# ---------------------------------------------------------------- scoring ---
def host_ok(test, alert):
    return not test.host or test.host in (alert.agent, alert.agent_ip)


def score(tests, alerts, pad, attacker_ips, partial_as_tp):
    pad = timedelta(seconds=pad)
    for t in tests:
        win = [a for a in alerts
               if t.start - pad <= a.ts <= t.end + pad and host_ok(t, a)]
        t.fired = Counter(a.rid for a in win)
        if t.label == "malicious":
            if t.gap:
                t.result = "FN"
                continue  # its window's alerts aren't attributed to this test
            hit = set(t.fired) & t.expected if t.expected else set(t.fired)
            if hit:
                t.result = "TP"
            elif t.fired:
                t.result = "TP*" if partial_as_tp else "PARTIAL"
            else:
                t.result = "FN"
            for a in win:
                a.claim = "attack"
        elif t.label == "excluded":
            t.result = "EXCL"  # action unverified / failed: shown, never scored
        else:
            # benign: expected_rules = the rules this action might wrongly trip.
            # Only those count as FP, so background noise in the window doesn't.
            wrong = set(t.fired) & t.expected if t.expected else set(t.fired)
            t.result = "FP" if wrong else "TN"
            for a in win:
                if t.expected and a.rid not in t.expected:
                    continue
                if a.claim is None:
                    a.claim = "benign"

    for a in alerts:
        if a.claim is None:
            a.claim = ("unplanned" if any(ip in a.blob for ip in attacker_ips)
                       else "noise")

    c = Counter(t.result for t in tests)
    tp = c["TP"] + c["TP*"]
    fn = c["FN"] + c["PARTIAL"]
    fp, tn = c["FP"], c["TN"]

    def div(n, d):
        return n / d if d else None

    recall = div(tp, tp + fn)
    precision = div(tp, tp + fp)
    f1 = (div(2 * precision * recall, precision + recall)
          if precision is not None and recall is not None else None)
    ac = Counter(a.claim for a in alerts)
    attack_alerts = ac["attack"] + ac["unplanned"]
    return {
        "tests": {"TP": tp, "FN": fn, "FP": fp, "TN": tn,
                  "partial": c["PARTIAL"] + c["TP*"]},
        "metrics": {
            "recall": recall, "precision": precision,
            "fpr": div(fp, fp + tn), "specificity": div(tn, fp + tn),
            "f1": f1, "accuracy": div(tp + tn, tp + tn + fp + fn),
        },
        "alerts": {"total": len(alerts), "attack": ac["attack"],
                   "unplanned_attack": ac["unplanned"],
                   "benign_test": ac["benign"], "noise": ac["noise"],
                   "alert_precision": div(attack_alerts, len(alerts))},
    }


# ---------------------------------------------------------------- output ----
def pct(x):
    return "n/a" if x is None else "%.1f%%" % (x * 100)


def table(rows, headers):
    rows = [[str(c) for c in r] for r in rows]
    w = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
         for i, h in enumerate(headers)]
    line = "  ".join(h.ljust(w[i]) for i, h in enumerate(headers))
    out = [line, "  ".join("-" * x for x in w)]
    out += ["  ".join(r[i].ljust(w[i]) for i in range(len(headers))) for r in rows]
    return "\n".join(out)


def rules_str(counter):
    return ", ".join("%dx%d" % (r, n) if n > 1 else str(r)
                     for r, n in sorted(counter.items())) or "-"


def report(tests, alerts, s, args):
    T, M, A = s["tests"], s["metrics"], s["alerts"]
    out = []
    out.append("Wazuh detection scorecard  -  %s" % fmt(datetime.now(timezone.utc)))
    out.append("alerts in scope: %d (rules %s, level >= %d)   tests: %d   window pad: +/-%ds"
               % (A["total"], args.rules, args.min_level, len(tests), args.pad))
    out.append("")
    out.append("                    Alert fired   No alert")
    out.append("  Malicious tests   TP %-9d  FN %d" % (T["TP"], T["FN"]))
    out.append("  Benign tests      FP %-9d  TN %d" % (T["FP"], T["TN"]))
    if T["partial"]:
        out.append("  (%d partial: a custom rule fired but not the expected one; counted as %s)"
                   % (T["partial"], "TP" if args.partial_as_tp else "FN"))
    out.append("")
    out.append("  Recall/detection rate %-8s Precision %-8s F1 %s"
               % (pct(M["recall"]), pct(M["precision"]), pct(M["f1"])))
    out.append("  False-positive rate   %-8s Specificity %-6s Accuracy %s"
               % (pct(M["fpr"]), pct(M["specificity"]), pct(M["accuracy"])))
    out.append("  Alert-level precision %s  (%d attack, %d unplanned-attack, %d benign-test, %d noise alerts)"
               % (pct(A["alert_precision"]), A["attack"], A["unplanned_attack"],
                  A["benign_test"], A["noise"]))
    if not any(t.label == "benign" for t in tests):
        out.append("  ! No benign tests in the CSV, so TN/FPR can't be measured. Add benign rows.")
    loose = [t.id for t in tests if t.label == "malicious" and not t.gap and not t.expected
             and (t.end - t.start).total_seconds() > 1800]
    if loose:
        out.append("  ! Tests %s have empty expected_rules over a >30 min window: ANY custom "
                   "alert in that window makes them TP. Use expected rule IDs, or 'none' "
                   "for a known gap." % ",".join(loose))
    loose_b = [t.id for t in tests if t.label == "benign" and not t.expected]
    if loose_b:
        out.append("  ! Benign tests %s have no expected_rules, so ANY custom alert in the "
                   "window (background noise) makes them FP. List the rules each action "
                   "could wrongly trip." % ",".join(loose_b))
    excl = [t.id for t in tests if t.label == "excluded"]
    if excl:
        out.append("  (excluded, not scored: %s)" % ",".join(excl))
    wide = [t.id for t in tests if (t.end - t.start).total_seconds() > 3 * 3600]
    if wide:
        out.append("  ! %d tests use windows over 3h: a noisy expected rule (e.g. 100197 "
                   "svchost, 100218 agent) firing anywhere in it still scores TP. Narrow the "
                   "windows to each action's real time for trustworthy TP/FN." % len(wide))

    out.append("\nPer test")
    out.append(table([[t.id, t.result, t.label[:3], t.technique[:34], t.mitre,
                       fmt(t.start)[5:], ",".join(map(str, sorted(t.expected)))
                       or ("none" if t.gap else "any"),
                       rules_str(t.fired)] for t in tests],
                     ["id", "result", "lbl", "technique", "mitre", "start",
                      "expected", "fired"]))

    # per MITRE tactic/technique recall
    by = defaultdict(lambda: [0, 0])
    for t in tests:
        if t.label == "malicious":
            k = t.mitre or t.technique or "?"
            by[k][1] += 1
            by[k][0] += t.result in ("TP", "TP*")
    if by:
        out.append("\nRecall by MITRE ID")
        out.append(table([[k, "%d/%d" % tuple(v), pct(v[0] / v[1])]
                          for k, v in sorted(by.items())],
                         ["mitre", "detected", "recall"]))

    noisy = Counter(a.rid for a in alerts if a.claim in ("noise", "benign"))
    if noisy:
        desc = {a.rid: a.desc for a in alerts}
        lvl = {a.rid: a.level for a in alerts}
        out.append("\nFalse-positive alerts by rule (outside attack windows, not from attacker IP)")
        out.append(table([[r, lvl[r], n, desc[r][:70]]
                          for r, n in noisy.most_common(args.top)],
                         ["rule", "lvl", "count", "description"]))

    unplanned = Counter(a.rid for a in alerts if a.claim == "unplanned")
    if unplanned:
        out.append("\nAttacker-IP alerts outside any logged test (log these as tests)")
        out.append(table([[r, n] for r, n in unplanned.most_common(args.top)],
                         ["rule", "count"]))
    return "\n".join(out)


def write_outputs(tests, alerts, s, args):
    if args.out_csv:
        with open(args.out_csv, "w", newline="", encoding="utf-8") as f:
            w = csv.writer(f)
            w.writerow(["id", "result", "label", "technique", "mitre", "host",
                        "start", "end", "expected_rules", "fired_rules"])
            for t in tests:
                w.writerow([t.id, t.result, t.label, t.technique, t.mitre, t.host,
                            t.start.isoformat(), t.end.isoformat(),
                            ";".join(map(str, sorted(t.expected))),
                            ";".join("%d:%d" % kv for kv in sorted(t.fired.items()))])
    if args.out_json:
        doc = dict(s)
        doc["generated"] = datetime.now(timezone.utc).isoformat()
        doc["per_test"] = [{"id": t.id, "result": t.result, "label": t.label,
                            "technique": t.technique, "mitre": t.mitre,
                            "expected": sorted(t.expected),
                            "fired": dict(t.fired)} for t in tests]
        doc["fp_by_rule"] = dict(Counter(
            a.rid for a in alerts if a.claim in ("noise", "benign")))
        with open(args.out_json, "w", encoding="utf-8") as f:
            json.dump(doc, f, indent=2, default=str)


def cmd_score(args):
    while True:
        tests = load_tests(args.tests)
        if not tests:
            sys.exit("no tests in %s" % args.tests)
        pad = timedelta(seconds=args.pad)
        since = (parse_ts(args.since) if args.since
                 else min(t.start for t in tests) - pad)
        until = (parse_ts(args.until) if args.until
                 else max(t.end for t in tests) + pad)
        if args.watch:
            until = max(until, datetime.now(timezone.utc))
        alerts = load_alerts(args.alerts, parse_range(args.rules),
                             args.min_level, since, until, args.agent)
        s = score(tests, alerts, args.pad, args.attacker_ip, args.partial_as_tp)
        text = report(tests, alerts, s, args)
        if args.watch:
            sys.stdout.write("\033[2J\033[H")
        print(text)
        write_outputs(tests, alerts, s, args)
        if not args.watch:
            return
        time.sleep(args.watch)


def cmd_add(args):
    row = {"id": args.id, "label": args.label, "technique": args.technique,
           "mitre": args.mitre, "host": args.host,
           "start": args.start or now_iso(), "end": args.end or args.start or now_iso(),
           "expected_rules": ";".join(args.expect or []), "notes": args.notes}
    print("added test %s" % append_test(args.tests, row))


def cmd_run(args):
    cmd = args.command[1:] if args.command[:1] == ["--"] else args.command
    if not cmd:
        sys.exit("give the command after --")
    start = now_iso()
    rc = subprocess.call(cmd)
    if args.settle:
        time.sleep(args.settle)
    end = now_iso()
    row = {"id": args.id, "label": args.label, "technique": args.technique,
           "mitre": args.mitre, "host": args.host, "start": start, "end": end,
           "expected_rules": ";".join(args.expect or []),
           "notes": (args.notes or " ".join(cmd))[:200] + " (rc=%d)" % rc}
    print("logged test %s  %s -> %s" % (append_test(args.tests, row), start, end))


def main():
    p = argparse.ArgumentParser(description=__doc__,
                                formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd")

    def common(sp):
        sp.add_argument("--tests", default="tests.csv", help="ground-truth CSV")

    sc = sub.add_parser("score", help="compute TP/FP/FN/TN")
    common(sc)
    sc.add_argument("--alerts", nargs="+", default=[DEFAULT_ALERTS],
                    help="alerts.json path(s)/globs; .gz ok, e.g. "
                         "'/var/ossec/logs/alerts/2026/*/ossec-alerts-*.json.gz'")
    # Default covers the WHOLE custom range. The old default (100100-100399)
    # silently discarded alerts from 100400-100625, including the ADCS row
    # (expected 100560/100562), and scored TP=26 / recall=81.3% instead of the
    # correct result. Any rule added above 100399 would vanish the same way.
    sc.add_argument("--rules", default="100100-100625",
                    help="rule ID range to score, or 'all' (default 100100-100625)")
    sc.add_argument("--min-level", type=int, default=0)
    sc.add_argument("--agent", nargs="*", default=[],
                    help="only score alerts from these agent names/IPs (e.g. KINGSLANDING)")
    sc.add_argument("--pad", type=int, default=300,
                    help="seconds added each side of a test window (default 300)")
    sc.add_argument("--attacker-ip", nargs="*", default=[],
                    help="alerts mentioning these IPs outside tests aren't counted as FP")
    sc.add_argument("--partial-as-tp", action="store_true",
                    help="count 'wrong custom rule fired' as TP instead of FN")
    sc.add_argument("--since", help="override start of alert scope (ISO time)")
    sc.add_argument("--until", help="override end of alert scope (ISO time)")
    sc.add_argument("--watch", type=int, metavar="SEC",
                    help="re-score every SEC seconds (live dashboard)")
    sc.add_argument("--top", type=int, default=15)
    sc.add_argument("--out-csv", help="write per-test results CSV")
    sc.add_argument("--out-json", help="write full results JSON")
    sc.set_defaults(func=cmd_score)

    def test_meta(sp):
        common(sp)
        sp.add_argument("--label", required=True, choices=["malicious", "benign"])
        sp.add_argument("--technique", default="")
        sp.add_argument("--mitre", default="")
        sp.add_argument("--host", default="", help="Wazuh agent name or IP")
        sp.add_argument("--expect", nargs="*", help="expected rule IDs")
        sp.add_argument("--notes", default="")
        sp.add_argument("--id", default="")

    ad = sub.add_parser("add", help="append a test row manually")
    test_meta(ad)
    ad.add_argument("--start", help="ISO time (default now)")
    ad.add_argument("--end", help="ISO time (default = start)")
    ad.set_defaults(func=cmd_add)

    rn = sub.add_parser("run", help="run a command and log it as a test")
    test_meta(rn)
    rn.add_argument("--settle", type=int, default=0,
                    help="seconds to wait after the command before closing the window")
    rn.add_argument("command", nargs=argparse.REMAINDER)
    rn.set_defaults(func=cmd_run)

    argv = sys.argv[1:]
    if not argv or argv[0] not in ("score", "add", "run", "-h", "--help"):
        argv = ["score"] + argv  # score is the default subcommand
    args = p.parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
