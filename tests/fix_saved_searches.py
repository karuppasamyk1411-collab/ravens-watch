#!/usr/bin/env python3
"""
Fix the Wazuh data-explorer saved searches.

Two problems this corrects, both in the saved-search saved objects (they live
in the .kibana index, so they cannot be reviewed or version-controlled as
files - this script is the reproducible record of the change):

  1. Every saved search sorted on "@timestamp" while the index pattern's
     timeFieldName is "timestamp". Sorting on a field that is not the
     registered time field makes the document table render a result set that
     disagrees with the hit count and histogram.
  2. Every saved search carried "@timestamp" as an explicit column in addition
     to the implicit Time column. Discover renders that duplicate as "-" on
     every row, because the column is not populated from docvalue_fields.

The script is idempotent: it backs up the current objects, then rewrites sort
to "timestamp" and drops "@timestamp" from columns. Running it twice is safe.

Usage (on the Wazuh manager, as root):
    sudo python3 fix_saved_searches.py            # apply
    sudo python3 fix_saved_searches.py --dry-run  # show what would change

Credentials are read from /root/.wazuh_index_cred ("user:password").
"""
import base64
import datetime
import json
import os
import ssl
import sys
import urllib.request

OS_HOST = os.environ.get("OS_HOST", "https://localhost:9200")
CRED_FILE = os.environ.get("OS_CRED_FILE", "/root/.wazuh_index_cred")
TIME_FIELD = "timestamp"
DROP_COLUMN = "@timestamp"

DRY_RUN = "--dry-run" in sys.argv


def load_credentials():
    with open(CRED_FILE, "r") as f:
        return f.read().strip()


def make_client(cred):
    auth = "Basic " + base64.b64encode(cred.encode()).decode()
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    def call(path, method="GET", body=None):
        url = OS_HOST + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Authorization", auth)
        req.add_header("Content-Type", "application/json")
        with urllib.request.urlopen(req, context=ctx, timeout=200) as r:
            return r.status, json.loads(r.read())

    return call


def fetch_searches(es):
    _, d = es("/.kibana/_search?size=200", "POST", {"query": {"term": {"type": "search"}}})
    return [(h["_index"], h["_id"], h["_source"]) for h in d["hits"]["hits"]]


def main():
    cred = load_credentials()
    es = make_client(cred)

    objects = fetch_searches(es)
    if not objects:
        print("no saved searches found")
        return 1

    stamp = datetime.datetime.utcnow().strftime("%Y%m%d-%H%M%S")
    backup = "/root/savedsearch-backup-%s.json" % stamp
    with open(backup, "w") as f:
        json.dump(
            [{"_index": i, "_id": oid, "title": s.get("search", {}).get("title"), "_source": s}
             for i, oid, s in objects],
            f, indent=2,
        )
    print("backup: %s (%d objects)" % (backup, len(objects)))

    changed = 0
    for idx, oid, src in objects:
        s = src.get("search", {})
        title = s.get("title")
        old_cols = list(s.get("columns", []))
        new_cols = [c for c in old_cols if c != DROP_COLUMN]

        meta = s.setdefault("kibanaSavedObjectMeta", {})
        try:
            source = json.loads(meta.get("searchSourceJSON", "{}"))
        except Exception:
            source = {}

        old_sort = source.get("sort")
        new_sort = [{TIME_FIELD: "desc"}]
        s["sort"] = [[TIME_FIELD, "desc"]]
        source["sort"] = new_sort
        meta["searchSourceJSON"] = json.dumps(source)
        s["columns"] = new_cols
        src["search"] = s

        needs = (DROP_COLUMN in old_cols) or (old_sort != new_sort)
        if not needs:
            print("  %-48s already correct" % title)
            continue

        if DRY_RUN:
            print("  %-48s WOULD change: cols %d->%d sort %s -> %s"
                  % (title, len(old_cols), len(new_cols), old_sort, new_sort))
            continue

        status, resp = es("/%s/_update/%s?refresh=true" % (idx, oid), "POST", {"doc": src})
        ok = status == 200
        if ok:
            changed += 1
        print("  %-48s cols %d->%d  %s"
              % (title, len(old_cols), len(new_cols), "OK" if ok else "FAIL %s %s" % (status, str(resp)[:120])))

    if DRY_RUN:
        print("dry-run complete, nothing written")
        return 0

    print("\nupdated %d saved search(es)" % changed)

    # Verify
    print("\nverification:")
    for idx, oid, src in fetch_searches(es):
        s = src.get("search", {})
        cols = s.get("columns", [])
        try:
            js = json.loads(s.get("kibanaSavedObjectMeta", {}).get("searchSourceJSON", "{}"))
        except Exception:
            js = {}
        print("  %-48s cols=%-2d @timestamp=%s sort=%s"
              % (s.get("title"), len(cols), DROP_COLUMN in cols, json.dumps(js.get("sort"))))
    return 0


if __name__ == "__main__":
    sys.exit(main())
