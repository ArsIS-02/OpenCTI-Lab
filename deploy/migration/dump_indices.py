#!/usr/bin/env python3
"""Dump small indices to NDJSON files (scroll, preserve _id). Run inside container netns.
Usage: SRC_PASS=... python3 dump_indices.py INDEX1 INDEX2 ..."""
import json, ssl, base64, sys, os, urllib.request, urllib.error

SRC = "https://10.89.6.100:9200"
AUTH = "Basic " + base64.b64encode(f"admin:{os.environ['SRC_PASS']}".encode()).decode()
ctx = ssl.create_default_context(); ctx.check_hostname = False; ctx.verify_mode = ssl.CERT_NONE

def call(method, path, body=None, timeout=120):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(SRC + path, data=data, method=method,
                               headers={"Content-Type": "application/json", "Authorization": AUTH})
    return json.loads(urllib.request.urlopen(r, context=ctx, timeout=timeout).read().decode())

for idx in sys.argv[1:]:
    q = call("POST", f"/{idx}/_search?scroll=2m", {"size": 500, "query": {"match_all": {}}, "sort": ["_doc"]})
    total = q.get("hits", {}).get("total", {}).get("value", 0)
    n = 0
    out = open(f"/tmp/dump_{idx}.ndjson", "w")
    sid = q.get("_scroll_id")
    hits = q.get("hits", {}).get("hits", [])
    while hits:
        for h in hits:
            out.write(json.dumps({"_id": h["_id"], "_source": h["_source"]}) + "\n")
            n += 1
        q = call("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": sid})
        sid = q.get("_scroll_id")
        hits = q.get("hits", {}).get("hits", [])
    out.close()
    try:
        call("DELETE", "/_search/scroll", {"scroll_id": [sid]})
    except Exception:
        pass
    print(f"{idx}: dumped {n}/{total}")
print("DUMP DONE")
