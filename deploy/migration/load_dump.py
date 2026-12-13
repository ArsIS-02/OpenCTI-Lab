#!/usr/bin/env python3
"""Load NDJSON dumps into destination OpenSearch. Usage: python3 load_dump.py INDEX1 [INDEX2...]"""
import json, sys, urllib.request

DST = "http://127.0.0.1:9200"

def bulk(lines):
    body = "\n".join(lines) + "\n"
    r = urllib.request.Request(DST + "/_bulk", data=body.encode(), method="POST",
                               headers={"Content-Type": "application/x-ndjson"})
    return json.loads(urllib.request.urlopen(r, timeout=300).read().decode())

for idx in sys.argv[1:]:
    path = f"/tmp/dump_{idx}.ndjson"
    batch, n, errs = [], 0, 0
    with open(path) as f:
        for line in f:
            d = json.loads(line)
            batch.append(json.dumps({"index": {"_index": idx, "_id": d["_id"]}}))
            batch.append(json.dumps(d["_source"]))
            if len(batch) >= 1000:
                r = bulk(batch)
                errs += sum(1 for it in r.get("items", []) if "error" in it.get("index", {}))
                n += len(batch) // 2
                batch = []
    if batch:
        r = bulk(batch)
        errs += sum(1 for it in r.get("items", []) if "error" in it.get("index", {}))
        n += len(batch) // 2
    r = urllib.request.Request(DST + f"/{idx}/_refresh", method="POST")
    urllib.request.urlopen(r, timeout=60)
    cnt = json.loads(urllib.request.urlopen(DST + f"/{idx}/_count", timeout=60).read().decode())["count"]
    print(f"{idx}: loaded {n}, errors={errs}, dst_count={cnt}")
print("LOAD DONE")
