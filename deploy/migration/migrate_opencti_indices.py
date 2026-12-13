#!/usr/bin/env python3
"""Migrate OpenCTI indices from container OpenSearch (https, auth) to host OpenSearch (http, no auth).
Usage: SRC_PASS=... python3 migrate_opencti_indices.py [--dry-run]
Copies: filtered settings + mappings, docs (scroll->bulk, preserving _id), aliases (incl. is_write_index).
"""
import json, ssl, base64, sys, os, time

SRC = "https://10.89.6.100:9200"
DST = "http://169.254.1.2:9200"
SRC_USER = os.environ.get("SRC_USER", "admin")
SRC_PASS = os.environ.get("SRC_PASS", "")
DRY = "--dry-run" in sys.argv

ctx = ssl.create_default_context()
ctx.check_hostname = False
ctx.verify_mode = ssl.CERT_NONE

KEEP_SETTINGS = {"index.number_of_shards", "index.number_of_replicas",
                 "index.refresh_interval", "index.max_result_window",
                 "index.mapping.total_fields.limit"}

ONLY = set(filter(None, os.environ.get("ONLY_INDICES", "").split(",")))
SKIP_CREATE = os.environ.get("SKIP_CREATE", "") == "1"
SKIP_ALIAS = os.environ.get("SKIP_ALIAS", "") == "1"


def req(base, method, path, body=None, auth=None, context=None, ndjson=False, timeout=120):
    headers = {"Content-Type": "application/x-ndjson" if ndjson else "application/json"}
    if auth:
        headers["Authorization"] = "Basic " + base64.b64encode(f"{auth[0]}:{auth[1]}".encode()).decode()
    data = None
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    r = urllib_req(base + path, data=data, headers=headers, method=method)
    try:
        resp = urllib_open(r, context=context, timeout=timeout)
        raw = resp.read().decode()
    except urllib.error.HTTPError as e:
        raw = e.read().decode() if e.fp else ""
        try:
            return json.loads(raw) if raw else {"error": {"status": e.code}}
        except json.JSONDecodeError:
            return {"error": {"status": e.code}, "_raw": raw}
    try:
        return json.loads(raw) if raw else {}
    except json.JSONDecodeError:
        return {"_raw": raw}


import urllib.request
import urllib.error
urllib_req = urllib.request.Request
urllib_open = urllib.request.urlopen


def src(method, path, body=None, ndjson=False, timeout=120):
    return req(SRC, method, path, body, auth=(SRC_USER, SRC_PASS), context=ctx, ndjson=ndjson, timeout=timeout)


def dst(method, path, body=None, ndjson=False, timeout=120):
    return req(DST, method, path, body, ndjson=ndjson, timeout=timeout)


def list_indices():
    res = src("GET", "/_cat/indices/opencti*?format=json")
    return sorted(i["index"] for i in res)


def copy_index(idx):
    info = src("GET", f"/{idx}")
    meta = info[idx]
    settings = {k: v for k, v in meta.get("settings", {}).get("index", {}).items() if k in KEEP_SETTINGS}
    settings.setdefault("index.number_of_replicas", "0")
    body = {"settings": {"index": {k.split("index.", 1)[1]: v for k, v in settings.items()}},
            "mappings": meta.get("mappings", {})}
    exists = dst("GET", f"/{idx}")
    if "_raw" not in exists and "error" not in exists:
        print(f"  exists on dst, skip create")
    elif SKIP_CREATE:
        print(f"  missing on dst but SKIP_CREATE=1 — ERROR")
        return False
    else:
        if not DRY:
            r = dst("PUT", f"/{idx}", body)
            if "error" in r:
                print(f"  CREATE FAILED: {json.dumps(r['error'])[:300]}")
                return False
        print(f"  created on dst (shards={settings.get('index.number_of_shards')})")

    # copy docs
    q = src("POST", f"/{idx}/_search?scroll=2m", {"size": 500, "query": {"match_all": {}}, "sort": ["_doc"]})
    total = q.get("hits", {}).get("total", {}).get("value", 0)
    print(f"  docs: {total}")
    copied = 0
    scroll_id = q.get("_scroll_id")
    hits = q.get("hits", {}).get("hits", [])
    while hits:
        if not DRY:
            lines = []
            for h in hits:
                lines.append(json.dumps({"index": {"_index": idx, "_id": h["_id"]}}))
                lines.append(json.dumps(h["_source"]))
            r = dst("POST", "/_bulk", "\n".join(lines) + "\n", ndjson=True, timeout=300)
            if r.get("errors"):
                for it in r.get("items", []):
                    if "error" in it.get("index", {}):
                        print(f"  BULK ERROR: {json.dumps(it['index']['error'])[:300]}")
                        break
        copied += len(hits)
        print(f"\r  copied {copied}/{total}", end="", flush=True)
        q = src("POST", "/_search/scroll", {"scroll": "2m", "scroll_id": scroll_id})
        scroll_id = q.get("_scroll_id")
        hits = q.get("hits", {}).get("hits", [])
    print()
    if scroll_id and not DRY:
        try:
            src("DELETE", "/_search/scroll", {"scroll_id": [scroll_id]})
        except Exception:
            pass

    # aliases
    if SKIP_ALIAS:
        return True
    al = src("GET", f"/{idx}/_alias")
    actions = []
    for a, cfg in (al.get(idx, {}).get("aliases") or {}).items():
        act = {"add": {"index": idx, "alias": a}}
        if cfg.get("is_write_index") is not None:
            act["add"]["is_write_index"] = cfg["is_write_index"]
        actions.append(act)
    if actions and not DRY:
        r = dst("POST", "/_aliases", {"actions": actions})
        if not r.get("acknowledged"):
            print(f"  ALIAS WARN: {json.dumps(r)[:300]}")
    if actions:
        print(f"  aliases: {[a['add']['alias'] for a in actions]}")
    return True


def main():
    idxs = list_indices()
    if ONLY:
        idxs = [i for i in idxs if i in ONLY]
    print(f"Source indices ({len(idxs)}): {idxs}")
    if DRY:
        print("DRY RUN")
    ok = True
    for i in idxs:
        print(f"[{i}]")
        try:
            ok = copy_index(i) and ok
        except Exception as e:
            print(f"  FAILED: {e}")
            ok = False
    # final count check
    print("\n== verification ==")
    for i in idxs:
        s = src("GET", f"/{i}/_count").get("count", "?")
        d = "?" if DRY else dst("GET", f"/{i}/_count").get("count", "?")
        flag = "OK" if (DRY or s == d) else "MISMATCH"
        print(f"  {i}: src={s} dst={d} {flag}")
    print("DONE" if ok else "DONE WITH ERRORS")


if __name__ == "__main__":
    main()
