#!/usr/bin/env python3
"""Delete init-created (2026-12-13) duplicates in opencti_internal_objects/relationships,
keeping restored (older) twins. Usage: python3 fix_dupes.py [--apply]"""
import json, sys, urllib.request, collections

OS = "http://127.0.0.1:9200"
APPLY = "--apply" in sys.argv
INIT_DAY = "2026-12-13"
KEYS = {
    "Settings": ["standard_id"], "User": ["user_email"], "Group": ["name"], "Role": ["name"],
    "MarkingDefinition": ["standard_id"], "DecayRule": ["name"], "RetentionRule": ["name"],
    "Label": ["value"], "Vocabulary": ["name"], "StatusTemplate": ["name"],
    "Capability": ["name"], "Notifier": ["name"], "Rule": ["name"],
    "StreamCollection": ["name"], "FeedCollection": ["name"], "CsvMapper": ["name"],
    "Theme": ["name"], "EntitySetting": ["target_type"],
}

def req(method, path, body=None, ndjson=False):
    data = None
    headers = {"Content-Type": "application/x-ndjson" if ndjson else "application/json"}
    if body is not None:
        data = body.encode() if isinstance(body, str) else json.dumps(body).encode()
    r = urllib.request.Request(OS + path, data=data, headers=headers, method=method)
    return json.loads(urllib.request.urlopen(r, timeout=180).read().decode() or "{}")

def fetch_all(idx, source_fields):
    return req("POST", f"/{idx}/_search", {"size": 5000, "query": {"match_all": {}},
                                           "_source": source_fields, "sort": ["_doc"]})["hits"]["hits"]

# --- objects
objs = fetch_all("opencti_internal_objects-000001",
                 ["entity_type", "standard_id", "name", "user_email", "value", "created_at"])
by_key = collections.defaultdict(list)
skipped_types = collections.Counter()
for h in objs:
    s = h["_source"]
    et = s.get("entity_type", "?")
    kf = KEYS.get(et)
    if kf is None:
        skipped_types[et] += 1
        continue
    by_key[(et, tuple(str(s.get(f)) for f in kf))].append(h)

delete_ids = set()
for (et, key), docs in by_key.items():
    if len(docs) < 2:
        continue
    docs.sort(key=lambda h: h["_source"].get("created_at") or "")
    fresh = [h for h in docs if (h["_source"].get("created_at") or "").startswith(INIT_DAY)]
    stale = [h for h in docs if not (h["_source"].get("created_at") or "").startswith(INIT_DAY)]
    if stale and fresh:
        for h in fresh:
            delete_ids.add(h["_id"])
    elif not stale:
        # двойное создание при повторном init: оставляем самую раннюю копию
        for h in docs[1:]:
            delete_ids.add(h["_id"])
        print("INFO same-day dup, keeping earliest:", et, key[:1])

print(f"objects: {len(objs)}, delete set: {len(delete_ids)}")
print("types skipped (no natural key):", dict(skipped_types))

# --- relationships: drop today's rels whose endpoint is being deleted,
# plus today's rels that duplicate an older rel by (type, twin-mapped endpoints)
rels = fetch_all("opencti_internal_relationships-000001",
                 ["relationship_type", "connections", "created_at"])
del_rel_ids = set()
for h in rels:
    s = h["_source"]
    if not (s.get("created_at") or "").startswith(INIT_DAY):
        continue
    eps = [c.get("internal_id") for c in s.get("connections", [])]
    if any(e in delete_ids for e in eps):
        del_rel_ids.add(h["_id"])
print(f"relationships: {len(rels)}, delete set: {len(del_rel_ids)}")

if APPLY:
    lines = []
    for i in delete_ids:
        lines.append(json.dumps({"delete": {"_index": "opencti_internal_objects-000001", "_id": i}}))
    for i in del_rel_ids:
        lines.append(json.dumps({"delete": {"_index": "opencti_internal_relationships-000001", "_id": i}}))
    r = req("POST", "/_bulk", "\n".join(lines) + "\n", ndjson=True)
    errs = sum(1 for it in r.get("items", []) if "error" in it.get("delete", {}))
    print("bulk delete errors:", errs)
    req("POST", "/opencti_internal_objects-000001,opencti_internal_relationships-000001/_refresh")
    print("APPLIED")
else:
    print("DRY RUN")
