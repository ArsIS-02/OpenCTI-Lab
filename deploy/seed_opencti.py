import datetime
import json
import os
import time
import urllib.request

URL = "http://127.0.0.1:8888/graphql"
TOKEN = os.environ["OPENCTI_ADMIN_TOKEN"]
INPUT = "/tmp/opencti-seed-iocs.json"
VALID_UNTIL = (datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=30)).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def graphql(query, variables=None, timeout=90):
    request = urllib.request.Request(
        URL,
        data=json.dumps({"query": query, "variables": variables or {}}).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + TOKEN},
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        payload = json.load(response)
    if payload.get("errors"):
        raise RuntimeError(json.dumps(payload["errors"], ensure_ascii=False))
    return payload["data"]


def pattern_for(item):
    value = item["value"].replace("\\", "\\\\").replace("'", "\\'")
    stix_type = {"ip": "ipv4-addr", "domain": "domain-name"}[item["type"]]
    return "[" + stix_type + ":value = '" + value + "']"


def existing_patterns():
    patterns = set()
    after = None
    while True:
        data = graphql(
            "query($after: ID) { indicators(first: 500, after: $after) { "
            "edges { node { pattern } } pageInfo { hasNextPage endCursor } } }",
            {"after": after},
        )["indicators"]
        patterns.update(edge["node"]["pattern"] for edge in data["edges"])
        if not data["pageInfo"]["hasNextPage"]:
            return patterns
        after = data["pageInfo"]["endCursor"]


mutation = """
mutation($input: IndicatorAddInput!) {
  indicatorAdd(input: $input) { id name pattern }
}
"""
with open(INPUT, encoding="utf-8") as source:
    items = json.load(source)
patterns = existing_patterns()
created = 0
skipped = 0
failed = 0
print("START total=" + str(len(items)) + " existing=" + str(len(patterns)), flush=True)
for index, item in enumerate(items, 1):
    pattern = pattern_for(item)
    if pattern in patterns:
        skipped += 1
        print("SKIP " + str(index) + " " + item["value"], flush=True)
        continue
    input_data = {
        "name": item["type"].upper() + " " + item["value"],
        "description": "Imported from TrafficLens source: " + item["source"],
        "pattern": pattern,
        "pattern_type": "stix",
        "x_opencti_score": int(item["confidence"] or 50),
        "valid_until": VALID_UNTIL,
    }
    try:
        result = graphql(mutation, {"input": input_data})
        created += 1
        patterns.add(pattern)
        print("CREATED " + str(index) + " " + result["indicatorAdd"]["id"] + " " + item["value"], flush=True)
    except Exception as error:
        failed += 1
        print("FAILED " + str(index) + " " + item["value"] + " " + str(error), flush=True)
    time.sleep(0.1)
print("DONE created=" + str(created) + " skipped=" + str(skipped) + " failed=" + str(failed), flush=True)
