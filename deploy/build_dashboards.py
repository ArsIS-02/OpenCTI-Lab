#!/usr/bin/env python3
"""Create/update OpenCTI custom dashboards (workspaces) for the lab.

Idempotent: reuses an existing workspace with the same name, overwriting
only its manifest (widgets). Runs on redos-server against 127.0.0.1:8888.
"""
import base64
import json
import pathlib
import urllib.request
import uuid

creds = {}
for raw in pathlib.Path("/home/redos/opencti/ADMIN_CREDENTIALS.txt").read_text().splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    k, v = line.removeprefix("export ").split("=", 1)
    creds[k.strip()] = v.strip().strip("\"'")

def gql(query, variables=None):
    req = urllib.request.Request(
        "http://127.0.0.1:8888/graphql",
        data=json.dumps({"query": query, "variables": variables or {}}).encode(),
        headers={"Content-Type": "application/json",
                 "Authorization": "Bearer " + creds["OPENCTI_ADMIN_TOKEN"]})
    with urllib.request.urlopen(req, timeout=60) as r:
        payload = json.load(r)
    if payload.get("errors"):
        raise RuntimeError(json.dumps(payload["errors"], ensure_ascii=False)[:800])
    return payload["data"]

EMPTY_FG = {"mode": "and", "filters": [], "filterGroups": []}

def fg(key, values, operator="eq"):
    return {"mode": "and",
            "filters": [{"key": [key], "operator": operator, "values": values, "mode": "or"}],
            "filterGroups": []}

def fg_and(*groups):
    filters = []
    for g in groups:
        filters.extend(g["filters"])
    return {"mode": "and", "filters": filters, "filterGroups": []}

def selection(perspective, filters=None, attribute="entity_type", number=10,
              sort_by="created_at", sort_mode="desc", label="", columns=None,
              date_attribute="created_at", dyn_from=None, dyn_to=None):
    return {
        "label": label,
        "number": number,
        "sort_by": sort_by,
        "sort_mode": sort_mode,
        "attribute": attribute,
        "date_attribute": date_attribute,
        "perspective": perspective,
        "isTo": True,
        "filters": filters if filters is not None else dict(EMPTY_FG, filters=[]),
        "dynamicFrom": dyn_from if dyn_from is not None else dict(EMPTY_FG, filters=[]),
        "dynamicTo": dyn_to if dyn_to is not None else dict(EMPTY_FG, filters=[]),
        "columns": columns or [],
    }

def widget(wtype, perspective, title, selections, x, y, w, h, **params):
    wid = str(uuid.uuid4())
    p = {"title": title}
    p.update(params)
    return wid, {
        "id": wid,
        "type": wtype,
        "perspective": perspective,
        "parameters": p,
        "dataSelection": selections,
        "layout": {"w": w, "h": h, "x": x, "y": y, "i": wid, "moved": False, "static": False},
    }

def text_widget(content, x, y, w, h, title=""):
    wid = str(uuid.uuid4())
    return wid, {
        "id": wid,
        "type": "text",
        "perspective": None,
        "parameters": {"title": title, "content": content},
        "dataSelection": [selection(None)],
        "layout": {"w": w, "h": h, "x": x, "y": y, "i": wid, "moved": False, "static": False},
    }

IND = fg("entity_type", ["Indicator"])
SIGHTING = fg("relationship_type", ["stix-sighting-relationship"])

def num_entities(title, filters, x, y):
    return widget("number", "entities", title,
                  [selection("entities", filters)], x, y, 3, 2)

# ---------------------------------------------------------------- D1: Lab IoC
d1 = {}
for wid, w in [
    text_widget("Индикаторы компрометации из BlockBoard (синхронизация каждые 30 минут), "
                "их свежесть и наблюдения (sightings). Диапазон дат переключается сверху дашборда.",
                0, 0, 12, 2),
    num_entities("Всего IoC", IND, 0, 2),
    num_entities("IoC со score >= 80", fg_and(IND, fg("x_opencti_score", ["80"], "gte")), 3, 2),
    num_entities("Отозванные IoC", fg_and(IND, fg("revoked", ["true"])), 6, 2),
    widget("number", "relationships", "Наблюдения (sightings)",
           [selection("relationships", SIGHTING)], 9, 2, 3, 2),
    widget("vertical-bar", "entities", "Новые IoC по дням",
           [selection("entities", IND)], 0, 4, 6, 4, interval="day"),
    widget("donut", "entities", "IoC по score",
           [selection("entities", IND, attribute="x_opencti_score", number=20)], 6, 4, 6, 4),
    widget("list", "entities", "Свежие IoC",
           [selection("entities", IND, number=15, columns=[
               {"attribute": "name", "label": "Имя"},
               {"attribute": "x_opencti_score", "label": "Score"},
               {"attribute": "created_at", "label": "Создан"},
               {"attribute": "valid_until", "label": "Действует до"},
           ])], 0, 8, 6, 5),
    widget("list", "relationships", "Наблюдения (sightings)",
           [selection("relationships", SIGHTING, number=15, columns=[
               {"attribute": "from.representative.main", "label": "Индикатор"},
               {"attribute": "to.representative.main", "label": "Где замечен"},
               {"attribute": "created_at", "label": "Создано"},
           ])], 6, 8, 6, 5),
    widget("heatmap", "entities", "Активность создания IoC",
           [selection("entities", IND)], 0, 13, 12, 3, interval="day"),
]:
    d1[wid] = w

# ------------------------------------------------------------- D2: MITRE TI
d2 = {}
for wid, w in [
    text_widget("База угроз из коннекторов MITRE ATT&CK и OpenCTI Datasets: "
                "группировки, вредоносное ПО, техники.", 0, 0, 12, 2),
    num_entities("Attack Patterns", fg("entity_type", ["Attack-Pattern"]), 0, 2),
    num_entities("Malware", fg("entity_type", ["Malware"]), 3, 2),
    num_entities("Intrusion Sets", fg("entity_type", ["Intrusion-Set"]), 6, 2),
    num_entities("Campaigns", fg("entity_type", ["Campaign"]), 9, 2),
    widget("line", "entities", "Новые сущности TI по дням",
           [selection("entities", fg("entity_type", ["Malware"]), label="Malware"),
            selection("entities", fg("entity_type", ["Intrusion-Set"]), label="Intrusion Sets"),
            selection("entities", fg("entity_type", ["Attack-Pattern"]), label="Attack Patterns")],
           0, 4, 12, 4, interval="day", legend=True),
    widget("list", "entities", "Новые Intrusion Sets",
           [selection("entities", fg("entity_type", ["Intrusion-Set"]), number=15, columns=[
               {"attribute": "name", "label": "Имя"},
               {"attribute": "created_at", "label": "Создан"},
               {"attribute": "objectLabel"},
           ])], 0, 8, 6, 5),
    widget("list", "entities", "Новые Malware",
           [selection("entities", fg("entity_type", ["Malware"]), number=15, columns=[
               {"attribute": "name", "label": "Имя"},
               {"attribute": "created_at", "label": "Создан"},
               {"attribute": "objectLabel"},
           ])], 6, 8, 6, 5),
    widget("vertical-bar", "entities", "Attack Patterns по дням",
           [selection("entities", fg("entity_type", ["Attack-Pattern"]))], 0, 13, 12, 4, interval="day"),
]:
    d2[wid] = w

# ------------------------------------------------------- D4: Geo of blocked IoC
LOCATED = fg("relationship_type", ["located-at"])
OBS_IPV4 = fg("entity_type", ["IPv4-Addr"])

d4 = {}
for wid, w in [
    text_widget("География заблокированных адресов: IPv4-индикаторы BlockBoard "
                "обогащены странами (ASN-таблица TrafficLens) и городами "
                "(GeoLite2-City, офлайн): IPv4-Addr -> located-at -> City -> Country.",
                0, 0, 12, 2),
    num_entities("IPv4-наблюдаемые", OBS_IPV4, 0, 2),
    widget("number", "relationships", "Связи located-at",
           [selection("relationships", LOCATED)], 3, 2, 3, 2),
    num_entities("Стран в базе", fg("entity_type", ["Country"]), 6, 2),
    num_entities("Города", fg("entity_type", ["City"]), 9, 2),
    widget("map", "relationships", "Карта по городам",
           [selection("relationships", LOCATED, attribute="internal_id", number=1000,
                      dyn_from=fg("entity_type", ["IPv4-Addr"]),
                      dyn_to=fg("entity_type", ["City"]))], 0, 4, 6, 6),
    widget("horizontal-bar", "relationships", "Топ городов",
           [selection("relationships", LOCATED, attribute="internal_id", number=15,
                      dyn_from=fg("entity_type", ["IPv4-Addr"]),
                      dyn_to=fg("entity_type", ["City"]))], 6, 4, 6, 6),
    widget("map", "relationships", "Карта по странам",
           [selection("relationships", LOCATED, attribute="internal_id", number=1000,
                      dyn_from=fg("entity_type", ["IPv4-Addr"]),
                      dyn_to=fg("entity_type", ["Country"]))], 0, 10, 6, 6),
    widget("horizontal-bar", "relationships", "Топ стран блокировок",
           [selection("relationships", LOCATED, attribute="internal_id", number=15,
                      dyn_from=fg("entity_type", ["IPv4-Addr"]),
                      dyn_to=fg("entity_type", ["Country"]))], 6, 10, 6, 6),
    widget("list", "relationships", "Последние гео-связи",
           [selection("relationships", LOCATED, number=15, columns=[
               {"attribute": "from.representative.main", "label": "Адрес"},
               {"attribute": "to.representative.main", "label": "Локация"},
               {"attribute": "created_at", "label": "Создана"},
           ])], 0, 16, 12, 4),
]:
    d4[wid] = w

# ------------------------------------------------------- D3: Platform content
d3 = {}
for wid, w in [
    text_widget("Состав базы знаний платформы. Коннекторы: MITRE ATT&CK, OpenCTI Datasets, "
                "CSV Mapper; синхронизация BlockBoard -> OpenCTI (FeedPipe).",
                0, 0, 12, 2),
    num_entities("Всего сущностей", None, 0, 2),
    widget("number", "relationships", "Всего связей",
           [selection("relationships", None)], 3, 2, 3, 2),
    num_entities("Индикаторы", IND, 6, 2),
    num_entities("Идентичности", fg("entity_type", ["Identity"]), 9, 2),
    widget("donut", "entities", "Сущности по типам",
           [selection("entities", None, attribute="entity_type", number=20)], 0, 4, 6, 5),
    widget("horizontal-bar", "relationships", "Связи по типам",
           [selection("relationships", None, attribute="relationship_type", number=20)], 6, 4, 6, 5),
    widget("list", "entities", "Последние созданные сущности",
           [selection("entities", None, number=20, columns=[
               {"attribute": "entity_type", "label": "Тип"},
               {"attribute": "name", "label": "Имя"},
               {"attribute": "created_at", "label": "Создана"},
           ])], 0, 9, 12, 5),
]:
    d3[wid] = w

DASHBOARDS = [
    ("География блокировок",
     "Карта стран заблокированных IoC: IPv4-Addr -> located-at -> Country", d4),
    ("Лаборатория: IoC и блокировки",
     "IoC из BlockBoard: свежесть, score, отозванные, sightings", d1),
    ("Обзор угроз (MITRE ATT&CK)",
     "Группировки, malware, техники из MITRE ATT&CK и OpenCTI Datasets", d2),
    ("Платформа: состав базы",
     "Объёмы знаний OpenCTI: сущности, связи, типы", d3),
]

# --- apply -------------------------------------------------------------------
existing = {}
data = gql("query { workspaces(first: 100) { edges { node { id name type } } } }")
for edge in data["workspaces"]["edges"]:
    node = edge["node"]
    if node["type"] == "dashboard":
        existing[node["name"]] = node["id"]

result = []
for name, description, widgets in DASHBOARDS:
    manifest = base64.b64encode(json.dumps(
        {"widgets": widgets, "config": {}}, ensure_ascii=False).encode()).decode()
    if name in existing:
        wsid = existing[name]
        gql("""mutation($id: ID!, $input: [EditInput!]!) {
                 workspaceFieldPatch(id: $id, input: $input) { id } }""",
            {"id": wsid, "input": [
                {"key": "manifest", "value": [manifest]},
                {"key": "description", "value": [description]},
            ]})
        action = "updated"
    else:
        created = gql("""mutation($input: WorkspaceAddInput!) {
                           workspaceAdd(input: $input) { id } }""",
                      {"input": {"type": "dashboard", "name": name,
                                 "description": description,
                                 "authorized_members": [{"id": "ALL", "access_right": "view"}]}})
        wsid = created["workspaceAdd"]["id"]
        gql("""mutation($id: ID!, $input: [EditInput!]!) {
                 workspaceFieldPatch(id: $id, input: $input) { id } }""",
            {"id": wsid, "input": [{"key": "manifest", "value": [manifest]}]})
        action = "created"
    # verify
    stored = gql("query($id: String!) { workspace(id: $id) { name manifest } }", {"id": wsid})
    decoded = json.loads(base64.b64decode(stored["workspace"]["manifest"]))
    result.append({"name": name, "action": action, "id": wsid,
                   "widgets": len(decoded["widgets"]),
                   "types": sorted({w["type"] for w in decoded["widgets"].values()})})

print(json.dumps(result, ensure_ascii=False, indent=2))
