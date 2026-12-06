import json
import sqlite3

connection = sqlite3.connect("/data/trafficlens.db")
quotas = [
    ("abusech-feodo", "ip", 5),
    ("list-c2intel-ip", "ip", 50),
    ("list-threatview-c2", "domain", 20),
    ("list-threatview-c2", "ip", 25),
]
items = []
seen = set()
for source, ioc_type, limit in quotas:
    rows = connection.execute(
        "SELECT value, confidence, info FROM iocs "
        "WHERE source = ? AND type = ? ORDER BY last_seen DESC LIMIT ?",
        (source, ioc_type, limit),
    ).fetchall()
    for value, confidence, info in rows:
        key = (ioc_type, value)
        if key not in seen:
            seen.add(key)
            items.append(
                {
                    "source": source,
                    "type": ioc_type,
                    "value": value,
                    "confidence": confidence,
                    "info": info or "",
                }
            )
print(json.dumps(items, ensure_ascii=False, indent=2))
