"""Phase 16 checkpoint: runs every panel query of the five dashboards through Grafana and lists empty panels.

    python monitoring/check_dashboards.py [range]      # range defaults to 24h, e.g. 1h, 3h, 7d

Exit code 1 when a panel errors or has no data (a panel whose noValue text explains the gap is listed too).
"""
import json
import math
import os
import sys
from pathlib import Path

import httpx

ROOT = Path(__file__).resolve().parents[1]
RANGE = sys.argv[1] if len(sys.argv) > 1 else "24h"
g = httpx.Client(base_url=f"http://127.0.0.1:{os.environ.get('GRAFANA_PORT', '3001')}",
                 auth=("admin", os.environ.get("GRAFANA_PASSWORD", "codeguardian")), timeout=60)
SUBST = {"${service:regex}": ".*", "${service:lucene}": "*", "${repository:lucene}": "*", "${scan_id:lucene}": "*",
         "$__range": RANGE, "$__rate_interval": "2m", "$__interval": "2m"}


def fill(s: str) -> str:
    for k, v in SUBST.items():
        s = s.replace(k, v)
    return s


def has_data(frames: list) -> bool:
    for f in frames:
        for col in f.get("data", {}).get("values", [])[1:] or f.get("data", {}).get("values", []):
            for v in col:
                if v is None:
                    continue
                if isinstance(v, float) and math.isnan(v):
                    continue
                return True
    return False


bad = 0
for path in sorted((ROOT / "monitoring/grafana/dashboards").glob("*.json")):
    d = json.loads(path.read_text("utf-8"))
    print(f"== {d['title']}")
    for p in d["panels"]:
        if p["type"] == "text":
            continue
        queries = []
        for t in p["targets"]:
            q = json.loads(fill(json.dumps(t)))
            q.update({"intervalMs": 60000, "maxDataPoints": 500})
            queries.append(q)
        r = g.post("/api/ds/query", json={"queries": queries, "from": f"now-{RANGE}", "to": "now"})
        res = r.json().get("results", {})
        errs = [v.get("error") for v in res.values() if v.get("error")]
        ok = any(has_data(v.get("frames", [])) for v in res.values())
        note = p["fieldConfig"]["defaults"].get("noValue", "")
        status = "OK " if ok and not errs else ("ERR" if errs else "---")
        if status != "OK ":
            bad += 1
        print(f"  {status} {p['title']}" + (f"  [{errs[0][:160]}]" if errs else "") +
              (f"  (shows: {note})" if status == '---' and note else ""))
print("panels without data or with errors:", bad)
sys.exit(1 if bad else 0)
