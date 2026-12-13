"""Run DQL with the READ-ONLY query token (Grail Query API: execute, then poll)."""
import json
import time
from pathlib import Path
from .config import ROOT
from .httpc import request, explain
DQL_DIR = ROOT / "dql"

class QueryError(Exception):
    pass

def load_dql(name, run_id=None, window="60m"):
    """Load dql/<name>.dql, fill {{WINDOW}} and {{RUN_FILTER}}. Lines starting with // are comments."""
    from .safety import valid_query_name, valid_window, valid_run_id
    if not valid_query_name(name): raise QueryError("Query name may only contain letters, numbers and underscores.")
    if not valid_window(window): raise QueryError("Window must look like 30m, 2h or 1d.")
    if run_id and not valid_run_id(run_id): raise QueryError("run id may only contain letters, numbers, - and _")
    path = DQL_DIR / (name if name.endswith(".dql") else name + ".dql")
    if not path.exists(): raise QueryError(f"No such query file: {path.name}")
    text = "\n".join(line for line in path.read_text(encoding="utf-8").splitlines() if not line.lstrip().startswith("//"))
    run_filter = f'| filter lab.run_id == "{run_id}"' if run_id else ""
    return text.replace("{{WINDOW}}", window).replace("{{RUN_FILTER}}", run_filter).strip()

def run_dql(cfg, query, max_records=500, wait_s=90):
    code, text = request("POST", cfg.urls["query"], cfg.query_token, {"query": query, "maxResultRecords": max_records, "requestTimeoutMilliseconds": 30000})
    if code not in (200, 202): raise QueryError(f"Query failed (HTTP {code}). {explain(code)} {text[:300]}")
    data = json.loads(text or "{}"); deadline = time.time() + wait_s
    while True:
        state = data.get("state")
        if state == "SUCCEEDED" or (state is None and "result" in data): return (data.get("result") or {}).get("records", [])
        if state in ("FAILED", "CANCELLED"): raise QueryError(f"Query {state}: {json.dumps(data.get('error') or data)[:300]}")
        token = data.get("requestToken")
        if not token or time.time() > deadline: raise QueryError("Query did not finish in time. Try a shorter window.")
        time.sleep(2)
        from urllib.parse import quote
        code, text = request("GET", f"{cfg.urls['poll']}?request-token={quote(token)}", cfg.query_token)
        if code != 200: raise QueryError(f"Polling failed (HTTP {code}). {explain(code)}")
        data = json.loads(text or "{}")

def format_table(records, limit=25):
    if not records: return "(no rows)"
    cols = []
    for r in records:
        for k in r:
            if k not in cols: cols.append(k)
    rows = [[str(r.get(c, ""))[:40] for c in cols] for r in records[:limit]]; widths = [max(len(c), *(len(row[i]) for row in rows)) for i, c in enumerate(cols)]
    line = lambda cells: "  ".join(c.ljust(w) for c, w in zip(cells, widths)); out = [line(cols), line(["-" * w for w in widths])] + [line(r) for r in rows]
    if len(records) > limit: out.append(f"... {len(records) - limit} more rows")
    return "\n".join(out)
