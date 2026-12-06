"""Send fake logs and release markers to YOUR Dynatrace trial (write-only token)."""
import time
from datetime import datetime, timezone
from .httpc import request, explain
from .shop import iso

def send_logs(cfg, records, batch_size=200, pause=0.5, progress=print):
    """POST records in batches. Returns (ok, sent). Stops at the first failure."""
    sent = 0
    for i in range(0, len(records), batch_size):
        batch = records[i:i + batch_size]; code, text = request("POST", cfg.urls["ingest"], cfg.ingest_token, batch)
        if code not in (200, 204):
            progress(f"FAILED (HTTP {code}). {explain(code)}")
            if text: progress("Dynatrace said: " + text[:300])
            return False, sent
        if code == 200 and text.strip(): progress("Note: some lines may have been skipped: " + text[:200])
        sent += len(batch); progress(f"  sent {sent}/{len(records)}")
        time.sleep(pause)
    return True, sent

def send_event_marker(cfg, kind, version, title, progress=print):
    """Extra, optional: a Grail event (needs scope storage:events:write). Failure is NOT fatal;
    the log marker is the one the notebooks and dashboards use."""
    body = {"event.type": "deployment", "event.kind": "release-marker", "event.provider": "incident-lab",
            "event.status": "finished", "event.name": f"{kind} {version}", "event.description": title,
            "shop.release": version, "lab.project": "dtlab", "timestamp": iso(datetime.now(timezone.utc))}
    code, text = request("POST", cfg.urls["events"], cfg.ingest_token, body)
    if code in (200, 201, 202, 204):
        progress(f"  event marker accepted (HTTP {code})")
        return True
    progress(f"  event marker not accepted (HTTP {code}). {explain(code)} The log marker still exists.")
    return False

def live_send(cfg, records, markers, progress=print, speed=1.0):
    """Live mode: re-stamp records so they arrive in real time over the story's length."""
    from datetime import timedelta
    if not records: return True, 0
    first = datetime.strptime(records[0]["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc); begin = datetime.now(timezone.utc)
    sent, pending = 0, sorted(records + markers, key=lambda r: r["timestamp"])
    for rec in pending:
        t = datetime.strptime(rec["timestamp"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc); due = begin + (t - first) / speed
        wait = (due - datetime.now(timezone.utc)).total_seconds()
        if wait > 0: time.sleep(wait)
        rec = dict(rec, timestamp=iso(datetime.now(timezone.utc))); code, text = request("POST", cfg.urls["ingest"], cfg.ingest_token, [rec])
        if code not in (200, 204):
            progress(f"FAILED (HTTP {code}). {explain(code)}")
            return False, sent
        sent += 1
        if sent % 100 == 0: progress(f"  live: sent {sent}")
    return True, sent
