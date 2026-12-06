"""Tamper-evident audit log (MCP guide topic 08).

One JSON line per security-relevant decision. Each line holds the SHA-256 of the previous line, so
editing or deleting a line breaks the chain (`python lab.py audit-verify`).
Logged: what was decided and why. NEVER logged: tokens, prompts, answers, log contents.
"""
import hashlib
import json
import time
from pathlib import Path
from .config import ROOT
AUDIT_FILE = ROOT / "audit" / "audit.jsonl"; GENESIS = "0" * 64
MAX_VALUE_LEN = 200

def _clean(value):
    text = str(value).replace("\r", " ").replace("\n", " ")      # stop log injection
    return text[:MAX_VALUE_LEN]

def _last_hash(path):
    try:
        lines = Path(path).read_text(encoding="utf-8").splitlines()
    except OSError:
        return GENESIS
    return json.loads(lines[-1])["hash"] if lines else GENESIS

def _digest(prev, body): return hashlib.sha256((prev + json.dumps(body, sort_keys=True)).encode("utf-8")).hexdigest()

def log(event, decision="ok", path=AUDIT_FILE, **fields):
    """event: short name (run, query, triage, lockdown...). decision: ok / denied / error / flagged."""
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    body = {"time": time.strftime("%Y-%m-%dT%H:%M:%S"), "event": _clean(event), "decision": _clean(decision)}
    body.update({k: _clean(v) for k, v in fields.items() if k not in ("token", "secret", "password")}); prev = _last_hash(path)
    body["prev"] = prev; body["hash"] = _digest(prev, {k: v for k, v in body.items() if k != "hash"})
    with open(path, "a", encoding="utf-8") as f: f.write(json.dumps(body, sort_keys=True) + "\n")

def verify(path=AUDIT_FILE):
    """Return (ok, message)."""
    path = Path(path)
    if not path.exists(): return True, "No audit log yet."
    prev = GENESIS
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        try:
            entry = json.loads(line)
        except ValueError:
            return False, f"Line {number} is not valid JSON."
        if entry.get("prev") != prev: return False, f"Chain broken at line {number} (a line was removed or reordered)."
        body = {k: v for k, v in entry.items() if k != "hash"}
        if _digest(prev, body) != entry.get("hash"): return False, f"Line {number} was modified."
        prev = entry["hash"]
    return True, f"Audit log OK ({number} entries)."
