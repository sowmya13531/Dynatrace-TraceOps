"""Safety helpers: secret redaction, run limits, leak check, lockdown (kill switch), input validation."""
import json
import re
from datetime import date
from pathlib import Path
from .config import ROOT
STATE_FILE = ROOT / ".lab_state.json"; MAX_LINES_PER_RUN, MAX_SENDS_PER_DAY, MAX_SENDS_TOTAL = 3000, 6, 20
SECRET_PATTERNS = [(re.compile(r"dt0[a-z]\d{2}\.[A-Za-z0-9._-]+"), "dt0s16.[REDACTED]"), (re.compile(r"(?i)(bearer|api-token)\s+[A-Za-z0-9._~+/=-]{8,}"), r"\1 [REDACTED]"), (re.compile(r"sk-ant-[A-Za-z0-9_-]+"), "sk-ant-[REDACTED]")]

def redact(text):
    for pattern, repl in SECRET_PATTERNS: text = pattern.sub(repl, str(text))
    return text

# ---- run limits ------------------------------------------------------------------------------
def _load_state(path):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"total": 0, "days": {}}

def check_run_allowed(lines, path=STATE_FILE):
    """Raise ValueError when a send would break the lab's own limits."""
    if lines > MAX_LINES_PER_RUN: raise ValueError(f"Refusing {lines} lines: the limit is {MAX_LINES_PER_RUN} per run.")
    state = _load_state(path)
    if state["days"].get(date.today().isoformat(), 0) >= MAX_SENDS_PER_DAY: raise ValueError(f"Daily limit reached ({MAX_SENDS_PER_DAY} sends). Come back tomorrow.")
    if state["total"] >= MAX_SENDS_TOTAL: raise ValueError(f"Total limit reached ({MAX_SENDS_TOTAL} sends). The lab is meant to be small.")

def record_run(path=STATE_FILE):
    state, today = _load_state(path), date.today().isoformat(); state["total"] += 1
    state["days"][today] = state["days"].get(today, 0) + 1; Path(path).write_text(json.dumps(state, indent=2), encoding="utf-8")

# ---- leak check ------------------------------------------------------------------------------
LEAK_PATTERNS = [(re.compile(r"dt0[a-z]\d{2}\.[A-Za-z0-9]{8,}\.[A-Za-z0-9]{8,}"), "Dynatrace token"),
                 (re.compile(r"sk-ant-[A-Za-z0-9_-]{10,}"), "Anthropic key"),
                 (re.compile(r"(?i)authorization:\s*(bearer|api-token)\s+[A-Za-z0-9._-]{16,}"), "Authorization header"),
                 (re.compile(r"[A-Za-z0-9._-]+@(?!example\.invalid)[A-Za-z0-9-]+\.(com|org|net|io|in)\b"), "real-looking email"),
                 (re.compile(r"https://[a-z0-9]{8}\.(apps|live)\.dynatrace\.com"), "tenant URL")]
SKIP_DIRS = {"out", "__pycache__", ".venv", "venv"}; SKIP_FILES = {".env", ".lab_state.json"}
ALLOWED_TENANT_PLACEHOLDERS = ("abc12345", "yourenvid", "xxxxxxxx")

def _is_allowed(kind, match, line):
    """Tests and docs use fake values, so those are allowed."""
    return ((kind == "tenant URL" and any(p in match.group(0) for p in ALLOWED_TENANT_PLACEHOLDERS)) or (kind == "Dynatrace token" and re.search(r"(?i)(example|fake|test|xxxx|redacted)", line)))

def leak_scan(root=ROOT):
    """Return a list of (file, line_number, kind)."""
    findings = []
    for path in sorted(Path(root).rglob("*")):
        if not path.is_file() or path.name in SKIP_FILES or any(p in SKIP_DIRS for p in path.relative_to(root).parts): continue
        if path.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".zip", ".pyc"}: continue
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            continue
        for number, line in enumerate(text.splitlines(), 1):
            for pattern, kind in LEAK_PATTERNS:
                match = pattern.search(line)
                if match and not _is_allowed(kind, match, line): findings.append((str(path.relative_to(root)), number, kind))
    return findings

# ---- lockdown (kill switch) and input validation ---------------------------------------------
LOCKDOWN_FILE = ROOT / ".lockdown"

def lockdown_active(path=LOCKDOWN_FILE): return Path(path).exists()

def set_lockdown(on, path=LOCKDOWN_FILE):
    if on: Path(path).write_text("locked\n", encoding="utf-8")
    elif Path(path).exists():
        Path(path).unlink()

_NAME_RE, _WINDOW_RE, _RUN_ID_RE = (re.compile(r"^[A-Za-z0-9_]{1,60}(\.dql)?$"), re.compile(r"^[1-9][0-9]{0,2}[mhd]$"), re.compile(r"^[A-Za-z0-9_-]{1,40}$"))
valid_query_name = lambda name: bool(_NAME_RE.match(name or "")); valid_window = lambda window: bool(_WINDOW_RE.match(window or ""))
valid_run_id = lambda run_id: bool(_RUN_ID_RE.match(run_id or ""))
