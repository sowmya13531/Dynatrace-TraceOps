"""Configuration + safety checks. Reads .env, validates it, NEVER prints a token."""
import os
import re
import stat
from pathlib import Path
from urllib.parse import urlparse
ROOT = Path(__file__).resolve().parents[2]
# The token file can live OUTSIDE the project (recommended in a synced folder): set DT_LAB_ENV_FILE=C:\labs-secrets\lab.env
ENV_FILE = Path(os.environ.get("DT_LAB_ENV_FILE") or (ROOT / ".env")); ENV_URL_RE = re.compile(r"^https://([a-z0-9]{6,12})\.apps\.dynatrace\.com/?$")
TOKEN_RE = re.compile(r"^dt0s\d{2}\.[A-Za-z0-9]+\.[A-Za-z0-9]+$")

class ConfigError(Exception):
    pass

def synced_folder_problem(path):
    """Tokens must never sit in a cloud-synced folder (OneDrive, Dropbox, Google Drive, iCloud)."""
    low = str(Path(path).resolve()).lower().replace("\\", "/")
    word = next((w for w in ("onedrive", "dropbox", "google drive", "googledrive", "icloud", "sharepoint") if w in low), None)
    return None if word is None else (f"The token file is inside a synced folder ({word}). Move it outside, e.g. " "C:\\labs-secrets\\lab.env, and point DT_LAB_ENV_FILE to it (see docs/GUIDE.md).")

def load_env_file(path=ENV_FILE):
    if not Path(path).exists(): return {}
    lines = [l.strip() for l in Path(path).read_text(encoding="utf-8-sig").splitlines()]   # utf-8-sig: ignore Notepad BOM
    return {n.strip(): v.strip().strip('"').strip("'") for n, v in (l.split("=", 1) for l in lines if "=" in l and not l.startswith("#"))}

def mask(token):
    """Show only the shape of a token, never the secret part."""
    if not token: return "(not set)"
    parts = token.split(".")
    return f"{parts[0]}.[hidden]" if len(parts) == 3 else "[hidden]"

class Config:
    def __init__(self, env_id, ingest_token, query_token, urls, test_mode=False):
        self.env_id, self.ingest_token, self.query_token = env_id, ingest_token, query_token
        self.urls, self.test_mode = urls, test_mode      # urls: dict with ingest, events, query, poll

    @property
    def host(self): return urlparse(self.urls["ingest"]).netloc

def load_config(need=(), env_path=ENV_FILE, environ=None):
    """need: any of 'ingest', 'query'. Raises ConfigError with a plain-language message."""
    environ = os.environ if environ is None else environ
    from .safety import lockdown_active
    if lockdown_active() and not environ.get("DT_LAB_TEST_BASE"):
        raise ConfigError("LOCKDOWN is ON: all network actions are blocked. Run `python lab.py lockdown off` " "when you are sure it is safe.")
    if environ is os.environ and Path(env_path).exists() and synced_folder_problem(env_path): raise ConfigError(synced_folder_problem(env_path))
    file_values = load_env_file(env_path); get = lambda k: environ.get(k) or file_values.get(k, "")
    test_base = environ.get("DT_LAB_TEST_BASE", "")     # Test mode: only ever a local fake server (tests/, never real runs)
    if test_base:
        if urlparse(test_base).hostname != "127.0.0.1": raise ConfigError("DT_LAB_TEST_BASE may only point to 127.0.0.1 (local fake server).")
        base = test_base.rstrip("/")
        urls = {"ingest": base + "/ingest", "events": base + "/events", "query": base + "/query:execute", "poll": base + "/query:poll"}
        return Config("local", get("DT_INGEST_TOKEN") or "dt0s16.test.test", get("DT_QUERY_TOKEN") or "dt0s16.testq.testq", urls, test_mode=True)
    env_url = get("DT_ENVIRONMENT").strip()
    parsed = urlparse(env_url)       # Be forgiving: if the whole address-bar URL was pasted, keep only https://<host>
    if parsed.scheme == "https" and parsed.netloc and "@" not in parsed.netloc: env_url = f"https://{parsed.netloc}"
    m = ENV_URL_RE.match(env_url)
    if not m:
        raise ConfigError("DT_ENVIRONMENT must look like https://abc12345.apps.dynatrace.com " "(the address of your OWN trial; no '.live.', no path). Check your token file (see `python lab.py where`).")
    env_id, ingest_token, query_token = m.group(1), get("DT_INGEST_TOKEN"), get("DT_QUERY_TOKEN")
    for label, tok, needed in (("DT_INGEST_TOKEN", ingest_token, "ingest" in need), ("DT_QUERY_TOKEN", query_token, "query" in need)):
        if needed and not tok: raise ConfigError(f"{label} is missing in .env (see docs/00-START-HERE.md, step 4).")
        if tok and not TOKEN_RE.match(tok): raise ConfigError(f"{label} does not look like a platform token (dt0s..). Create a new one; copy the WHOLE token once.")
    if ingest_token and query_token and ingest_token == query_token: raise ConfigError("Use TWO different tokens: a write-only ingest token and a read-only query token.")
    live, apps = f"https://{env_id}.live.dynatrace.com", f"https://{env_id}.apps.dynatrace.com"
    urls = {"ingest": f"{live}/api/v2/logs/ingest", "events": f"{apps}/platform/ingest/v1/events",     # events: optional day-1 experiment
            "query": f"{apps}/platform/storage/query/v1/query:execute", "poll": f"{apps}/platform/storage/query/v1/query:poll"}
    return Config(env_id, ingest_token, query_token, urls)

def env_file_warnings(path=ENV_FILE):
    """Return warnings about the .env file itself (permissions)."""
    p, warnings = Path(path), []
    if p.exists() and os.name == "posix":
        mode = stat.S_IMODE(p.stat().st_mode)
        if mode & 0o077: warnings.append(f".env is readable by other users (mode {oct(mode)}). Run: chmod 600 .env")
    return warnings
