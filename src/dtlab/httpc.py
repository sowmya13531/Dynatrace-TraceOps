"""Tiny HTTP helper (standard library only).

Security (MCP guide topics 04, 05):
- egress allowlist: HTTPS to your Dynatrace hosts only (127.0.0.1 only in tests)
- redirects are NEVER followed (a redirect would send your bearer token to another host)
- response size cap and timeouts
- secrets redacted in every error text
"""
import json
import re
import time
import urllib.error
import urllib.parse
import urllib.request
from .safety import redact
ALLOWED_HOST = re.compile(r"^[a-z0-9]{6,12}\.(apps|live)\.dynatrace\.com$"); MAX_RESPONSE_BYTES = 5 * 1024 * 1024

class EgressBlocked(Exception):
    pass

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None          # -> HTTPError 3xx is raised; we never follow it

_OPENER = urllib.request.build_opener(_NoRedirect)

def check_egress(url):
    """Raise EgressBlocked unless the URL is https://<id>.(apps|live).dynatrace.com or local test server."""
    p = urllib.parse.urlparse(url)
    if p.scheme == "http" and p.hostname == "127.0.0.1": return
    if p.scheme != "https" or not ALLOWED_HOST.match(p.hostname or ""): raise EgressBlocked(f"Blocked: {p.hostname or url} is not an allowed Dynatrace host (https only).")
    if p.username or p.password or "@" in p.netloc: raise EgressBlocked("Blocked: credentials inside a URL are not allowed.")

def request(method, url, token, body=None, timeout=30, retries=3):
    """Returns (status_code, text). status 0 = network problem or blocked."""
    try:
        check_egress(url)
    except EgressBlocked as err:
        return 0, str(err)
    data = None if body is None else json.dumps(body).encode("utf-8"); headers = {"Authorization": f"Bearer {token}", "Accept": "application/json"}
    if data is not None: headers["Content-Type"] = "application/json; charset=utf-8"
    for attempt in range(1, retries + 1):
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with _OPENER.open(req, timeout=timeout) as resp: return resp.status, resp.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")
        except urllib.error.HTTPError as err:
            if 300 <= err.code < 400: return err.code, "Blocked: the server tried to redirect; redirects are not followed."
            text = redact(err.read(MAX_RESPONSE_BYTES).decode("utf-8", "replace")); retryable = err.code in (429, 503) or (err.code == 502 and method == "GET")
            if retryable and attempt < retries:
                time.sleep(min(2 ** attempt, 8))
                continue
            return err.code, text
        except urllib.error.URLError as err:
            return 0, redact(f"Could not reach the address: {err.reason}")
    return 0, "Gave up after retries."

EXPLAIN = {
    0: "Network problem or blocked address. Check DT_ENVIRONMENT and your internet/proxy.",
    400: "Dynatrace did not accept the data format.",
    401: "Token is wrong, expired or copied incompletely. Create a new one.",
    403: "Token is missing a scope. Ingest token: openpipeline:logs:ingest (+ storage:events:write for "
         "markers). Query token: storage:logs:read (+ storage:buckets:read).",
    404: "Address not found. Is DT_ENVIRONMENT your trial's address?",
    429: "Dynatrace is busy. Wait a minute and retry.",
}

def explain(code): return EXPLAIN.get(code, "Unexpected answer. Read the text above.")
