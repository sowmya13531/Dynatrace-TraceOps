"""Optional AI triage: Claude Code (your SUBSCRIPTION login, no API key) investigates lab data READ-ONLY.

Safeguards (MCP security best practices):
  06  the MCP server config is PINNED (hash of type/url/command/args). Any change => refused until you re-pin.
      `npx ... @latest` or an unpinned npx package is refused.
  03  ONE approved tool (execute-dql). Tool results are treated as untrusted data (rules file).
  04  a URL-based server must be https and on dynatrace.com.
  07  lockdown switch, daily question limit, 180 s timeout, 2,000-character question limit.
  08  tamper-evident audit log of every decision (no questions' answers, no tokens).
  03  output guard: warns if the answer contains non-fake emails or non-Dynatrace URLs.

    python ai_triage/triage.py --pin        # after you added the MCP server and READ its config once
    python ai_triage/triage.py --check
    python ai_triage/triage.py --once "Summarise the checkout incident of the last 2 hours."
"""
import hashlib, json, re, subprocess, sys
from datetime import date
from pathlib import Path
HERE = Path(__file__).resolve().parent; ROOT = HERE.parent
sys.path.insert(0, str(HERE)); sys.path.insert(0, str(ROOT / "src"))
ALLOW = "execute-dql"           # the only approved tool (read-only). Add others only after reading their description.
SERVER = "dynatrace"            # name shown by: claude mcp list
PIN_FILE, STATE_FILE, MAX_QUESTIONS_PER_DAY = HERE / "server.pin", HERE / "triage_state.json", 20; SAFE_LINES = ("type:", "url:", "command:", "args:")
URL_OK = re.compile(r"^https://[a-z0-9.-]+\.dynatrace\.com(/|$)"); _EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@(?!example\.invalid)[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_URL = re.compile(r"https?://(?![a-z0-9.-]*dynatrace\.com)[^\s)\]>\"']+")

class Refused(Exception):
    pass

def server_fingerprint_lines(text):
    """Keep ONLY type/url/command/args lines (never env or headers, which may hold tokens)."""
    return [" ".join(s.split()) for s in (l.strip() for l in text.splitlines()) if s.lower().startswith(SAFE_LINES)]

def fingerprint(lines): return hashlib.sha256("\n".join(lines).encode("utf-8")).hexdigest()

def check_server_rules(lines):
    """Raise Refused if the server config breaks the rules. Returns nothing when OK."""
    joined = "\n".join(lines)
    if not lines: raise Refused("Could not read the server's type/url/command from `claude mcp get`. Refusing (fail closed).")
    for line in lines:
        low, value = line.lower(), line.partition(":")[2].strip()
        if low.startswith("url:") and not URL_OK.match(value): raise Refused(f"Server URL is not https on dynatrace.com: {value}")
        if low.startswith("command:") and re.search(r"(^|[\\/ ])(bash|sh|cmd|powershell|pwsh)(\.exe)?\s*$", value.lower()):
            raise Refused("Server is launched through a shell. Launch the program directly.")
    if re.search(r"\bnpx\b", joined) or re.search(r"\bnpm exec\b", joined):
        args_line = " ".join(l for l in lines if l.lower().startswith("args:"))
        if "@latest" in args_line or not re.search(r"@\d+\.\d+\.\d+", args_line): raise Refused("npx package is not pinned to an exact version (e.g. pkg@1.2.3). Pin it and re-add the server.")

def read_server_config(claude):
    out = subprocess.run([claude, "mcp", "get", SERVER], capture_output=True, text=True, timeout=60, encoding="utf-8", errors="replace")
    if out.returncode != 0: raise Refused(f"`claude mcp get {SERVER}` failed. Is the server added? (claude mcp list)")
    return server_fingerprint_lines(out.stdout)

def verify_pin(lines):
    if not PIN_FILE.exists(): raise Refused("Server config is not pinned yet. Review it, then run: python ai_triage/triage.py --pin")
    if PIN_FILE.read_text(encoding="utf-8").strip() != fingerprint(lines):
        raise Refused(f"Server config CHANGED since you pinned it (possible rug pull). Review `claude mcp get {SERVER}`; if the change is yours, run --pin again.")

def under_daily_limit(path=STATE_FILE, today=None, limit=MAX_QUESTIONS_PER_DAY, record=True):
    today = today or date.today().isoformat()
    try:
        state = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        state = {}
    if state.get(today, 0) >= limit: return False
    if record: Path(path).write_text(json.dumps({today: state.get(today, 0) + 1}), encoding="utf-8")
    return True

def output_flags(answer): return [msg for rx, msg in ((_EMAIL, "contains a non-fake email address"), (_URL, "contains a link that is not on dynatrace.com")) if rx.search(answer)]

def guarded_ask(question):
    import mcp_agent as agent
    from dtlab import audit, safety
    if safety.lockdown_active():
        audit.log("triage", "denied", reason="lockdown"); raise Refused("LOCKDOWN is ON. Run `python lab.py lockdown off` first.")
    claude = agent.find_claude(); lines = read_server_config(claude)
    check_server_rules(lines); verify_pin(lines)
    if not under_daily_limit():
        audit.log("triage", "denied", reason="daily_limit"); raise Refused(f"Daily limit of {MAX_QUESTIONS_PER_DAY} questions reached.")
    cfg = agent.Settings(SERVER, "Dynatrace", ALLOW, ""); cfg.rules_file = str(HERE / "rules_dynatrace.txt")
    answer, _, ok = agent.ask(claude, cfg, question); flags = output_flags(answer)
    audit.log("triage", "flagged" if flags else ("ok" if ok else "error"), pinned=fingerprint(lines)[:12], question_chars=len(question), flags=";".join(flags))
    if flags: answer = "SECURITY WARNING: this answer " + " and ".join(flags) + ". Treat it as untrusted and check the log source.\n\n" + answer
    return answer, ok

def main(argv=None):
    import argparse
    p = argparse.ArgumentParser(); p.add_argument("--pin", action="store_true")
    p.add_argument("--check", action="store_true"); p.add_argument("--once", metavar="QUESTION")
    a = p.parse_args(argv)
    try:
        import mcp_agent as agent
        if a.pin or a.check:
            lines = read_server_config(agent.find_claude()); print("Pinned fields (no secrets are read):")
            [print("  ", l) for l in lines]; check_server_rules(lines)
            if a.pin:
                PIN_FILE.write_text(fingerprint(lines) + "\n", encoding="utf-8")
                from dtlab import audit
                audit.log("triage_pin", "ok", pinned=fingerprint(lines)[:12]); print("Pinned. Any change to these fields will block triage until you re-pin.")
            else:
                verify_pin(lines); print("OK: config matches the pin and follows the rules.")
            return 0
        if a.once:
            answer, ok = guarded_ask(" ".join(a.once.split())[:2000]); print(answer)
            return 0 if ok else 1
        p.print_help()
        return 0
    except Refused as e:
        try:
            from dtlab import audit
            audit.log("triage", "denied", reason=str(e)[:80])
        except Exception:
            pass
        print("REFUSED:", e)
        return 2

if __name__ == "__main__": sys.exit(main())
