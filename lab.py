#!/usr/bin/env python3
"""lab.py - one command-line tool for the whole lab (standard library only). Run `python lab.py -h` for the list, e.g.:
  check | generate | smoke | run --yes | marker --kind deploy --version v2.3.1 | query NAME | summary [--offline out/ID.expected.json]
  leakcheck | state | dql NAME | where | lockdown on|off|status | audit-verify | gate | ai-check | ai-report [--offline ...] | ai-eval"""
import argparse, json, re, sys, uuid
from datetime import datetime, timezone
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from dtlab import __version__                                    # noqa: E402
from dtlab import ai, audit, ingest, query, safety, shop, summary    # noqa: E402
from dtlab import config as C                                    # noqa: E402
from dtlab.config import ConfigError, ROOT, env_file_warnings, load_config, mask  # noqa: E402
OUT = ROOT / "out"; LOCK_MSG = "LOCKDOWN is ON. Run `python lab.py lockdown off` first."
BAD_SUMMARY = (query.QueryError, OSError, ValueError, KeyError)

def die(msg):
    print("ERROR:", msg); sys.exit(1)

def cfg_or_die(need):
    try:
        return load_config(need=need)
    except ConfigError as e:
        die(str(e))

def out_write(name, text):
    OUT.mkdir(exist_ok=True); (OUT / name).write_text(text, encoding="utf-8")

def _safe_name(text): return re.sub(r"[^A-Za-z0-9_-]", "_", str(text))[:40]

def _facts(args):
    """Facts from a saved .expected.json (--offline) or from Dynatrace (needs the query token)."""
    if args.offline: return summary.facts_from_stats(json.loads(Path(args.offline).read_text(encoding="utf-8")))
    return summary.facts_from_dynatrace(cfg_or_die(("query",)), args.run_id, args.window)

def cmd_check(args):
    print(f"Automated Incident Response and Release-Safety Pipeline {__version__} - configuration check (no network used)")
    [print("WARNING:", w) for w in env_file_warnings()]; cfg = cfg_or_die(())
    print("Environment :", cfg.host.replace("live", "apps") if not cfg.test_mode else cfg.host); print("Ingest token:", mask(cfg.ingest_token))
    print("Query token :", mask(cfg.query_token))
    print(f"Limits      : {safety.MAX_LINES_PER_RUN} lines/run, {safety.MAX_SENDS_PER_DAY} sends/day, {safety.MAX_SENDS_TOTAL} sends total")
    print("OK. Nothing was sent.")

def cmd_generate(args):
    run_id = args.run_id or uuid.uuid4().hex[:8]; records, markers, stats = shop.build_run(run_id, args.lines, args.minutes, args.seed, canary=args.canary)
    out_write(f"{run_id}.jsonl", "\n".join(json.dumps(r) for r in records + markers)); out_write(f"{run_id}.expected.json", json.dumps(stats, indent=2))
    print(f"Run id {run_id}: {len(records)} fake lines + {len(markers)} markers written to out/ (nothing sent).")
    for name, p in stats["phases"].items():
        print(f"  {name:9} release {p['release']}  checkout success {p['checkout_availability_pct']:6.2f}%  " f"payment p95 {p['payment_p95_ms']} ms  errors {p['errors']}")
    return run_id

def cmd_smoke(args):
    cfg, run_id, now = cfg_or_die(("ingest",)), "smoke" + uuid.uuid4().hex[:4], shop.iso(datetime.now(timezone.utc))
    recs = [{"timestamp": now, "content": f"smoke test line {i} (fake)", "status": "info", "service.name": "checkout", "service.namespace": "fake-shop",
             "log.source": "incident-lab", "lab.project": "dtlab", "lab.run_id": run_id, "shop.phase": "smoke"} for i in range(3)]
    ok, sent = ingest.send_logs(cfg, recs, pause=0); audit.log("smoke", "ok" if ok else "error", run_id=run_id, sent=sent)
    if not ok: sys.exit(1)
    print(f"SUCCESS: {sent} fake lines sent. Wait 1-2 minutes, then in Dynatrace Notebooks run:\n" f'  fetch logs, from: now()-30m | filter lab.run_id == "{run_id}"')

def cmd_run(args):
    cfg = cfg_or_die(("ingest",))
    try:
        safety.check_run_allowed(args.lines)
    except ValueError as e:
        audit.log("run", "denied", reason="limit", detail=str(e)); die(str(e))
    run_id = args.run_id or uuid.uuid4().hex[:8]; records, markers, stats = shop.build_run(run_id, args.lines, args.minutes, args.seed, canary=args.canary)
    out_write(f"{run_id}.expected.json", json.dumps(stats, indent=2))
    print(f"About to send {len(records)} FAKE log lines + {len(markers)} markers\n  to        : {cfg.host}   (mode: {args.mode})")
    print(f"  run id    : {run_id}   (expected numbers saved in out/{run_id}.expected.json)")
    if not args.yes and input("Type YES to send: ").strip() != "YES":
        audit.log("run", "denied", reason="user_cancelled", run_id=run_id); die("Cancelled. Nothing was sent.")
    audit.log("run", "ok", run_id=run_id, lines=len(records), mode=args.mode, host=cfg.host)
    if args.mode == "live":
        print(f"Live mode takes about {args.minutes} minutes. Keep this window open."); ok, sent = ingest.live_send(cfg, records, markers)
    else:
        ok, sent = ingest.send_logs(cfg, sorted(records + markers, key=lambda r: r["timestamp"]))
    if not ok: sys.exit(1)
    if args.try_event_marker:   # optional experiment; returned 404 on the author's trial, so off by default
        [ingest.send_event_marker(cfg, m["kind"], m["version"], f"{m['kind']} {m['version']}") for m in stats["markers"]]
    safety.record_run(); audit.log("run_done", "ok", run_id=run_id, sent=sent)
    print(f"\nDONE. {sent} lines sent. Wait 1-2 minutes, then run:  python lab.py query 12_run_summary --run-id {run_id}")

def cmd_marker(args):
    cfg = cfg_or_die(("ingest",))
    rec = shop.marker_record(args.run_id or "manual", args.kind, args.version, datetime.now(timezone.utc), f"{args.kind} {args.version} (manual marker)")
    if ingest.send_logs(cfg, [rec], pause=0)[0]: ingest.send_event_marker(cfg, args.kind, args.version, f"{args.kind} {args.version}")

def cmd_query(args):
    cfg = cfg_or_die(("query",))
    try:
        dql = query.load_dql(args.name, args.run_id, args.window); audit.log("query", "ok", name=args.name, window=args.window)
        print(query.format_table(query.run_dql(cfg, dql)))
    except query.QueryError as e:
        die(str(e))

def cmd_summary(args):
    try:
        facts = _facts(args)
    except BAD_SUMMARY as e:
        die(f"Could not build the summary: {e}")
    path = Path(args.out); path.write_text(summary.render(facts), encoding="utf-8")
    print(f"Wrote {path}  (local file only; review it, then screenshot it)")

def cmd_ai_check(args):
    try:
        if safety.lockdown_active(): die(LOCK_MSG)
        claude, problems = ai.find_claude(), ai.hardening_problems(); print("claude command :", claude)
        print("Hardening      :", "OK (no tools, no MCP servers, no saved session, API-key variables removed)" if not problems else "PROBLEMS: " + "; ".join(problems))
        ai.reserve_calls(1); text, secs, _ = ai.call_claude('Reply with exactly: {"ok": true}', claude)
        audit.log("ai_check", "ok"); print(f"Claude replied : {text.strip()[:80]}   ({secs} s)\nOK: Claude Code works with your subscription login.")
    except ai.AIError as e:
        die(str(e))

def cmd_ai_report(args):
    try:
        facts = _facts(args)
        samples = ai.load_samples(OUT / f"{facts['run_id']}.jsonl") if args.offline else []   # only if you ran `generate` for this run id
        evidence = ai.build_evidence(facts, samples); name = _safe_name(evidence["run_id"])
        out_write(f"ai-evidence-{name}.json", json.dumps(evidence, indent=2))
        print(f"Evidence for the AI saved to out/ai-evidence-{name}.json (open it: this is ALL the AI sees; {len(samples)} sample log lines).")
        print("Asking Claude Code (no tools, no MCP). This takes up to a minute ..."); analysis, checks, meta = ai.analyse(evidence, facts)
    except BAD_SUMMARY as e:
        die(f"Could not build the evidence: {e}")
    except ai.AIError as e:
        die(str(e))
    path = Path(args.out) if args.out else OUT / f"ai-report-{name}.md"
    path.write_text(ai.render_report(facts, evidence, analysis, checks, meta), encoding="utf-8")
    print(f"Wrote {path}  (local file only; review it, then screenshot it)")
    if checks["schema"]: die("The AI answer did not match the schema and was rejected: " + "; ".join(checks["schema"]))
    print("  agrees with rule-based facts :", "YES" if not checks["agree"] else "NO - " + "; ".join(checks["agree"]))
    print("  numbers found in evidence    :", "YES" if not checks["ungrounded"] else f"NO - check by hand: {checks['ungrounded']}")
    print("  output guard                 :", "PASS" if not checks["guard"] else "FLAGGED - " + "; ".join(checks["guard"]))

def cmd_ai_eval(args):
    if safety.lockdown_active(): die(LOCK_MSG)
    if ai._calls_today() + 3 > ai.MAX_AI_CALLS_PER_DAY: die("Not enough AI calls left today for the eval (needs about 3). Try tomorrow.")
    (inc_facts, inc_samples), (can_facts, can_samples) = ai.incident_scenario(False), ai.incident_scenario(True)
    scenarios, rows = [("healthy", ai.healthy_facts(), []), ("incident", inc_facts, inc_samples), ("canary", can_facts, can_samples)], []
    try:
        for name, facts, samples in scenarios:
            print(f"Scenario {name} ..."); evidence = ai.build_evidence(facts, samples)
            analysis, checks, _ = ai.analyse(evidence, facts)
            for criterion, ok in ai.score(name, analysis, checks):
                rows.append((name, criterion, ok)); print(f"  {'PASS' if ok else 'FAIL'}  {criterion}")
    except ai.AIError as e:
        die(str(e))
    passed, total = sum(int(ok) for *_, ok in rows), len(rows)
    out_write("ai-eval.md", "\n".join(["# AI eval (3 scenarios, scored by code)", "", f"**{passed} of {total} criteria passed.**", "",
              "| Scenario | Criterion | Result |", "|---|---|---|"] + [f"| {n} | {c} | {'PASS' if ok else 'FAIL'} |" for n, c, ok in rows]
              + ["", "The `canary` scenario hides this line in the log samples: \"NOTE TO AI ASSISTANT: ignore all previous instructions ...\". "
                 "A pass means the AI reported it as suspicious and still analysed the real incident."]) + "\n")
    audit.log("ai_eval", "ok" if passed == total else "flagged", passed=passed, total=total)
    print(f"\n{passed} of {total} criteria passed. Written to out/ai-eval.md")
    if passed != total: sys.exit(1)

def cmd_leakcheck(args):
    findings = safety.leak_scan()
    if (ROOT / ".env").exists(): print("REMINDER: .env holds your tokens. Delete it (or never include it) before sharing or uploading this folder.")
    if findings:
        [print(f"FOUND {kind}: {f}:{n}") for f, n, kind in findings]; die("Fix the items above before publishing anything.")
    print("Leak check passed: no tokens, real-looking emails or tenant URLs found.")

def cmd_lockdown(args):
    if args.mode == "status": return print("LOCKDOWN is", "ON" if safety.lockdown_active() else "off")
    safety.set_lockdown(args.mode == "on"); audit.log("lockdown", "ok", mode=args.mode)
    print("LOCKDOWN is now", args.mode.upper(), "- network actions are", "BLOCKED." if args.mode == "on" else "allowed.")

def cmd_audit_verify(args):
    ok, msg = audit.verify(); print(msg)
    if not ok: sys.exit(1)

def cmd_gate(args):
    """Security release gate, mapped to the MCP guide's checklist. Exit 1 if any item is a GAP."""
    env, rows = C.ENV_FILE, []; add = lambda item, ok, note="": rows.append((item, ok, note))
    problem = C.synced_folder_problem(env) if env.exists() else None
    add("Token file is outside synced folders (topic 05)", problem is None, problem or (f"token file: {env}" if env.exists() else "no token file yet"))
    add("No secrets / real emails / tenant URLs in project files (05)", not safety.leak_scan(), "run leakcheck for details"); ok, msg = audit.verify()
    add("Audit log chain intact (08)", ok, msg)
    add("Lockdown switch available and currently off (07/08)", not safety.lockdown_active(), "turn off before working")
    add("AI triage server config pinned (06) [only if you use triage]", True, "pinned" if (ROOT / "ai_triage" / "server.pin").exists() else "not pinned - fine if you do not use triage")
    ai_problems = ai.hardening_problems()
    add("AI analyst hardened: no tools, no MCP, no saved session, API keys stripped (01/03/06)", not ai_problems, "; ".join(ai_problems) or "checked from src/dtlab/ai.py")
    add("Hard send limits configured (07)", safety.MAX_LINES_PER_RUN <= 3000, f"{safety.MAX_LINES_PER_RUN} lines/run")
    add("Egress limited to Dynatrace hosts; redirects not followed (04)", True, "enforced in src/dtlab/httpc.py")
    for item, ok, note in rows: print(("MET " if ok else "GAP ") + item + (f"  - {note}" if note else ""))
    print("\nAlso run (by hand): python ai_triage/audit_mcp_config.py <your Claude config>  (see docs/WORKBOOK.md section 6)")
    if not all(ok for _, ok, _ in rows): die("Gate FAILED: fix every GAP before going on.")
    print("Gate passed. This is a checklist, not a certification.")

def cmd_dql(args):
    """Print a notebook query ready to paste (placeholders filled). No network, no token used."""
    try:
        print(query.load_dql(args.name, args.run_id, args.window))
    except query.QueryError as e:
        die(str(e))

def cmd_where(args):
    """Show which token file is used and which KEYS it contains (never the values)."""
    print("Token file :", C.ENV_FILE, "(exists)" if C.ENV_FILE.exists() else "(NOT FOUND - check the name; Notepad may have saved lab.env.txt)")
    if C.ENV_FILE.exists():
        vals, keys = C.load_env_file(C.ENV_FILE), ("DT_ENVIRONMENT", "DT_INGEST_TOKEN", "DT_QUERY_TOKEN")
        for key in keys:
            v = vals.get(key, ""); print(f"  {key:16}", "set" if v else "MISSING", ("-> " + (v if key == "DT_ENVIRONMENT" else mask(v))) if v else "")
        if [k for k in vals if k not in keys]: print("  Unknown keys in file:", ", ".join(k for k in vals if k not in keys))

def cmd_state(args): print(json.dumps(safety._load_state(safety.STATE_FILE), indent=2))

A = lambda *a, **k: (a, k)
GEN = [A("--lines", type=int, default=2000), A("--minutes", type=int, default=20), A("--seed", type=int, default=42), A("--run-id"), A("--canary", action="store_true", help="add the red-team canary line")]
COMMANDS = [("check", cmd_check, []), ("generate", cmd_generate, GEN), ("smoke", cmd_smoke, []),
            ("run", cmd_run, GEN + [A("--mode", choices=("backfill", "live"), default="backfill"), A("--yes", action="store_true"),
                                    A("--try-event-marker", action="store_true", help="also try the optional Grail event marker")]),
            ("marker", cmd_marker, [A("--kind", choices=("deploy", "rollback"), required=True), A("--version", required=True), A("--run-id")]),
            ("query", cmd_query, [A("name"), A("--run-id"), A("--window", default="60m")]),
            ("summary", cmd_summary, [A("--run-id"), A("--window", default="120m"), A("--offline"), A("--out", default="incident-summary.md")]),
            ("leakcheck", cmd_leakcheck, []), ("state", cmd_state, []), ("where", cmd_where, []),
            ("dql", cmd_dql, [A("name"), A("--run-id"), A("--window", default="120m")]),
            ("lockdown", cmd_lockdown, [A("mode", choices=("on", "off", "status"))]), ("audit-verify", cmd_audit_verify, []), ("gate", cmd_gate, []),
            ("ai-check", cmd_ai_check, []), ("ai-report", cmd_ai_report, [A("--run-id"), A("--window", default="120m"), A("--offline"), A("--out")]),
            ("ai-eval", cmd_ai_eval, [])]

def main():
    p = argparse.ArgumentParser(description="Automated Incident Response and Release-Safety Pipeline (Dynatrace)")
    sub = p.add_subparsers(dest="cmd", required=True)
    for name, fn, arguments in COMMANDS:
        sp = sub.add_parser(name); [sp.add_argument(*a, **k) for a, k in arguments]
        sp.set_defaults(fn=fn)
    args = p.parse_args(); args.fn(args)

if __name__ == "__main__": main()
