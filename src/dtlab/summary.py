"""Local incident summary: plain rules, NO AI, NO email, NO webhook. Writes Markdown on disk only."""
from datetime import datetime, timezone
from .query import load_dql, run_dql
DISPLAY_ORDER = ("normal", "incident", "recovery")

def facts_from_stats(stats):
    """Offline facts (from the generator's own expected numbers)."""
    phases = {}
    for name, p in stats["phases"].items():
        phases[name] = {"release": p["release"], "availability": p["checkout_availability_pct"], "requests": p["checkout_requests"], "failed": p["checkout_failed"], "payment_p95": p["payment_p95_ms"]}
    reasons = {}
    for p in stats["phases"].values():
        for k, v in p["top_reasons"].items(): reasons[k] = reasons.get(k, 0) + v
    return {"run_id": stats["run_id"], "target": stats["slo_target"], "phases": phases, "reasons": reasons, "markers": stats["markers"], "source": "offline (generator numbers)"}

def facts_from_dynatrace(cfg, run_id=None, window="120m"):
    q = lambda name: run_dql(cfg, load_dql(name, run_id, window)); phases = {}
    for r in q("08_before_after_release"):
        phases[r["shop.phase"]] = {"release": r.get("shop.release", "?"), "availability": float(r["availability_pct"]), "requests": int(r["checkout_requests"]), "failed": int(r["failed"]), "payment_p95": 0}
    for r in q("09_payment_p95_by_phase"):
        if r.get("shop.phase") in phases: phases[r["shop.phase"]]["payment_p95"] = round(float(r["p95_ms"]))
    reasons = {}
    for r in q("03_top_errors"): reasons[r.get("error.reason", "unknown")] = reasons.get(r.get("error.reason", "unknown"), 0) + int(r["occurrences"])
    markers = [{"kind": r.get("lab.marker_kind", "?"), "version": r.get("shop.release", "?"), "at": str(r.get("timestamp", ""))} for r in q("07_release_markers")]
    return {"run_id": run_id or "(all runs in window)", "target": 99.5, "phases": phases, "reasons": reasons, "markers": markers, "source": f"your Dynatrace trial (last {window})"}

def render(facts):
    ph, target = facts["phases"], facts["target"]; ordered = [n for n in DISPLAY_ORDER if n in ph]
    lines = ["# Incident summary (fake shop)", "",
             f"_Generated {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M UTC')} by `lab.py summary`. "
             f"Data source: {facts['source']}. Rules only: no AI, no email, nothing sent anywhere._", "",
             f"**Run:** `{facts['run_id']}`  |  **Reliability target:** {target}% checkout success", "",
             "## What happened", "",
             "| Phase | Release | Checkout requests | Failed | Success % | vs target | Payment p95 (ms) |",
             "|---|---|---:|---:|---:|---|---:|"]
    for n in ordered:
        p = ph[n]; status = "OK" if p["availability"] >= target else "BELOW TARGET"
        lines.append(f"| {n} | {p['release']} | {p['requests']} | {p['failed']} | {p['availability']:.2f} | " f"{status} | {p['payment_p95']} |")
    lines += ["", "## Timeline (release markers)", ""]
    if facts["markers"]: lines += [f"- `{m['at']}`  **{m['kind']}** {m['version']}" for m in facts["markers"]]
    else:
        lines.append("- No release markers found.")

    lines += ["", "## Top error reasons", ""]
    lines += ([f"- {k}: {v} lines" for k, v in sorted(facts["reasons"].items(), key=lambda kv: -kv[1])] or ["- none"])

    lines += ["", "## Assessment (rule-based, check it yourself)", ""]
    inc, base = ph.get("incident"), ph.get("normal")
    if inc and inc["availability"] < target:
        lines.append(f"- Checkout success fell to **{inc['availability']:.2f}%** during the incident " f"(target {target}%).")
        if base: lines.append(f"- Before the release it was {base['availability']:.2f}% and payment p95 was " f"{base['payment_p95']} ms; during the incident payment p95 was {inc['payment_p95']} ms.")
        if base and inc["payment_p95"] > 3 * max(base["payment_p95"], 1):
            lines.append("- **Likely cause:** slow payment dependency. Payment latency rose together with " "checkout failures right after the release marker.")
        lines.append(f"- The change that started at the first marker is release **{inc['release']}**."); rec = ph.get("recovery")
        if rec and rec["availability"] >= inc["availability"]: lines.append(f"- After the rollback ({rec['release']}) success recovered to {rec['availability']:.2f}%.")
        lines += ["", "## Next steps", "",
                  "1. Roll back or disable the change from the first marker (done in this story).",
                  "2. Check the payment gateway timeout setting and the database connection pool size.",
                  "3. Add an alert on checkout success < 99.5% over 5 minutes (inside Dynatrace only).",
                  "4. Write the post-incident notes in the runbook in `docs/WORKBOOK.md` (section 5)."]
    else:
        lines.append("- No phase fell below the target. Nothing to escalate.")
    lines += ["", "## Confidence", "", "Medium. Based on counts and latency only; no traces are available in this lab."]
    return "\n".join(lines) + "\n"
