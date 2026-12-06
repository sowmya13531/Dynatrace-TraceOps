# Automated Incident Response and Release-Safety Pipeline (Dynatrace)

## What it does (in 5 lines)
1. Simulates a fake online shop (`catalog`, `checkout`, `payment`) and sends its logs to your Dynatrace free trial through the API.
2. Marks releases (deploy **v2.3.1**, rollback **v2.3.0**) so every change is visible next to the data.
3. **Detects** the incident automatically with DQL queries: error spike, slow payment, checkout success below the **99.5%** target.
4. **Links** the problem to the release (before / during / after table) and recommends rollback.
5. **Responds** by generating a local `incident-summary.md` (what happened, timeline, likely cause, next steps) and a runbook. Nothing is changed in any system and nothing is emailed.

Story: Normal ~5 min -> Deploy v2.3.1 -> Incident ~10 min (slow payment, ~30% checkout errors) -> Rollback -> Recovery ~5 min.

## Name
**Automated Incident Response and Release-Safety Pipeline**
- *Incident response*: detect -> diagnose -> summarise -> runbook steps.
- *Release safety*: every release has a marker, and reliability is compared before/after it.
- *Pipeline*: generator -> ingest -> Grail -> queries -> summary, run by one command (`lab.py`).
(This is the safe, free version: API-only, fake data, no automatic actions.)

## Architecture
```mermaid
flowchart LR
  G[Fake shop generator] -->|write-only token| D[(Dynatrace Grail logs)]
  D -->|read-only token, DQL| N[Notebook + Dashboard]
  D -->|DQL via lab.py| S[incident-summary.md local]
```

## Quick start
```bash
python3 -m venv .venv && source .venv/bin/activate
python -m unittest discover -s tests        # offline tests
cp .env.example .env && chmod 600 .env      # fill in address + 2 tokens
python lab.py check                         # no network
python lab.py smoke                         # 3 fake lines
python lab.py run --yes                     # ~2,000 fake lines + release markers
python lab.py summary                       # writes incident-summary.md
python lab.py gate                          # security release gate
python lab.py leakcheck                     # before sharing
python lab.py lockdown on                   # kill switch (off to resume)
```
Python 3.9+ standard library only. Queries are in `dql/`.

## Docs (only 3)
- **README.md** - this page
- **docs/GUIDE.md** - every step, safety rules, 5-day plan, cleanup, troubleshooting
- **docs/WORKBOOK.md** - notebook/dashboard, OpenPipeline masking, experiments, screenshots, runbook, AI triage, resume bullets

## Results (fill after running; measured numbers only)
| Measure | Normal | Incident | Recovery |
|---|---|---|---|
| Checkout success % | _ | _ | _ |
| Payment p95 (ms) | _ | _ | _ |

Security (MCP Security Best Practices applied): egress allow-list, no redirects, validated inputs, hash-chained audit log, kill switch, pinned read-only AI triage, 36 offline tests.
Safety: personal computer, free trial, fake data, two short-lived tokens, hard send limits, tokens deleted on Day 5. Licence MIT.
