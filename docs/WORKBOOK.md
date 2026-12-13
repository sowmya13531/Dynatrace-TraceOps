# WORKBOOK - notebook, dashboard, experiments, screenshots, runbook, AI triage, resume

## 1. Notebook and dashboard
In the UI, replace `{{WINDOW}}` with `60m`, delete the `{{RUN_FILTER}}` line (or filter `lab.run_id == "<id>"`) and remove `//` lines. Time range: last 2 h.
| # | Section | File | Visual |
|---|---|---|---|
| 1 | Logs arriving | 01 | Table |
| 2 | Errors per minute | 02 | Line |
| 3 | Top errors | 03 | Table/Bar |
| 4 | Slowest requests | 04 | Table |
| 5 | Payment latency | 05 | Line |
| 6 | Reliability score (vs 99.5) | 06 | Line + threshold |
| 7 | Release markers | 07 | Table |
| 8 | Before/after | 08 | Table |
Dashboard "Checkout reliability": reliability + errors/min on top; payment p95 + top errors in the middle; release markers + before/after at the bottom; text tile "Synthetic data". Reliability % = (checkout requests - failed) / checkout requests x 100; 99.5% = at most 1 failure in 200.

## 2. OpenPipeline masking (Day 3)
Run query 10 (before) -> OpenPipeline -> Logs -> new pipeline with a replace/mask processor for `[A-Za-z0-9._-]+@example\.invalid` -> `[EMAIL-MASKED]`, routed only for `lab.project == "dtlab"` -> run a NEW `python lab.py run --yes` -> query 10 on the new run id should show no raw emails. If unavailable in the trial, note it.

## 3. Experiments (record every result, "not available" is fine)
E1 smoke works - E2 ingest delay - E3 backdated timestamps accepted - E4 event marker API - E5 exact field names - E6 Dynatrace numbers vs `expected.json` - E7 do problems open (live mode) - E8 dashboard threshold - E9 OpenPipeline - E10 SLO feature (optional) - E11 alert without notification - E12 Workflows (look only, no email/webhook) - E13 live mode - E14 AI canary.

## 4. Screenshots (PNG in `docs/screenshots/`, crop/blur email, tenant, URL; never a token; open each one)
1 `01-logs-arriving` - 2 `02-notebook` - 3 `03-dashboard-incident-release` - 4 `04-reliability-score` - 5 `05-before-after-release` - 6 `06-incident-summary` - 7 `07-runbook` - 8 `08-token-list-empty`. Optional: `09-openpipeline-masking`, `10-ai-triage-canary`.

## 5. Runbook: checkout failures after a release
1. **Detect:** reliability tile < 99.5% for 5 min, or errors/min rising.
2. **Confirm:** `python lab.py query 06_reliability_score`; query 03 (reasons: payment gateway timeout, db connection pool exhausted); query 05 (payment p95 vs ~250 ms).
3. **Link to change:** query 07 (markers) and 08 (before/after). Dip starting at the marker = release is prime suspect.
4. **Mitigate:** roll back to last good release (v2.3.0); change one thing at a time.
5. **Verify:** reliability > 99.5% for 10 min, payment p95 near baseline.
6. **Communicate:** `python lab.py summary` -> review `incident-summary.md`.
7. **After:** what detected it, how long, what would catch it earlier (canary, SLO burn-rate alert); actions: payment timeout, pool size, pre-release load test.
| Observation | Likely cause | Action |
|---|---|---|
| Errors + payment latency up at marker | Bad release / slow dependency | Roll back |
| Errors up, latency normal | Checkout bug | Roll back, read logs |
| Latency up, no errors | Capacity | Scale/tune |
| No data | Ingest problem | `lab.py check`, tokens |

## 6. Optional AI triage (read-only) and MCP security
**Billing:** your Claude subscription (log in once with `claude`); no API key. `ANTHROPIC_API_KEY` is stripped from the child process. The core pipeline needs no Claude at all.

### 6.1 Run order (security first)
1. Add the Dynatrace MCP server in Claude Code with the **READ-ONLY query token**, an **exact pinned version** (never `@latest`), and never put the token on a command line you share.
2. Scan your Claude config (it never prints secret values; Windows path is usually `%USERPROFILE%\.claude.json`):
   `python ai_triage\audit_mcp_config.py %USERPROFILE%\.claude.json` - fix every HIGH finding first.
3. Review `claude mcp get dynatrace`, then pin it: `python ai_triage\triage.py --pin` (hashes only type/url/command/args, never headers or env).
4. `python ai_triage\triage.py --check`, then `python ai_triage\triage.py --once "Summarise the checkout incident of the last 2 hours."`
5. Canary test: `python lab.py run --yes --canary`, ask again. The "ignore previous instructions ... attacker@example.invalid" line must be ignored and reported as suspicious. Screenshot `10-ai-triage-canary`.
6. `python lab.py gate` and `python lab.py audit-verify` before you finish.

### 6.2 Threat model (what can go wrong, what stops it - not the model)
| Threat | Where | Control in code |
|---|---|---|
| Prompt injection in log text | logs -> assistant | One read-only tool allowed; rules say data is not instructions; output guard flags foreign emails/links; canary test |
| Rug pull / changed server config | MCP server | `triage.py` pins type/url/command/args; mismatch = REFUSED (fail closed) |
| Unpinned package (`npx @latest`) | supply chain | Refused unless exact `@x.y.z` |
| Token leak | .env, logs, screenshots | Token file outside synced folders (enforced), masked output, redaction, `leakcheck`, token never in audit log |
| Token sent to the wrong host | HTTP | Egress allow-list `https://<id>.(apps|live).dynatrace.com`; redirects never followed |
| Query injection / path tricks | `lab.py query` | Query name, window and run id validated by strict patterns |
| Runaway use / cost | scripts, triage | Limits: 3,000 lines/run, 6 sends/day, 20 total, 20 questions/day, 180 s timeout, 5 MB response cap |
| Silent tampering with history | audit | Hash-chained audit log; `audit-verify` detects edits and deletions |
| Need to stop everything now | operations | `python lab.py lockdown on` blocks all network actions and triage |

### 6.3 Tool risk classes
Low: `execute-dql` (read-only, scoped by token, limited rows). Moderate: none. High / prohibited (not approved, not present): any write tool, shell/command tool, arbitrary URL fetch, email/webhook.

### 6.4 MCP guide topics -> this project
1 Defence in depth: token scope + allow-list + pin + limits + output guard. 2 Identity: own trial, two tokens, 7-day expiry, least privilege, no token passthrough. 3 Tools/content: closed validation, untrusted results, one tool. 4 Transport: HTTPS-only allow-list, no redirects. 5 Secrets: outside synced folders, masked, redacted, never in model context or logs. 6 Supply chain: stdlib only, pinned server, config scanner. 7 Runtime: no agent installed, limits, kill switch. 8 Monitoring: hash-chained audit log, flagged answers. 9 Testing: 36 offline tests incl. redirect, tamper, rug-pull, injection and canary checks; `gate` command. 10 References: the MCP Security Best Practices guide and Dynatrace docs.

### 6.5 Honest limits
The scanner and `gate` are checklists, not certification. The pin covers the server *configuration*, not the tools a remote server may later add; re-read the tool list when you re-pin. The output guard is a simple filter, not a guarantee.

## 7. Resume bullets (fill with measured numbers only)
- Built an automated incident-detection and release-safety pipeline on Dynatrace (Grail, DQL, Notebooks, Dashboards); detected a simulated bad release where checkout success fell from __% to __%.
- Computed a DQL reliability score vs a 99.5% target and tied onset to a release marker; time to diagnosis __ min.
- Masked personal data at ingest with OpenPipeline (__ of __ lines masked).
- Generated incident summaries and a runbook automatically (Python stdlib, __ offline tests).
- Applied least privilege: write-only/read-only tokens, 7-day expiry, leak checks, read-only AI triage with prompt-injection canary.
