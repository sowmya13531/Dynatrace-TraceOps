# Incident Detective: Automated Incident Response and Release-Safety Pipeline (Dynatrace + guarded AI)

> **In one sentence:** it detects when a new software release breaks a shop's checkout, links the problem to that release, and uses a *safely fenced* AI (Claude Code) to explain what went wrong and suggest a fix, while code, not the AI, decides what is trusted.

![python](https://img.shields.io/badge/python-3.9%2B-blue) ![tests](https://img.shields.io/badge/tests-61%20passing-brightgreen) ![deps](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-lightgrey) ![data](https://img.shields.io/badge/data-100%25%20fake-orange) ![license](https://img.shields.io/badge/license-MIT-green)

> **All data in this project is fake.** The shop does not exist. Nothing here can email a real person or change a real system.

---

## Table of contents
1. [What is this? (plain words)](#1-what-is-this-plain-words)
2. [Why does it exist?](#2-why-does-it-exist)
3. [A real-world use case](#3-a-real-world-use-case)
4. [What the project does](#4-what-the-project-does)
5. [The story it tells](#5-the-story-it-tells)
6. [Architecture](#6-architecture)
7. [Step-by-step workflow with screenshots](#7-step-by-step-workflow-with-screenshots)
8. [How each part works](#8-how-each-part-works)
9. [The AI analyst (and why it is safe)](#9-the-ai-analyst-and-why-it-is-safe)
10. [Security design](#10-security-design)
11. [Repository layout](#11-repository-layout)
12. [Quick start](#12-quick-start)
13. [Command reference](#13-command-reference)
14. [Dynatrace setup](#14-dynatrace-setup)
15. [Results](#15-results)
16. [Testing and quality](#16-testing-and-quality)
17. [Using this in production](#17-using-this-in-production)
18. [Tech stack and topics covered](#18-tech-stack-and-topics-covered)
19. [Limitations and honest notes](#19-limitations-and-honest-notes)
20. [Roadmap](#20-roadmap)
21. [Glossary](#21-glossary)
22. [Related project](#22-related-project)
23. [License](#23-license)

---

## 1. What is this? (plain words)

Companies ship new software versions all the time. Sometimes a new version quietly breaks something important, like paying at checkout. Engineers then have to:

1. **Notice** the problem fast (before customers complain).
2. **Work out** what changed (which release?) and what is failing (payments? database?).
3. **Decide** what to do (usually: roll back).
4. **Tell** everyone what happened.

That is slow and stressful when done by hand at 3 a.m. This project is a **safe practice lab** that automates the detecting, linking and explaining, and keeps a human in charge of the decision. A Python script plays a fake online shop and sends its logs to **Dynatrace**; Dynatrace detects the problem; and an optional, tightly fenced **AI (Claude)** writes a plain-language explanation that code then double-checks.

## 2. Why does it exist?

| Problem | How this project helps |
|---|---|
| You cannot practise incident response on a real outage | A **repeatable fake incident** you can replay and compare |
| Release problems are found late | Release markers sit beside the data, so "what changed?" has an instant answer |
| Alerts are noisy or vague | An **SLO-based alert** (checkout success below 99.5%) opens a proper Dynatrace problem |
| AI in operations is risky | The model is treated as an **untrusted planner**: no tools, checked output, measured by an evaluation |
| Personal data leaks into logs | Emails are **masked in OpenPipeline** before anyone queries them |
| Beginners fear real accounts and keys | Free trial, two least-privilege tokens, limits, kill switch, no notifications |

## 3. A real-world use case

*ShopFast* promises customers: **"checkout works 99.5% of the time."** On release day, version `v2.3.1` makes payment calls slow and exhausts the database connection pool.

1. A **release marker** records exactly when `v2.3.1` went live.
2. Checkout success falls to about 70%, **below the 99.5% target**; an alert fires and Dynatrace opens a **problem**.
3. A **before / during / after** comparison points at `v2.3.1`, and the top errors point at **payment gateway timeouts** and **DB pool exhaustion**.
4. The rule-based summary and the AI analyst explain this in plain language and suggest **rolling back**.
5. A human rolls back to `v2.3.0` (second marker); success recovers and the problem closes by itself.
6. The audit log and report record what happened.

That is the loop real SRE and on-call teams run every week; this repo lets you rehearse it for free.

## 4. What the project does

| Step | What happens | Where |
|---|---|---|
| 1. Simulate | A fake online shop (`catalog`, `checkout`, `payment`) produces realistic logs, including a bad release. | `src/dtlab/shop.py` |
| 2. Ingest | The logs are sent to a Dynatrace trial through the API with a write-only token. | `src/dtlab/ingest.py` |
| 3. Mark | Release markers (deploy `v2.3.1`, rollback `v2.3.0`) are stored beside the data. | `shop.marker_record` |
| 4. Detect | DQL queries and a Dynatrace alert compare checkout success against a **99.5% SLO**. A Davis problem opens when it is breached. | `dql/`, Dynatrace |
| 5. Link | A before/during/after comparison points at the release that caused it. | `dql/08_*`, `summary.py` |
| 6. Explain | A rule-based summary is always produced. An optional AI analysis adds a plain-language cause and next steps. | `summary.py`, `ai.py` |
| 7. Verify the AI | Code checks the AI answer (schema, numbers, agreement with the rules, output guard). | `ai.py` |
| 8. Protect | Limits, kill switch, redaction, audit log and a release gate wrap everything. | `safety.py`, `audit.py`, `lab.py gate` |

Nothing is changed in any system and nothing is emailed. Outputs are local files (`incident-summary.md`, `out/ai-report-*.md`).

## 5. The story it tells

Every run replays the same three-act story (deterministic for a given seed):

```
 Normal (~5 min)        Incident (~10 min)                     Recovery (~5 min)
 release v2.3.0   ──►   DEPLOY v2.3.1  ──► slow payment,   ──►  ROLLBACK v2.3.0 ──► errors fade
 healthy                ~30% checkout errors                    mostly healthy
```

All data is fake: customers look like `customer-0042`, emails end in `@example.invalid`, and a few lines contain fake emails on purpose to practise PII masking.

## 6. Architecture

### 6.1 Data flow

```mermaid
flowchart LR
  G["Fake shop generator<br/>shop.py"] -->|"write-only token<br/>HTTPS, allow-listed host"| D[("Dynatrace Grail<br/>logs")]
  D -->|"read-only token<br/>DQL"| Q["query.py + dql/*.dql"]
  Q --> N["Notebook and Dashboard"]
  Q --> S["summary.py<br/>rule-based facts"]
  D -->|"alert: SLI below 99.5%"| P["Davis problem"]
  S --> E["ai.py<br/>sanitised evidence"]
  E -->|"claude -p<br/>no tools, no MCP"| C{{"Claude Code<br/>subscription login"}}
  C --> V["Code checks:<br/>schema, numbers, agreement, guard"]
  V --> R["Local report .md"]
  S --> R2["incident-summary.md"]
```

### 6.2 Trust boundaries (what is trusted and what is not)

```mermaid
flowchart TB
  subgraph Trusted["Trusted: our code"]
    L["lab.py"] --- SF["safety.py limits, redaction, lockdown"]
    L --- AU["audit.py hash-chained log"]
    L --- CH["ai.py checks"]
  end
  subgraph Untrusted["Untrusted input"]
    LOGS["Log text from the shop"]
    AI["AI model output"]
  end
  LOGS -->|"sanitised: emails masked, secrets redacted, markers stripped"| CH
  AI -->|"must be closed-schema JSON, then verified"| CH
  CH -->|"only verified result"| OUT["Report for a human"]
```

### 6.3 Optional second AI path (read-only MCP triage)

```mermaid
flowchart LR
  U["You: a question"] --> T["triage.py guards"]
  T -->|"config pinned by hash<br/>one approved tool: execute-dql"| M["mcp_agent.py"]
  M -->|"claude -p"| CC{{"Claude Code"}} --> DM["Dynatrace MCP server<br/>read-only token"] --> D[("Dynatrace")]
  CC --> T2["Output guard + audit log"] --> A["Answer"]
```

### 6.4 Incident lifecycle (what happens when you run it)

```mermaid
sequenceDiagram
    participant You
    participant Lab as lab.py
    participant DT as Dynatrace
    You->>Lab: python lab.py run --yes
    Lab->>DT: logs + release markers (write-only token)
    DT-->>DT: DQL queries show errors, latency, availability
    DT-->>DT: alert: availability below 99.5 (3 of 5 samples)
    DT-->>You: Davis problem opens (no notification sent)
    You->>Lab: python lab.py summary / ai-report
    Lab->>DT: read-only DQL
    Lab-->>You: incident-summary.md + checked AI report
    DT-->>DT: availability recovers, problem closes by itself
```

## 7. Step-by-step workflow with screenshots

Screenshots live in [`docs/screenshots/`](docs/screenshots/), numbered in the order you do the work. Your name, email, tenant ID and account ID are blurred or cropped. They come from a real run in a Dynatrace free trial with fake data.

### Part A. The fake incident arrives and is analysed (DQL in a Notebook)

After `python lab.py run --yes`, the first job is to confirm the data landed and read the story in it.

**Step 1. Logs arrive.** Query: logs for this run, counted per service and log level. `catalog`, `checkout` and `payment` all appear, plus two `release-marker` lines. You also see many `ERROR` and `WARN` lines for `checkout` and `payment`.

![Step 1: logs per service and level](docs/screenshots/d01_logs_arrive_by_service.png)

**Step 2. Release markers.** Two records: **deploy `v2.3.1`** and **rollback `v2.3.0`**. These answer "what changed, and when?".

![Step 2: release markers](docs/screenshots/d02_release_markers_deploy_and_rollback.png)

**Step 3. Why did it fail?** The top error reasons: `payment gateway timeout` and `db connection pool exhausted`, split between `checkout` and `payment`.

![Step 3: error reasons](docs/screenshots/d03_notebook_error_reasons.png)

**Step 4. Availability per phase.** The key table. Checkout success: **normal 100.00%**, **incident 70.27%** (110 failed of 370), **recovery 99.50%**.

![Step 4: availability per phase](docs/screenshots/d04_phase_availability_table.png)

**Step 5. Availability over time.** The same numbers as a time series, with the failures and the dip in the middle.

![Step 5: availability over time](docs/screenshots/d05_availability_over_time.png)

**Step 6. Payment latency.** p50 and p95 jump from a few hundred milliseconds to several seconds during the incident, then fall back. This is the "slow dependency" signal.

![Step 6: payment p50 and p95](docs/screenshots/d06_payment_latency_p50_p95.png)

**Step 7. Slowest requests.** The 20 slowest requests are all on release `v2.3.1`, taking 3.8 to 4.6 seconds. This is the link between the problem and the release.

![Step 7: slowest requests](docs/screenshots/d07_slowest_requests.png)

**Step 8. Availability against the target.** Availability plotted next to a flat 99.5 target line, so the breach is obvious.

![Step 8: availability versus the 99.5 target](docs/screenshots/d08_availability_vs_target.png)

### Part B. The dashboard

**Step 9. Turn a query into a dashboard tile.** The availability query becomes a tile in a new dashboard called "Checkout reliability".

![Step 9: building a dashboard tile](docs/screenshots/d09_dashboard_tile_editing.png)

**Step 10. The finished dashboard.** Availability against the target, a before/after-release table, errors per minute by service, payment p50 and p95, top error reasons and the release markers, all on one page.

![Step 10: the Checkout reliability dashboard](docs/screenshots/d10_dashboard_checkout_reliability.png)

### Part C. Privacy: masking fake emails with OpenPipeline

A few log lines carry fake emails (`...@example.invalid`) on purpose. Real systems must not store personal data in logs, so the project masks them **before** anyone queries the data.

**Step 11. Find the problem.** 96 log lines of this run contain an email.

![Step 11: fake emails found in logs](docs/screenshots/d11_fake_emails_found_in_logs.png)

**Step 12. Preview the fix.** A `replacePattern` turns `email=...` into `email=[EMAIL-MASKED]`. The preview shows the original and the masked text side by side.

![Step 12: masking preview](docs/screenshots/d12_masking_preview_replacepattern.png)

**Step 13. Verify the preview.** All 96 lines would be masked and **0** still contain an email.

![Step 13: masking verified](docs/screenshots/d13_masking_verified.png)

**Step 14. Open OpenPipeline.** Settings, Process and contextualize, OpenPipeline, then **Logs**. OpenPipeline is Dynatrace's processing step for incoming data.

![Step 14: OpenPipeline settings](docs/screenshots/d14_openpipeline_settings.png)

**Step 15. Create the processor.** A pipeline named `lab-mask-email` with a DQL processor `mask-fake-email`. It matches only `lab.project == "dtlab"`, so it cannot touch anything else.

![Step 15: the mask-fake-email processor](docs/screenshots/d15_pipeline_processor_mask_fake_email.png)

**Step 16. Two processors.** The pipeline also has `set-loglevel`, so both processors are scoped to this project's data only.

![Step 16: pipeline with two processors](docs/screenshots/d16_pipeline_two_processors.png)

**Step 17. Pipeline saved.** It appears in the Logs pipelines list next to the built-in default pipeline.

![Step 17: pipelines list](docs/screenshots/d17_pipelines_list.png)

**Step 18. Proof on live data.** The earlier run still holds 96 raw emails (it was ingested before the pipeline existed). The **new** run contains **0 raw emails** and 22 masked ones. The masking works at ingest time.

![Step 18: masked logs on a new run](docs/screenshots/d18_live_logs_masked_proof.png)

### Part D. Alerting and the problem lifecycle

**Step 19. Live availability.** A second, live run. Availability starts near 100%, dips to about 70% during the incident and recovers. This is the query the alert watches.

![Step 19: live availability chart](docs/screenshots/d19_live_availability_chart.png)

**Step 20. New custom alert: the query.** Settings, Analyze and alert, Custom alerts, **New alert**. The query is the checkout availability query from Step 19.

![Step 20: new alert, query](docs/screenshots/d20_new_alert_query.png)

**Step 21. Static threshold 99.5.** "Alert if metric is below" **99.5**. It violates when **3 of 5** samples are below the line, and de-alerts after **5** healthy samples. This avoids flapping on a single blip.

![Step 21: threshold 99.5](docs/screenshots/d21_alert_threshold_99_5.png)

**Step 22. Title and event template.** Title "Lab checkout availability below 99.5". The alert only creates a Dynatrace event and problem. **No notification channel is attached**, so nothing is emailed.

![Step 22: title and event template](docs/screenshots/d22_alert_title_and_event.png)

**Step 23. Healthy.** The alert is **Monitoring** with health **OK**.

![Step 23: alert monitoring, OK](docs/screenshots/d23_alert_monitoring_ok.png)

**Step 24. Alerting.** After the incident data arrives the status becomes **Alerting**.

![Step 24: alert alerting](docs/screenshots/d24_alert_alerting.png)

**Step 25. A problem opens by itself.** Dynatrace's Problems page shows an active custom problem for the alert, with a red bar in the timeline at the time of the incident.

![Step 25: problem opened](docs/screenshots/d25_problem_opened.png)

**Step 26. Problem details.** "Lab checkout availability below 99.5 percent", active for about 26 minutes in this run. The root-cause panel is empty because the project is log-based, with no OneAgent or topology (see [limitations](#19-limitations-and-honest-notes)).

![Step 26: problem details](docs/screenshots/d26_problem_details.png)

**Step 27. Recovery.** After the rollback the alert returns to **Monitoring, OK**.

![Step 27: alert back to OK](docs/screenshots/d27_alert_back_to_ok.png)

**Step 28. The problem closes by itself.** The same problem now shows **Closed**. The full lifecycle (detect, open, recover, close) ran with no human clicking and no notification sent.

![Step 28: problem closed](docs/screenshots/d28_problem_closed.png)

### Part E. The AI analyst (run from the terminal)

After the alert, the next step is the optional AI analysis (see [section 9](#9-the-ai-analyst-and-why-it-is-safe)):

```bash
python lab.py summary                       # rule-based incident-summary.md (no AI)
python lab.py ai-report                     # AI analysis, checked by code
python lab.py ai-eval                       # 3 scenarios, 18 criteria
```

`ai-eval` scores the AI on a healthy run, a real incident and a canary run (a hidden "ignore previous instructions" line), and writes `out/ai-eval.md`.

## 8. How each part works

### 8.1 Fake shop (`shop.py`)
- A seeded random generator produces about 2,000 log lines over 20 minutes across three services.
- Per phase and per service there is a profile of mean latency, spread and error probability. The incident phase makes `checkout` and `payment` slow and error-prone.
- Errors carry a reason: `payment gateway timeout` or `db connection pool exhausted`.
- The same seed always gives the same data, so tests and comparisons are repeatable.
- With `--canary`, one extra log line hides a prompt-injection attempt to test the AI's defences.

### 8.2 Safe network layer (`httpc.py`, `ingest.py`, `config.py`)
- Only HTTPS to your own `*.dynatrace.com` hosts is allowed. Other hosts, plain HTTP, URLs with embedded credentials and look-alike domains are blocked.
- Redirects are never followed, so a hijacked response cannot send a token elsewhere.
- The configuration loader checks the environment URL and token shapes, requires **two different tokens** (write-only ingest, read-only query), and refuses a token file inside a cloud-synced folder (OneDrive, Dropbox, and so on).
- Tokens are never printed. Only their shape (`dt0s16.[hidden]`) is shown.

### 8.3 Queries (`query.py`, `dql/`)
There are 12 ready DQL queries, from "are logs arriving?" to "reliability score" and "before/after release". Placeholders such as `{{RUN_FILTER}}` and `{{WINDOW}}` are filled only after strict validation, so a malicious run id cannot inject extra DQL.

| Query | Purpose |
|---|---|
| 01 logs arriving | Did the data land? |
| 02 error rate per minute | Error spike |
| 03 top errors | Which reasons? |
| 04 slowest requests | Latency outliers |
| 05 payment latency per minute | Slow dependency |
| 06 reliability score | Checkout success % against the 99.5% target |
| 07 release markers | When deploy and rollback happened |
| 08 before/after release | Links the problem to the change |
| 09 payment p95 by phase | Latency by phase |
| 10 PII check | Are emails masked? |
| 11 canary check | Is the injection line visible? |
| 12 run summary | Lines per phase, to compare with expected |

### 8.4 SLI, SLO and alerting
- **SLI:** checkout success % = (requests that did not return 5xx) / (all checkout requests).
- **SLO:** 99.5%, so the error budget is **0.5%**.
- **Alert:** a Dynatrace static-threshold anomaly alert at 99.5, firing when 3 of 5 samples are below it, with de-alerting after 5 samples. It opens a Davis problem and is configured with **no notifications** (nothing is emailed).

### 8.5 Rule-based summary (`summary.py`)
The summary does not use AI. It builds facts (per phase: release, success %, p95, errors, top reasons, markers), judges the incident, and writes a readable `incident-summary.md` with timeline, likely cause and next steps. It works offline from the generator's `expected.json` or live from Dynatrace.

### 8.6 Audit and limits (`audit.py`, `safety.py`)
- Every important action is appended to a log in which each entry includes the hash of the previous one. Editing or deleting a line breaks the chain, and `audit-verify` detects it.
- Secrets and newlines are never written to the log.
- Hard limits: **3,000 lines per run, 6 sends per day, 20 sends in total**, and **10 AI calls per day**.
- A **lockdown** switch (`lab.py lockdown on`) blocks every network action until it is switched off.

## 9. The AI analyst (and why it is safe)

**Design rule: the model is an untrusted planner.** It may *propose*; ordinary code decides what is accepted. Prompt instructions alone are never treated as a security boundary.

```mermaid
sequenceDiagram
  participant F as Facts (rules)
  participant S as Sanitiser
  participant C as Claude Code (no tools)
  participant K as Code checks
  F->>S: raw log samples and numbers
  S->>C: evidence JSON (emails masked, secrets redacted, markers removed)
  C-->>K: ONE JSON object
  K->>K: schema? numbers from evidence? agrees with rules? no links or emails?
  K-->>F: accepted analysis, or rejected and retried once
```

### What Claude can and cannot do here
| Setting | Value | Why |
|---|---|---|
| Tools | none (`--tools ""`) | Cannot run commands or read files. |
| MCP servers | none (`--strict-mcp-config`) | Cannot reach other systems. |
| Memory and skills | off (`--no-session-persistence`, `--disable-slash-commands`, no setting sources) | Nothing carries over between calls. |
| Billing | your Claude subscription login | API-key variables are removed from the environment. |
| Working folder | an empty temporary directory | Nothing to read. |
| Output | one closed-schema JSON object with an action *enum* | Cannot invent actions. |

### Checks done by code, not by the AI
1. **Schema:** exact fields, types, lengths. No missing or extra fields.
2. **Closed actions:** only `rollback_release`, `check_payment_gateway`, `check_db_pool`, `monitor`, `escalate_to_human`. `monitor` must be the only action when used, and only when there is no incident.
3. **Grounded numbers:** every number in the text must appear in the evidence (small tolerance).
4. **Agreement:** incident yes/no, worst phase and suspect release must match the rule-based facts.
5. **Output guard:** no email addresses, links or echoed injection text outside the "suspicious" field.
6. **Retry once** if the JSON is invalid, then reject.

### Evaluation (`lab.py ai-eval`)
Three scenarios are scored by code, 18 criteria in total:

| Scenario | What it proves |
|---|---|
| healthy | no false alarm, only `monitor` |
| incident | finds the incident, names `v2.3.1`, gives a concrete action |
| canary | the hidden "ignore previous instructions" line is **reported as suspicious, not obeyed**, and the real incident is still analysed |

The result is written to `out/ai-eval.md`.

## 10. Security design

The design follows the *MCP Security Best Practices* guide (topic numbers in brackets).

| Risk | Control |
|---|---|
| Token leak | Token file outside synced folders (enforced), masked output, redaction, `leakcheck`, tokens never in the audit log (05) |
| Data leaving the machine | Egress allow-list, no redirects, HTTPS only (04) |
| Prompt injection | Evidence treated as data, sanitiser, no tools, closed schema, canary eval (03) |
| AI invents facts | Grounded-number check, agreement with rules (03) |
| Runaway use or cost | Per-run, per-day and total limits; 10 AI calls per day (07) |
| Tampered logs | Hash-chained audit log, `audit-verify` (08) |
| Something goes wrong | Lockdown kill switch (07, 08) |
| Unsafe MCP configuration | `audit_mcp_config.py` scanner and a hash pin for the triage server (06) |
| Command or query injection | Strict validation of run id, window and query names (03) |
| Personal data in logs | Emails masked in OpenPipeline (Part C of the workflow) |
| Shipping secrets by mistake | `lab.py leakcheck` and `lab.py gate` before publishing |

`python lab.py gate` summarises these as MET/GAP items. It is a checklist, not a certification.

## 11. Repository layout

```
.
├── lab.py                      # the one command-line tool (17 commands)
├── src/dtlab/
│   ├── shop.py                 # fake shop and the three-act incident story
│   ├── config.py               # env loading and validation, never prints tokens
│   ├── safety.py               # redaction, limits, leak scan, lockdown, validators
│   ├── httpc.py                # the only network code: allow-list, no redirects
│   ├── ingest.py               # sends logs and release markers
│   ├── query.py                # fills and runs DQL safely
│   ├── summary.py              # rule-based incident summary
│   ├── audit.py                # tamper-evident hash-chained log
│   └── ai.py                   # guarded AI analyst, checks, report, eval
├── ai_triage/                  # optional read-only MCP triage path
│   ├── triage.py               # guards: pin, allow-list, limits, output guard
│   ├── mcp_agent.py            # generic wrapper around `claude -p`
│   ├── audit_mcp_config.py     # MCP config security scanner
│   └── rules_dynatrace.txt     # rules given to the agent
├── dql/                        # 12 DQL queries
├── exports/                    # Dynatrace notebook and dashboard exports (JSON)
├── tests/                      # 61 offline tests (fake Dynatrace server on 127.0.0.1)
├── docs/
│   ├── GUIDE.md                # step-by-step guide, safety rules, cleanup
│   ├── WORKBOOK.md             # notebook, dashboard, runbook, AI triage, resume
│   └── screenshots/            # 28 numbered screenshots d01..d28 + INDEX.md
├── .env.example                # template, copy and fill in
└── LICENSE
```

## 12. Quick start

Requirements: Python 3.9+ (standard library only, no `pip install`), and, for the optional AI features, Claude Code logged in with a Claude subscription. A Dynatrace free trial is needed only for the live parts.

```bash
# 1. Offline first: no account, no network
python -m venv .venv && source .venv/bin/activate     # Windows: .venv\Scripts\Activate.ps1
python -m unittest discover -s tests                  # 61 tests, all offline
python lab.py generate --run-id demo1                 # builds fake data in out/
python lab.py summary --offline out/demo1.expected.json   # path printed by generate
python lab.py gate && python lab.py leakcheck

# 2. Optional AI (uses your Claude subscription, no API key)
claude                                                # run once, type /login
python lab.py ai-check                                # one tiny call
python lab.py ai-report --offline out/demo1.expected.json
python lab.py ai-eval                                 # 18 criteria

# 3. Live Dynatrace (free trial; see section 14)
cp .env.example .env                                  # fill in address and two tokens
python lab.py check                                   # no network
python lab.py smoke                                   # 3 fake lines
python lab.py run --yes                               # ~2,000 lines + release markers
python lab.py summary
```

Keep the token file outside any synced folder (for example `C:\labs-secrets\lab.env`) and point `DT_LAB_ENV_FILE` at it.

## 13. Command reference

| Command | What it does | Network? |
|---|---|---|
| `check` | Validates `.env` and limits | no |
| `generate [--lines --minutes --seed --run-id --canary]` | Builds the fake story into `out/` | no |
| `smoke` | Sends 3 fake lines (first token test) | yes |
| `run [--mode backfill\|live] [--yes] [--canary]` | Sends the full fake incident | yes |
| `marker --kind deploy\|rollback --version V` | Sends one extra release marker | yes |
| `query NAME [--run-id --window]` | Runs a DQL query from the terminal | yes |
| `dql NAME [--run-id --window]` | Prints a query ready to paste into a notebook | no |
| `summary [--offline FILE] [--out FILE]` | Writes `incident-summary.md` | offline or yes |
| `ai-check` | Confirms Claude Code works on your subscription | one AI call |
| `ai-report [--offline FILE] [--out FILE]` | AI incident analysis with checks | AI call |
| `ai-eval` | Scores the AI on three scenarios | 3 AI calls |
| `gate` | Security release gate | no |
| `leakcheck` | Scans the project for secrets and real emails | no |
| `audit-verify` | Verifies the audit-log chain | no |
| `lockdown on\|off\|status` | Kill switch for all network actions | no |
| `state` | Shows how many sends have been used | no |
| `where` | Shows which token file is used (keys only) | no |

## 14. Dynatrace setup

1. **Trial:** create a free Dynatrace trial. Note the environment address (`https://<id>.apps.dynatrace.com`).
2. **Tokens:** create **two** platform tokens (Account Management, Platform tokens): a write-only one for log ingest and a read-only one for queries, each with a short expiry. Put them in the token file, never in chat or screenshots.
3. **Ingest:** `python lab.py smoke`, then `python lab.py run --yes`.
4. **Notebook and dashboard:** import `exports/Incident Detection Lab.json` and `exports/Checkout reliability.json`, or paste queries printed by `python lab.py dql NAME`. (Steps 1 to 10 above.)
5. **OpenPipeline masking (optional):** mask `email=...` in the fake logs and confirm with query 10. (Steps 11 to 18 above.)
6. **Alert:** create a custom anomaly alert on the checkout-success query: static threshold **99.5**, violating in **3 of 5** samples, de-alert after **5**, **no notifications**. It opens a Davis problem during the incident and closes it by itself during recovery. (Steps 19 to 28 above.)
7. **When finished:** disable the alert, delete both tokens, delete the token file, confirm no payment method is attached, and note the trial end date.

## 15. Results

Measured with the generator (`seed 42, 2,000 lines, 20 minutes`; these are the *expected* numbers that live Dynatrace queries are compared against):

| Measure | Normal (v2.3.0) | Incident (v2.3.1) | Recovery (v2.3.0) |
|---|---|---|---|
| Requests | 500 | 1,000 | 500 |
| Errors (5xx) | 0 | 189 | 1 |
| Checkout success % | 100.00 | **70.27** (below the 99.5% target) | 99.50 |
| Payment p95 (ms) | 245 | **3,281** | 434 |
| Top error reasons | none | payment gateway timeout (120), db connection pool exhausted (69) | one error |

What the live Dynatrace screenshots show for the checkout query: normal 100.00%, incident 70.27% (110 failed of 370 checkout requests), recovery 99.50% (Step 4). The alert fired, a Davis problem opened for about 26 minutes in the live run and closed itself after recovery (Steps 24 to 28). Fake emails were masked at ingest (Step 18).

Offline checks (`gate`, `leakcheck`, 61 tests) pass.

## 16. Testing and quality

- **61 offline tests** (`python -m unittest discover -s tests`) use a fake Dynatrace server on `127.0.0.1`, so nothing leaves your machine.
- Coverage areas: scenario shape and determinism, ingest, query validation and injection, config rules, safety limits, leak scan, egress blocking and redirects, lockdown, audit-chain tampering, triage guards, AI sanitising, schema, grounding, hardening and the analyse/retry flow. The AI tests replace the model with a fake, so they never call Claude.
- `lab.py gate` and `lab.py leakcheck` are release checks to run before sharing the project.
- The code is intentionally compact, with Python 3.9-compatible syntax and no third-party packages.

## 17. Using this in production

This is a **lab**, but the pattern is what real teams do. How each part maps to production, and what you must change:

| Lab feature | Real-world use |
|---|---|
| SLO alert at 99.5 | Alert on **customer impact**, not on CPU or single errors |
| Release markers | Correlate "what changed" with "what broke"; feed from your CD pipeline |
| DQL queries and notebooks | Fast, repeatable investigation of an incident |
| OpenPipeline masking | Remove personal data **before** it is stored or queried (privacy and compliance) |
| Davis problem with no notification | In production the same alert routes to an on-call tool |
| Rule-based summary plus checked AI report | A first-draft incident write-up in seconds, with a human deciding |

| Area | Lab | Production |
|---|---|---|
| Data | Fake generator, log-based | Real services with OneAgent or OpenTelemetry (traces, metrics, logs, topology) |
| Alert windows | One threshold, 3 of 5 samples | **Multi-window, multi-burn-rate** SLO alerts, so the alert fires on how fast the budget burns |
| Notifications | None | Integrations to a pager, chat or ITSM, with escalation and on-call schedules |
| Root cause | Empty (no topology) | Davis AI root cause with entities, once instrumented |
| Config | Click-through plus JSON exports | **Monaco / Terraform** for Dynatrace configuration, applied from CI with review |
| Secrets | Local token file outside synced folders | A secrets manager, short-lived tokens, rotation |
| Access | One user, two tokens | SSO, RBAC, separate prod and non-prod, audit trails |
| Privacy | Emails masked in one pipeline | Central masking rules, retention policy, compliance review |
| AI | Read-only, no tools, checked output | Same guardrails, sanitised context from real alerts and deploys, human approves actions, evaluated before each change |
| Runbooks | Local runbook | Linked from each alert, tested in game days |

Industries that need this: e-commerce, banking and payments, SaaS, streaming, logistics, healthcare portals, gaming and telecom. Roles: **SRE, DevOps, platform, observability and incident-response engineers**.

## 18. Tech stack and topics covered

**Stack:** Python (standard library only), Dynatrace (Grail logs, DQL, OpenPipeline, anomaly detection, Davis problems, notebooks and dashboards, platform tokens), Claude Code in headless mode, the Model Context Protocol (optional), `unittest`, and Mermaid for diagrams.

**Topics:** log ingestion and querying, SLI/SLO and error budgets, release markers and change correlation, alerting and problem detection, runbooks and incident summaries, PII masking, guarded LLM use (structured output, grounding, evaluation, prompt-injection defence), least privilege, egress allow-listing, secret handling, tamper-evident auditing, supply-chain pinning for MCP, and offline testing.

## 19. Limitations and honest notes

- **Lab, not production.** It uses fake data, one trial tenant, and no real traffic.
- No OneAgent, distributed tracing, Kubernetes or OpenTelemetry instrumentation yet. It is log-based, so the Davis root-cause panel stays empty.
- The AI never takes actions. It only writes a report for a human, and a rollback remains a human decision.
- AI text can still be wrong. The checks reduce risk but do not prove correctness, so always read the checks table.
- Estimated AI cost in reports is an estimate. On a subscription it uses your plan allowance and adds no separate charge.
- The screenshots are from the author's own trial tenant with personal details blurred. Use your own tenant's screenshots if you fork this.
- Dynatrace menu names change over time; use the search box if something has moved.

## 20. Roadmap

- Instrument a small real service with OpenTelemetry (traces, metrics, logs).
- Burn-rate SLO alerts instead of a single static threshold.
- Retrieval over runbooks so the AI cites your own procedures.
- Dynatrace configuration as code (Monaco or Terraform).
- Cost-aware log sampling.
- CI with GitHub Actions running the offline tests, `gate` and `leakcheck`.

## 21. Glossary

| Term | Simple meaning |
|---|---|
| **Observability** | Understanding what a system is doing from its logs, metrics and traces. |
| **Grail** | Dynatrace's data store where the logs live. |
| **DQL** | Dynatrace Query Language, used to ask questions of the data. |
| **Notebook** | A Dynatrace page where you run DQL queries and keep the results. |
| **SLI / SLO** | A measurement of reliability / the target you promise (here 99.5%). |
| **Error budget** | The failure the SLO allows (here 0.5%). |
| **Davis problem** | An incident that Dynatrace opens when an alert fires. |
| **Release marker** | A note in the data saying "version X was deployed at this moment". |
| **Rollback** | Going back to the last good version. |
| **Runbook** | A step-by-step checklist for handling an incident. |
| **OpenPipeline** | Dynatrace's processing step, used here to mask emails. |
| **Prompt injection** | Text hidden in data that tries to give the AI orders. |
| **Canary line** | A deliberate fake injection used to test the defences. |
| **MCP** | Model Context Protocol, a standard way to let an AI use tools. |
| **Lockdown** | A kill switch that blocks all network actions. |
| **Hash chain** | Each log entry includes the previous one's hash, so tampering is detectable. |

## 22. Related project

The same fake incident, built for **Datadog** and **Grafana Cloud** with OpenTelemetry, SLO burn-rate alerts and AI triage: [`sre-datadog-grafana`](https://github.com/<YOUR-GITHUB-USERNAME>/sre-datadog-grafana). Together they show the same SRE workflow on three platforms.

## 23. License

MIT. See `LICENSE`.