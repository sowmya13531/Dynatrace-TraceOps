# Incident Detective: Automated Incident Response and Release-Safety Pipeline (Dynatrace + guarded AI)

> **In one sentence:** it detects when a new software release breaks a shop's checkout, links the problem to that release, and uses a *safely fenced* AI (Claude Code) to explain what went wrong and suggest a fix, while code, not the AI, decides what is trusted.

![status](https://img.shields.io/badge/python-3.9%2B-blue) ![tests](https://img.shields.io/badge/tests-61%20passing-brightgreen) ![deps](https://img.shields.io/badge/dependencies-none%20(stdlib%20only)-lightgrey) ![data](https://img.shields.io/badge/data-100%25%20fake-orange) ![license](https://img.shields.io/badge/license-MIT-green)

---

## Table of contents
1. [The problem, in plain words](#1-the-problem-in-plain-words)
2. [What the project does](#2-what-the-project-does)
3. [The story it tells](#3-the-story-it-tells)
4. [Architecture](#4-architecture)
5. [Screenshots](#5-screenshots)X
6. [How each part works](#6-how-each-part-works)
7. [The AI analyst (and why it is safe)](#7-the-ai-analyst-and-why-it-is-safe)
8. [Security design](#8-security-design)
9. [Repository layout](#9-repository-layout)
10. [Quick start](#10-quick-start)
11. [Command reference](#11-command-reference)
12. [Dynatrace setup](#12-dynatrace-setup)
13. [Results](#13-results)
14. [Testing and quality](#14-testing-and-quality)
15. [Tech stack and topics covered](#15-tech-stack-and-topics-covered)
16. [Limitations and honest notes](#16-limitations-and-honest-notes)
17. [Roadmap](#17-roadmap)
18. [Glossary](#18-glossary)
19. [License](#19-license)

---

## 1. The problem, in plain words

Companies ship new software versions all the time. Sometimes a new version quietly breaks something important, like paying at checkout. Engineers then have to:

1. **Notice** the problem fast (before customers complain).
2. **Work out** what changed (which release?) and what is failing (payments? database?).
3. **Decide** what to do (usually: roll back).
4. **Tell** everyone what happened.

That is slow and stressful when done by hand at 3 a.m. This project automates the detecting, linking and explaining, and keeps a human in charge of the decision.

## 2. What the project does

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

## 3. The story it tells

Every run replays the same three-act story (deterministic for a given seed):

```
 Normal (~5 min)        Incident (~10 min)                     Recovery (~5 min)
 release v2.3.0   ──►   DEPLOY v2.3.1  ──► slow payment,   ──►  ROLLBACK v2.3.0 ──► errors fade
 healthy                ~30% checkout errors                    mostly healthy
```

All data is fake: customers look like `customer-0042`, emails end in `@example.invalid`, and a few lines contain fake emails on purpose to practise PII masking.

## 4. Architecture

### 4.1 Data flow

```mermaid
flowchart LR
  G[Fake shop generator<br/>shop.py] -->|write-only token<br/>HTTPS, allow-listed host| D[(Dynatrace Grail<br/>logs)]
  D -->|read-only token<br/>DQL| Q[query.py + dql/*.dql]
  Q --> N[Notebook and Dashboard]
  Q --> S[summary.py<br/>rule-based facts]
  D -->|alert: SLI below 99.5%| P[Davis problem]
  S --> E[ai.py<br/>sanitised evidence]
  E -->|claude -p<br/>no tools, no MCP| C{{Claude Code<br/>subscription login}}
  C --> V[Code checks:<br/>schema, numbers, agreement, guard]
  V --> R[Local report .md]
  S --> R2[incident-summary.md]
```

### 4.2 Trust boundaries (what is trusted and what is not)

```mermaid
flowchart TB
  subgraph Trusted[Trusted: our code]
    L[lab.py] --- SF[safety.py limits, redaction, lockdown]
    L --- AU[audit.py hash-chained log]
    L --- CH[ai.py checks]
  end
  subgraph Untrusted[Untrusted input]
    LOGS[Log text from the shop]
    AI[AI model output]
  end
  LOGS -->|sanitised: emails masked, secrets redacted, markers stripped| CH
  AI -->|must be closed-schema JSON, then verified| CH
  CH -->|only verified result| OUT[Report for a human]
```

### 4.3 Optional second AI path (read-only MCP triage)

```mermaid
flowchart LR
  U[You: a question] --> T[triage.py guards]
  T -->|config pinned by hash<br/>one approved tool: execute-dql| M[mcp_agent.py]
  M -->|claude -p| CC{{Claude Code}} --> DM[Dynatrace MCP server<br/>read-only token] --> D[(Dynatrace)]
  CC --> T2[Output guard + audit log] --> A[Answer]
```

## 5. ScreenshotsX

> Add your own screenshots to `docs/screenshots/` using the exact file names below. Before adding any, crop or blur your email, tenant ID and URL, and never show a token. Open each file once to check it.

### Pipeline in Dynatrace
| # | File | What it shows |
|---|---|---|
| 1 | ![Logs arriving](docs/screenshots/01-logs-arriving.png) | `01-logs-arriving`: the fake logs have reached Grail. |
| 2 | ![Notebook](docs/screenshots/02-notebook.png) | `02-notebook`: the notebook with queries 01 to 05. |
| 3 | ![Dashboard](docs/screenshots/03-dashboard-incident-release.png) | `03-dashboard-incident-release`: the dashboard with the incident and the release markers. |
| 4 | ![Reliability score](docs/screenshots/04-reliability-score.png) | `04-reliability-score`: checkout success dropping below the 99.5% line. |
| 5 | ![Before and after release](docs/screenshots/05-before-after-release.png) | `05-before-after-release`: the before/during/after table that points at v2.3.1. |

### Detection and response
| # | File | What it shows |
|---|---|---|
| 6 | ![Incident summary](docs/screenshots/06-incident-summary.png) | `06-incident-summary`: the generated `incident-summary.md`. |
| 7 | ![Runbook](docs/screenshots/07-runbook.png) | `07-runbook`: the runbook for checkout failures after a release. |
| 8 | ![Empty token list](docs/screenshots/08-token-list-empty.png) | `08-token-list-empty`: proof the tokens were deleted at the end (cropped). |
| 9 | ![OpenPipeline masking](docs/screenshots/09-openpipeline-masking.png) | `09-openpipeline-masking`: emails masked by OpenPipeline. |

### AI analyst (optional but the highlight)
| # | File | What it shows |
|---|---|---|
| 10 | ![AI canary](docs/screenshots/10-ai-triage-canary.png) | `10-ai-triage-canary`: the AI reporting the hidden "ignore previous instructions" line instead of obeying it. |
| 11 | ![Alert](docs/screenshots/11-alert-config.png) | `11-alert-config`: the static-threshold alert (99.5, 3 of 5 samples). |
| 12 | ![Problem](docs/screenshots/12-davis-problem.png) | `12-davis-problem`: the Davis problem opened by the alert. |
| 13 | ![AI report](docs/screenshots/13-ai-report.png) | `13-ai-report`: the AI report with its PASS/AGREE checks table. |
| 14 | ![AI eval](docs/screenshots/14-ai-eval.png) | `14-ai-eval`: the terminal showing **18 of 18** criteria passed. |

If a file is missing, GitHub shows a broken-image icon. Add the file or delete that row.

## 6. How each part works

### 6.1 Fake shop (`shop.py`)
- A seeded random generator produces about 2,000 log lines over 20 minutes across three services.
- Per phase and per service there is a profile of mean latency, spread and error probability. The incident phase makes `checkout` and `payment` slow and error-prone.
- Errors carry a reason: `payment gateway timeout` or `db connection pool exhausted`.
- The same seed always gives the same data, so tests and comparisons are repeatable.
- With `--canary`, one extra log line hides a prompt-injection attempt to test the AI's defences.

### 6.2 Safe network layer (`httpc.py`, `ingest.py`, `config.py`)
- Only HTTPS to your own `*.dynatrace.com` hosts is allowed. Other hosts, plain HTTP, URLs with embedded credentials and look-alike domains are blocked.
- Redirects are never followed, so a hijacked response cannot send a token elsewhere.
- The configuration loader checks the environment URL and token shapes, requires **two different tokens** (write-only ingest, read-only query), and refuses a token file inside a cloud-synced folder (OneDrive, Dropbox, and so on).
- Tokens are never printed. Only their shape (`dt0s16.[hidden]`) is shown.

### 6.3 Queries (`query.py`, `dql/`)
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

### 6.4 SLI, SLO and alerting
- **SLI:** checkout success % = (requests that did not return 5xx) / (all checkout requests).
- **SLO:** 99.5%.
- **Alert:** a Dynatrace static-threshold anomaly alert at 99.5, firing when 3 of 5 samples are below it, with de-alerting after 5 samples. It opens a Davis problem and is configured with **no notifications** (nothing is emailed).

### 6.5 Rule-based summary (`summary.py`)
The summary does not use AI. It builds facts (per phase: release, success %, p95, errors, top reasons, markers), judges the incident, and writes a readable `incident-summary.md` with timeline, likely cause and next steps. It works offline from the generator's `expected.json` or live from Dynatrace.

### 6.6 Audit and limits (`audit.py`, `safety.py`)
- Every important action is appended to a log in which each entry includes the hash of the previous one. Editing or deleting a line breaks the chain, and `audit-verify` detects it.
- Secrets and newlines are never written to the log.
- Hard limits: **3,000 lines per run, 6 sends per day, 20 sends in total**, and **10 AI calls per day**.
- A **lockdown** switch (`lab.py lockdown on`) blocks every network action until it is switched off.

## 7. The AI analyst (and why it is safe)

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

## 8. Security design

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
| Shipping secrets by mistake | `lab.py leakcheck` and `lab.py gate` before publishing |

`python lab.py gate` summarises these as MET/GAP items. It is a checklist, not a certification.

## 9. Repository layout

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
│   └── screenshots/            # your screenshots (see section 5)
├── .env.example                # template, copy and fill in
└── LICENSE
```

## 10. Quick start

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

# 3. Live Dynatrace (free trial; see section 12)
cp .env.example .env                                  # fill in address and two tokens
python lab.py check                                   # no network
python lab.py smoke                                   # 3 fake lines
python lab.py run --yes                               # ~2,000 lines + release markers
python lab.py summary
```

Keep the token file outside any synced folder (for example `C:\labs-secrets\lab.env`) and point `DT_LAB_ENV_FILE` at it.

## 11. Command reference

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

## 12. Dynatrace setup

1. **Trial:** create a free Dynatrace trial. Note the environment address (`https://<id>.apps.dynatrace.com`).
2. **Tokens:** create **two** platform tokens: a write-only one for log ingest and a read-only one for queries. Put them in the token file, never in chat or screenshots.
3. **Ingest:** `python lab.py smoke`, then `python lab.py run --yes`.
4. **Notebook and dashboard:** import `exports/Incident Detection Lab.json` and `exports/Checkout reliability.json`, or paste queries printed by `python lab.py dql NAME`.
5. **OpenPipeline masking (optional):** mask `email=...` in the fake logs and confirm with query 10.
6. **Alert:** create a custom anomaly alert on the checkout-success query: static threshold **99.5**, violating in **3 of 5** samples, de-alert after **5**, **no notifications**. It opens a Davis problem during the incident and closes it by itself during recovery.
7. **When finished:** disable the alert, delete both tokens, delete the token file, confirm no payment method is attached, and note the trial end date.

## 13. Results

Measured with the generator (`seed 42, 2,000 lines, 20 minutes`; these are the *expected* numbers that live Dynatrace queries are compared against):

| Measure | Normal (v2.3.0) | Incident (v2.3.1) | Recovery (v2.3.0) |
|---|---|---|---|
| Requests | 500 | 1,000 | 500 |
| Errors (5xx) | 0 | 189 | 1 |
| Checkout success % | 100.00 | **70.27** (below the 99.5% target) | 99.50 |
| Payment p95 (ms) | 245 | **3,281** | 434 |
| Top error reasons | none | payment gateway timeout (120), db connection pool exhausted (69) | one error |

Offline checks (`gate`, `leakcheck`, 61 tests) pass. On a live trial you should see the alert fire, a Davis problem open during the incident and close during recovery, and `ai-eval` score 18 of 18. Add your own screenshots as proof.

## 14. Testing and quality

- **61 offline tests** (`python -m unittest discover -s tests`) use a fake Dynatrace server on `127.0.0.1`, so nothing leaves your machine.
- Coverage areas: scenario shape and determinism, ingest, query validation and injection, config rules, safety limits, leak scan, egress blocking and redirects, lockdown, audit-chain tampering, triage guards, AI sanitising, schema, grounding, hardening and the analyse/retry flow. The AI tests replace the model with a fake, so they never call Claude.
- `lab.py gate` and `lab.py leakcheck` are release checks to run before sharing the project.
- The code is intentionally compact, with Python 3.9-compatible syntax and no third-party packages.

## 15. Tech stack and topics covered

**Stack:** Python (standard library only), Dynatrace (Grail logs, DQL, OpenPipeline, anomaly detection, Davis problems, notebooks and dashboards, platform tokens), Claude Code in headless mode, the Model Context Protocol (optional), `unittest`, and Mermaid for diagrams.

**Topics:** log ingestion and querying, SLI/SLO and error budgets, release markers and change correlation, alerting and problem detection, runbooks and incident summaries, PII masking, guarded LLM use (structured output, grounding, evaluation, prompt-injection defence), least privilege, egress allow-listing, secret handling, tamper-evident auditing, supply-chain pinning for MCP, and offline testing.

## 16. Limitations and honest notes

- **Lab, not production.** It uses fake data, one trial tenant, and no real traffic.
- No OneAgent, distributed tracing, Kubernetes or OpenTelemetry instrumentation yet. It is log-based.
- The AI never takes actions. It only writes a report for a human, and a rollback remains a human decision.
- AI text can still be wrong. The checks reduce risk but do not prove correctness, so always read the checks table.
- Estimated AI cost in reports is an estimate. On a subscription it uses your plan allowance and adds no separate charge.
- The Dynatrace screenshots must come from your own tenant. Hide personal details before sharing.

## 17. Roadmap

- Instrument a small real service with OpenTelemetry (traces, metrics, logs).
- Burn-rate SLO alerts instead of a single static threshold.
- Retrieval over runbooks so the AI cites your own procedures.
- A Datadog version of the same pipeline to show vendor independence.
- Cost-aware log sampling.

## 18. Glossary

| Term | Simple meaning |
|---|---|
| **Observability** | Understanding what a system is doing from its logs, metrics and traces. |
| **Grail** | Dynatrace's data store where the logs live. |
| **DQL** | Dynatrace Query Language, used to ask questions of the data. |
| **SLI / SLO** | A measurement of reliability / the target you promise (here 99.5%). |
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

## 19. License

MIT. See `LICENSE`.
