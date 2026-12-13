# GUIDE - steps, safety, 5-day plan, cleanup, troubleshooting

## 1. Safety rules
1. Personal computer, personal email, separate browser profile; nothing company-related.
2. Free trial only (15 days, no card). If a card is asked: stop.
3. API-only: no OneAgent/ActiveGate installed.
4. Two tokens, 7-day expiry: write-only ingest (`openpipeline:logs:ingest`, optional `storage:events:write`) and read-only query (`storage:logs:read`, `storage:buckets:read`).
5. Secrets only in `.env` (chmod 600). Never paste a token in chat, docs or screenshots, and never share/upload `.env`.
6. Fake data only (`customer-0042`, `@example.invalid`).
7. Limits in code: 3,000 lines/run, 6 sends/day, 20 total.
8. No email/webhook/Workflows; summary is a local file; any alert notifies inside Dynatrace only.
9. Project folder outside synced folders.
10. Leak check + manual screenshot review before publishing; Day-5 shutdown.
11. Kill switch: `python lab.py lockdown on` blocks every network action. Run `python lab.py gate` and `python lab.py audit-verify` before finishing each day.

## 2. Steps you must do
**A. Prepare (before trial):** clean browser profile; install Python 3.9+; unzip to a non-synced folder; run venv + tests; `python lab.py generate` and `python lab.py summary --offline out/<id>.expected.json`.
**Synced-folder rule:** if the project folder is in OneDrive/Dropbox/Drive, keep the token file OUTSIDE it, e.g. `C:\labs-secrets\lab.env`, and set `$env:DT_LAB_ENV_FILE="C:\labs-secrets\lab.env"` in every new PowerShell window. The tool refuses to run if the token file is in a synced folder.
**B. Day 1 trial:** sign up with personal email (no card) -> note `https://<id>.apps.dynatrace.com` -> create 2 platform tokens -> `.env` -> `python lab.py check`.
**C. First data:** `python lab.py smoke`; in Notebooks run the printed `fetch logs` line; expect 3 rows.
**D. Build:** `python lab.py run --yes` (note run id) -> compare `python lab.py query 08_before_after_release --run-id <id>` with `out/<id>.expected.json` -> notebook + dashboard + reliability line + OpenPipeline (WORKBOOK) -> `python lab.py summary --run-id <id>`.
**E. Portfolio:** 8 screenshots, README results table, `python lab.py leakcheck`; sharing/uploading is up to you (delete `.env` and `out/` first).
**F. Shutdown:** see section 4.

## 3. Five-day plan (about 10-11 h/day)
| Day | Work |
|---|---|
| 1 | Setup, concepts (Grail, DQL, tokens), trial + tokens, `check`, `smoke`, first DQL, experiments E1-E5, notes |
| 2 | Read generator, full `run`, compare with expected, build notebook (queries 01-05), screenshots 1-2 |
| 3 | Dashboard (02,03,05,06,07,08), reliability score + 99.5% line, OpenPipeline masking, screenshots 3-5 |
| 4 | Live run with `--canary`, problems check (E7), summary script, runbook, optional AI triage, screenshots 6-7 |
| 5 | Check screenshots, README + results, tests + leak check, resume bullets, publish, safe shutdown, screenshot 8 |

## 4. Safe shutdown (end of Day 5)
Delete both tokens (screenshot the empty list, cropped) -> delete `.env` -> `claude mcp remove dynatrace` if added -> confirm no payment method -> note trial end date (data deleted ~30 days after expiry) -> `leakcheck` -> sign out. Keep repo and screenshots.

## 5. Troubleshooting
| Symptom | Fix |
|---|---|
| `DT_ENVIRONMENT must look like...` | Use `https://<id>.apps.dynatrace.com` only |
| Token shape error / 401 | New platform token, copy whole, once |
| 403 ingest / query | Add the missing scope (see rule 4) |
| 404 | Wrong environment ID |
| Smoke OK, no rows | Wait 2-5 min, widen time range |
| Lines missing | Try `--lines 1000` or `--mode live` |
| 0 rows but data in UI | Field type/name: use `toLong()/toDouble()`, inspect a raw log |
| Event marker not accepted | Ignore; the log marker drives the dashboards |
| `Daily limit reached` | Intended; wait a day |
Do not retry a failing call more than 2-3 times.
