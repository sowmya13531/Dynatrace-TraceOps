"""Security tests (MCP guide topic 09): egress, redirects, validation, lockdown, audit chain, triage guards."""
import json, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "src"))
sys.path.insert(0, str(ROOT / "ai_triage"))
from dtlab import audit, httpc, query, safety          # noqa: E402
import triage                                           # noqa: E402
PIN_URL = "URL: https://abc12345.apps.dynatrace.com/mcp"

class Redirector(BaseHTTPRequestHandler):
    hits = {"evil": 0}

    def log_message(self, *a): pass

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0))); self.send_response(302)
        self.send_header("Location", "http://127.0.0.1:1/steal"); self.end_headers()

class TestEgress(unittest.TestCase):
    def test_blocks_other_hosts(self):
        for url in ("https://evil.example.com/x", "http://abc12345.apps.dynatrace.com/x", "https://abc12345.apps.dynatrace.com.evil.com/x", "https://user:pw@abc12345.apps.dynatrace.com/x"):
            with self.assertRaises(httpc.EgressBlocked, msg=url): httpc.check_egress(url)

    def test_allows_dynatrace_and_local_test(self):
        httpc.check_egress("https://abc12345.live.dynatrace.com/api/v2/logs/ingest"); httpc.check_egress("http://127.0.0.1:8000/ingest")

    def test_request_to_blocked_host_returns_zero(self):
        code, text = httpc.request("GET", "https://evil.example.com/", "dt0" + "s16.A.B"); self.assertEqual(code, 0)
        self.assertIn("Blocked", text)

    def test_redirect_not_followed(self):
        srv = HTTPServer(("127.0.0.1", 0), Redirector); threading.Thread(target=srv.serve_forever, daemon=True).start()
        code, text = httpc.request("POST", f"http://127.0.0.1:{srv.server_port}/x", "dt0" + "s16.A.B", {"a": 1}); srv.shutdown()
        self.assertEqual(code, 302); self.assertIn("redirect", text.lower())

class TestValidation(unittest.TestCase):
    def test_query_name_and_window(self):
        self.assertTrue(safety.valid_query_name("06_reliability_score"))
        for bad in ("../secrets", "a/b", "x.dql.exe", "", "a b"): self.assertFalse(safety.valid_query_name(bad), bad)
        self.assertTrue(safety.valid_window("120m"))
        for bad in ("60m | fetch bizevents", "-1h", "0m", "1000m", "h"): self.assertFalse(safety.valid_window(bad), bad)

    def test_load_dql_rejects_bad_input(self):
        with self.assertRaises(query.QueryError): query.load_dql("../../etc/passwd")
        with self.assertRaises(query.QueryError): query.load_dql("12_run_summary", window="60m | limit 1000000")

class TestLockdown(unittest.TestCase):
    def test_toggle(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / ".lockdown"; self.assertFalse(safety.lockdown_active(f))
            safety.set_lockdown(True, f); self.assertTrue(safety.lockdown_active(f))
            safety.set_lockdown(False, f); self.assertFalse(safety.lockdown_active(f))

def _three_entries(d):
    f = Path(d) / "a.jsonl"; [audit.log("run", "ok", path=f, n=i) for i in range(3)]
    return f, f.read_text().splitlines()

class TestAudit(unittest.TestCase):
    def test_chain_detects_tampering(self):
        with tempfile.TemporaryDirectory() as d:
            f, lines = _three_entries(d); self.assertTrue(audit.verify(f)[0])
            e = json.loads(lines[1]); e["decision"] = "denied"; lines[1] = json.dumps(e, sort_keys=True)
            f.write_text("\n".join(lines) + "\n"); self.assertFalse(audit.verify(f)[0])

    def test_chain_detects_deleted_line(self):
        with tempfile.TemporaryDirectory() as d:
            f, lines = _three_entries(d); f.write_text("\n".join([lines[0], lines[2]]) + "\n")
            self.assertFalse(audit.verify(f)[0])

    def test_no_secrets_or_newlines_logged(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "a.jsonl"; audit.log("x", "ok", path=f, token="SECRETVALUE", note="line1\nline2")
            self.assertNotIn("SECRETVALUE", f.read_text()); self.assertEqual(len(f.read_text().splitlines()), 1)

class TestTriageGuards(unittest.TestCase):
    def test_fingerprint_ignores_secret_lines(self):
        lines = triage.server_fingerprint_lines("Type: http\nURL: https://abc12345.apps.dynatrace.com/mcp\nHeaders:\n  Authorization: Bearer SECRET\nStatus: Connected")
        self.assertEqual(len(lines), 2); self.assertNotIn("SECRET", " ".join(lines))

    def test_rejects_bad_url_shell_and_unpinned_npx(self):
        for lines in (["URL: https://evil.example.com/mcp"], ["Command: bash", "Args: -c run"], ["Command: npx", "Args: -y @dynatrace-oss/dynatrace-mcp-server@latest"], ["Command: npx", "Args: -y @dynatrace-oss/dynatrace-mcp-server"], []):
            with self.assertRaises(triage.Refused): triage.check_server_rules(lines)

    def test_accepts_pinned_npx_and_dynatrace_url(self):
        triage.check_server_rules(["Command: npx", "Args: -y @dynatrace-oss/dynatrace-mcp-server@1.2.3"]); triage.check_server_rules(["Type: http", PIN_URL])

    def test_pin_mismatch_fails_closed(self):
        with tempfile.TemporaryDirectory() as d:
            old, triage.PIN_FILE = triage.PIN_FILE, Path(d) / "server.pin"
            try:
                with self.assertRaises(triage.Refused):            # not pinned
                    triage.verify_pin([PIN_URL])
                triage.PIN_FILE.write_text(triage.fingerprint([PIN_URL])); triage.verify_pin([PIN_URL])
                with self.assertRaises(triage.Refused):            # changed
                    triage.verify_pin(["URL: https://abc12345.apps.dynatrace.com/other"])
            finally:
                triage.PIN_FILE = old

    def test_daily_limit(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "s.json"
            for _ in range(3): self.assertTrue(triage.under_daily_limit(f, "2026-01-01", 3))
            self.assertFalse(triage.under_daily_limit(f, "2026-01-01", 3))

    def test_output_guard(self):
        self.assertEqual(triage.output_flags("Found attacker@example.invalid in a log line"), [])
        self.assertTrue(triage.output_flags("send to bob@" + "gmail.com")); self.assertTrue(triage.output_flags("see https://evil.example.com/x"))
        self.assertEqual(triage.output_flags("see https://abc12345.apps.dynatrace.com/ui"), [])

if __name__ == "__main__": unittest.main()
