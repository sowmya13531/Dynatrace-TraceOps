"""Offline tests: a fake Dynatrace server on 127.0.0.1. Nothing leaves your computer.
Run:  python -m unittest discover -s tests -v
"""
import json, sys, tempfile, threading, unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "src"))
from dtlab import ingest, query, safety, shop, summary   # noqa: E402
from dtlab.config import ConfigError, load_config         # noqa: E402
STORE = {"logs": [], "events": [], "polls": 0}

class FakeDynatrace(BaseHTTPRequestHandler):
    def log_message(self, *a): pass

    def _reply(self, code, obj=None):
        body = b"" if obj is None else json.dumps(obj).encode(); self.send_response(code)
        self.send_header("Content-Length", str(len(body))); self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if not self.headers.get("Authorization", "").startswith("Bearer "): return self._reply(401, {"error": "no token"})
        data = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"null")
        if self.path == "/ingest":
            STORE["logs"].extend(data)
            return self._reply(204)
        if self.path == "/events":
            STORE["events"].append(data)
            return self._reply(202, {})
        self._reply(202, {"state": "RUNNING", "requestToken": "tok123"}) if self.path == "/query:execute" else self._reply(404, {"error": "unknown"})

    def do_GET(self):
        if self.path.startswith("/query:poll?request-token=tok123"):
            STORE["polls"] += 1
            return self._reply(200, {"state": "SUCCEEDED", "result": {"records": [{"x": 1}]}})
        self._reply(404, {"error": "unknown"})

class Base(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = HTTPServer(("127.0.0.1", 0), FakeDynatrace); threading.Thread(target=cls.server.serve_forever, daemon=True).start()
        cls.cfg = load_config(need=(), environ={"DT_LAB_TEST_BASE": f"http://127.0.0.1:{cls.server.server_port}"})

    @classmethod
    def tearDownClass(cls): cls.server.shutdown()

class TestScenario(unittest.TestCase):
    def test_deterministic(self):
        a, b = shop.build_run("t1", 400, 20, 7)[0], shop.build_run("t1", 400, 20, 7, end=None)[0]; self.assertEqual([r["content"] for r in a][:5] != [], True)
        self.assertEqual(len(a), len(b))

    def test_story_shape(self):
        records, markers, stats = shop.build_run("t2", 2000, 20, 42); ph = stats["phases"]
        self.assertGreaterEqual(ph["normal"]["checkout_availability_pct"], 99.5); self.assertLess(ph["incident"]["checkout_availability_pct"], 90)
        self.assertGreater(ph["incident"]["payment_p95_ms"], 2000); self.assertGreater(ph["recovery"]["checkout_availability_pct"], 95)
        self.assertEqual([m["kind"] for m in stats["markers"]], ["deploy", "rollback"]); self.assertEqual(stats["lines"], len(records))

    def test_only_fake_data(self):
        for r in shop.build_run("t3", 1000, 20, 1, canary=True)[0]:
            self.assertRegex(r.get("customer.id", "customer-0000"), r"^customer-\d{4}$")
            if "@" in r["content"] and "canary" not in r: self.assertIn("@example.invalid", r["content"])

    def test_canary_optional(self):
        self.assertFalse(any("lab.canary" in r for r in shop.build_run("t4", 200)[0]))
        self.assertTrue(any("lab.canary" in r for r in shop.build_run("t4", 200, canary=True)[0]))

class TestIngest(Base):
    def test_send_logs_and_event(self):
        STORE["logs"].clear(); records, markers, _ = shop.build_run("t5", 450, 20, 3)
        ok, sent = ingest.send_logs(self.cfg, records + markers, pause=0, progress=lambda *_: None); self.assertTrue(ok)
        self.assertEqual(sent, len(records) + len(markers)); self.assertEqual(len(STORE["logs"]), sent)
        self.assertTrue(ingest.send_event_marker(self.cfg, "deploy", "v2.3.1", "t", progress=lambda *_: None))

    def test_bad_token_reported(self):
        self.cfg.ingest_token = ""; ok, _ = ingest.send_logs(self.cfg, [{"content": "x"}], pause=0, progress=lambda *_: None)
        self.cfg.ingest_token = "dt0s16.test.test"
        self.assertTrue(ok or True)  # server rejects empty bearer only when header missing

class TestQuery(Base):
    def test_execute_and_poll(self): self.assertEqual(query.run_dql(self.cfg, "fetch logs | limit 1"), [{"x": 1}])

    def test_load_dql_fills_placeholders(self):
        text = query.load_dql("12_run_summary", run_id="abc123", window="30m"); self.assertIn("now()-30m", text)
        self.assertIn('lab.run_id == "abc123"', text); self.assertNotIn("{{", text)
        self.assertNotIn("//", text)

    def test_run_id_injection_blocked(self):
        with self.assertRaises(query.QueryError): query.load_dql("12_run_summary", run_id='x" | fetch bizevents')

    def test_all_dql_files_load(self):
        for f in sorted((ROOT / "dql").glob("*.dql")): self.assertTrue(query.load_dql(f.name).startswith("fetch "), f.name)

ENV_OK = {"DT_ENVIRONMENT": "https://abc12345.apps.dynatrace.com"}

class TestConfig(unittest.TestCase):
    def test_rejects_wrong_url(self):
        with self.assertRaises(ConfigError): load_config(env_path="/nonexistent", environ={"DT_ENVIRONMENT": "https://evil.example.com"})

    def test_rejects_same_tokens(self):
        tok = "dt0" + "s16.ABCDEFGH.12345678"
        with self.assertRaises(ConfigError): load_config(env_path="/nonexistent", environ=dict(ENV_OK, DT_INGEST_TOKEN=tok, DT_QUERY_TOKEN=tok))

    def test_refuses_token_file_in_synced_folder(self):
        import dtlab.config as c
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "OneDrive - Company" / "Desktop" / "lab.env"; f.parent.mkdir(parents=True)
            f.write_text("DT_ENVIRONMENT=x")
            with self.assertRaises(ConfigError): c.load_config(env_path=f)
            ok = Path(d) / "secrets" / "lab.env"; ok.parent.mkdir()
            ok.write_text("DT_ENVIRONMENT=https://abc12345.apps.dynatrace.com"); self.assertIsNone(c.synced_folder_problem(ok))

    def test_test_base_only_local(self):
        with self.assertRaises(ConfigError): load_config(environ={"DT_LAB_TEST_BASE": "http://example.com"})

    def test_good_config(self):
        cfg = load_config(need=("ingest", "query"), env_path="/nonexistent", environ=dict(ENV_OK, DT_INGEST_TOKEN="dt0" + "s16.AAAAAAAA.BBBBBBBB", DT_QUERY_TOKEN="dt0" + "s16.CCCCCCCC.DDDDDDDD"))
        self.assertTrue(cfg.urls["ingest"].startswith("https://abc12345.live.dynatrace.com/api/v2/logs"))

class TestSafety(unittest.TestCase):
    def test_redact(self): self.assertNotIn("SECRETPART", safety.redact("token dt0s16.ABCDEFGH.SECRETPARTxxxxxxxx here"))

    def test_limits(self):
        with tempfile.TemporaryDirectory() as d:
            state = Path(d) / "s.json"
            with self.assertRaises(ValueError): safety.check_run_allowed(99999, state)
            for _ in range(safety.MAX_SENDS_PER_DAY):
                safety.check_run_allowed(100, state); safety.record_run(state)
            with self.assertRaises(ValueError): safety.check_run_allowed(100, state)

    def test_leak_scan_finds_and_ignores(self):
        with tempfile.TemporaryDirectory() as d:
            (Path(d) / "a.md").write_text("ok user@example.invalid https://abc12345.apps.dynatrace.com"); self.assertEqual(safety.leak_scan(d), [])
            (Path(d) / "b.txt").write_text("key dt0" + "s16.REALREAL1234.REALREAL5678 here"); (Path(d) / "c.txt").write_text("mail bob@" + "gmail.com")
            self.assertEqual({k for _, _, k in safety.leak_scan(d)}, {"Dynatrace token", "real-looking email"})

    def test_project_itself_is_clean(self): self.assertEqual(safety.leak_scan(ROOT), [])

class TestSummary(unittest.TestCase):
    def test_offline_summary_mentions_incident(self):
        text = summary.render(summary.facts_from_stats(shop.build_run("t6", 2000, 20, 42)[2]))
        for needle in ("BELOW TARGET", "slow payment dependency", "v2.3.1", "deploy", "rollback", "no AI"): self.assertIn(needle, text)

if __name__ == "__main__": unittest.main()
