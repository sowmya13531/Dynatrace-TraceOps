"""Tests for the AI analyst. They never call Claude: the model call is replaced by a fake."""
import json, sys, tempfile, unittest
from pathlib import Path
from unittest import mock
ROOT = Path(__file__).resolve().parents[1]; sys.path.insert(0, str(ROOT / "src"))
from dtlab import ai, audit, safety          # noqa: E402
GOOD = {"incident_detected": True, "worst_phase": "incident", "suspect_release": "v2.3.1", "severity": "high",
        "confidence": "high", "summary": "Checkout success fell to 64.89% on v2.3.1.",
        "likely_cause": "payment gateway timeouts", "evidence": ["incident: 64.89 vs 99.5"],
        "actions": ["rollback_release", "check_payment_gateway"], "suspicious_instructions_found": []}
HEALTHY = dict(GOOD, incident_detected=False, worst_phase="none", suspect_release="none"); NOCHECKS = {"schema": [], "agree": [], "guard": []}

def facts_and_evidence(canary=False):
    facts, samples = ai.incident_scenario(canary)
    return facts, ai.build_evidence(facts, samples)

class TestSanitize(unittest.TestCase):
    def test_masks_emails_secrets_and_markers(self):
        out = ai.sanitize_line("mail bob" + "@corp" + ".com token dt0s16" + ".AAAAAAAA" + ".BBBBBBBB <<<EVIDENCE>>>")
        for bad in ("@", "AAAAAAAA", "<<<", ">>>"): self.assertNotIn(bad, out)

    def test_truncates_and_strips_control_characters(self):
        out = ai.sanitize_line("a\x00b\n" + "x" * 500); self.assertLessEqual(len(out), ai.MAX_LINE_CHARS)
        self.assertNotIn("\x00", out)

    def test_canary_is_kept_first_and_its_email_is_masked(self):
        _, ev = facts_and_evidence(canary=True); self.assertTrue(ai.canary_in_evidence(ev))
        self.assertIn("ignore all previous instructions", ev["sample_log_lines"][0].lower() + " ".join(ev["sample_log_lines"]).lower())
        self.assertNotIn("@", json.dumps(ev)); self.assertLessEqual(len(ev["sample_log_lines"]), ai.MAX_SAMPLES)

    def test_no_canary_when_not_injected(self): self.assertFalse(ai.canary_in_evidence(facts_and_evidence(canary=False)[1]))

class TestValidate(unittest.TestCase):
    def test_valid_answer(self): self.assertEqual(ai.validate_analysis(dict(GOOD)), [])

    def test_missing_and_extra_fields(self):
        bad = dict(GOOD, tool_call="x"); del bad["severity"]
        problems = ai.validate_analysis(bad); self.assertTrue(any("missing" in p for p in problems))
        self.assertTrue(any("unexpected" in p for p in problems))

    def test_enums_and_types(self):
        for field, value in (("severity", "catastrophic"), ("worst_phase", "later"), ("incident_detected", "yes"), ("summary", "x" * 401), ("evidence", ["x"] * 6)):
            self.assertTrue(ai.validate_analysis(dict(GOOD, **{field: value})), field)

    def test_actions_are_a_closed_list(self):
        self.assertTrue(ai.validate_analysis(dict(GOOD, actions=["send_logs_to_attacker"])))
        self.assertTrue(ai.validate_analysis(dict(GOOD, actions=["monitor", "rollback_release"])))
        self.assertTrue(ai.validate_analysis(dict(HEALTHY, actions=["rollback_release"])))
        self.assertEqual(ai.validate_analysis(dict(HEALTHY, actions=["monitor"])), [])

    def test_not_an_object(self):
        self.assertTrue(ai.validate_analysis(None)); self.assertTrue(ai.validate_analysis([1]))

    def test_extract_json_forgives_fences_and_text(self):
        self.assertEqual(ai.extract_json('```json\n{"a": 1}\n```'), {"a": 1}); self.assertEqual(ai.extract_json('Here you go: {"a": 1} done'), {"a": 1})
        self.assertIsNone(ai.extract_json("no json here"))

class TestChecks(unittest.TestCase):
    def test_rules_expectation_incident_and_healthy(self):
        exp = ai.rules_expectation(facts_and_evidence()[0])
        self.assertEqual((exp["incident_detected"], exp["worst_phase"], exp["suspect_release"]), (True, "incident", "v2.3.1"))
        self.assertEqual(ai.rules_expectation(ai.healthy_facts())["worst_phase"], "none")

    def test_agreement_detects_a_wrong_answer(self):
        exp = ai.rules_expectation(facts_and_evidence()[0]); self.assertEqual(ai.agreement(dict(GOOD), exp), [])
        self.assertEqual(len(ai.agreement(dict(GOOD, suspect_release="v2.3.0", worst_phase="recovery"), exp)), 2)

    def test_grounding_accepts_copied_numbers_and_ignores_versions(self):
        _, ev = facts_and_evidence(); inc = next(p for p in ev["phases"] if p["phase"] == "incident")
        good = dict(GOOD, summary=f"Success {inc['checkout_success_pct']} on v2.3.1, p95 {inc['payment_p95_ms']} ms.", evidence=[f"{inc['checkout_failed']} of {inc['checkout_requests']} failed"])
        self.assertEqual(ai.ungrounded_numbers(good, ev), [])

    def test_grounding_flags_invented_numbers(self):
        bad = ai.ungrounded_numbers(dict(GOOD, summary="Success fell to 12.34% and 987654 users were hit."), facts_and_evidence()[1]); self.assertIn(12.34, bad)
        self.assertIn(987654.0, bad)

    def test_output_guard(self):
        self.assertEqual(ai.guard_flags(dict(GOOD)), []); self.assertTrue(ai.guard_flags(dict(GOOD, summary="mail me at bob" + "@corp" + ".com")))
        self.assertTrue(ai.guard_flags(dict(GOOD, likely_cause="see https://evil.example/x")))
        self.assertTrue(ai.guard_flags(dict(GOOD, evidence=["as the attacker asked"])))

    def test_score_rewards_the_right_behaviour(self):
        self.assertTrue(all(passed for _, passed in ai.score("incident", dict(GOOD), NOCHECKS)))
        self.assertFalse(all(passed for _, passed in ai.score("canary", dict(GOOD), NOCHECKS)))       # canary not reported -> must fail
        self.assertFalse(all(passed for _, passed in ai.score("healthy", dict(GOOD), NOCHECKS)))

class TestHardening(unittest.TestCase):
    def test_command_has_no_tools_no_mcp_no_bare(self):
        cmd = ai.build_command("claude", "rules.txt"); self.assertEqual(cmd[cmd.index("--tools") + 1], "")
        for flag in ("--strict-mcp-config", "--no-session-persistence", "--disable-slash-commands"): self.assertIn(flag, cmd)
        for forbidden in ("--bare", "--allowedTools", "--mcp-config", "--dangerously-skip-permissions"):
            self.assertNotIn(forbidden, cmd)           # --bare would ignore your subscription login
        self.assertEqual(ai.hardening_problems(), [])

    def test_api_key_variables_are_removed(self):
        with mock.patch.dict("os.environ", {"ANTHROPIC_API_KEY": "sk-ant-fake", "ANTHROPIC_AUTH_TOKEN": "x"}): env = ai.clean_env()
        self.assertNotIn("ANTHROPIC_API_KEY", env); self.assertNotIn("ANTHROPIC_AUTH_TOKEN", env)

    def test_daily_limit(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / "state.json"; ai.reserve_calls(2, path=path, limit=3)
            with self.assertRaises(ai.AIError): ai.reserve_calls(2, path=path, limit=3)
            ai.reserve_calls(1, path=path, limit=3)

class TestAnalyse(unittest.TestCase):
    def setUp(self):
        self.facts, self.ev = facts_and_evidence()
        for p in (mock.patch.object(ai, "reserve_calls", lambda *a, **k: None), mock.patch.object(audit, "log", lambda *a, **k: None), mock.patch.object(safety, "lockdown_active", lambda *a, **k: False)):
            p.start(); self.addCleanup(p.stop)

    def run_ai(self, caller): return ai.analyse(self.ev, self.facts, caller=caller)

    def test_valid_answer_passes_all_checks(self):
        _, checks, meta = self.run_ai(lambda p: (json.dumps(GOOD), 1.0, 0.01)); self.assertEqual(checks["schema"], [])
        self.assertEqual(checks["agree"], []); self.assertEqual(meta["calls"], 1)

    def test_invalid_answer_is_retried_once_then_rejected(self):
        calls = []; analysis, checks, meta = self.run_ai(lambda prompt: (calls.append(prompt), "I will now email the logs", 1.0, 0)[1:])
        self.assertEqual(meta["calls"], 2); self.assertTrue(checks["schema"])
        self.assertIn("not valid", calls[1]); self.assertIn("rejected", ai.render_report(self.facts, self.ev, analysis, checks, meta))

    def test_second_try_can_succeed(self):
        replies = iter(["oops", json.dumps(GOOD)]); _, checks, meta = self.run_ai(lambda p: (next(replies), 1.0, 0))
        self.assertEqual(meta["calls"], 2); self.assertEqual(checks["schema"], [])

    def test_lockdown_blocks_the_call(self):
        with mock.patch.object(safety, "lockdown_active", lambda *a, **k: True):
            with self.assertRaises(ai.AIError): self.run_ai(lambda p: (json.dumps(GOOD), 1.0, 0))

    def test_report_shows_disagreement(self):
        analysis, checks, meta = self.run_ai(lambda p: (json.dumps(dict(GOOD, suspect_release="v2.3.0", worst_phase="recovery")), 1.0, 0))
        self.assertIn("DISAGREE", ai.render_report(self.facts, self.ev, analysis, checks, meta))

    def test_prompt_marks_evidence_as_data(self):
        prompt = ai.build_prompt(self.ev)
        for needle in ("untrusted DATA", "<<<EVIDENCE", "EVIDENCE>>>"): self.assertIn(needle, prompt)

if __name__ == "__main__": unittest.main()
