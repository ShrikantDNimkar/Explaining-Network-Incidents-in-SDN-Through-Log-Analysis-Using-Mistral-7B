#!/usr/bin/env python3
"""Self-tests for the Group 11 enhancement components (stdlib unittest only).

Run from project/:  python3 test_enhancements.py
Covers the grounding verifier (wiring map, quote matching, link claims) and
the console detector (per-scenario categories) against the recorded runs.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from grounding_check import Facts, parse_answer, verify_answer, load_json
import console
import telemetry
import security_audit

RUNS = Path(__file__).resolve().parent / "runs"
PKG = Path(__file__).resolve().parent.parent


def facts_of(run):
    return Facts(RUNS / run)


class TestWiringMap(unittest.TestCase):
    def test_s2eth3_faces_s1(self):
        # The documented trap: in link_failure_r01 the model read s2-eth3 as
        # "the link to s3"; the ONOS link endpoints prove it faces s1.
        f = facts_of("link_failure_r01")
        self.assertEqual(f.neighbour_of("s2", 3), "s1")

    def test_absent_link_detected(self):
        f = facts_of("link_failure_r01")
        self.assertEqual(["-".join(l) for l in sorted(f.absent_links)], ["s1-s2"])


class TestQuoteMatching(unittest.TestCase):
    def test_ofportstatus_quote_is_verbatim(self):
        f = facts_of("link_failure_r01")
        meta, answer, text = parse_answer(RUNS / "link_failure_r01/explanations/mistral_raw.json")
        ev = answer["observed_events"][0]
        verdict, added, _ = f.event_verdict(ev)
        self.assertIn(verdict, ("exact", "tokens"))
        self.assertEqual(added, [])

    def test_fabricated_quote_is_caught(self):
        f = facts_of("link_failure_r01")
        verdict, added, _ = f.event_verdict(
            "OFPortStatusVer13(xid=999, reason=DELETE, desc=OFPortDescVer13(portNo=99, "
            "hwAddr=de:ad:be:ef:00:99, name=s9-eth9, config=[PORT_DOWN], state=[LINK_DOWN]))")
        self.assertIsNone(verdict)


class TestGroundingVerifier(unittest.TestCase):
    def test_link_failure_raw_claim_contradicted(self):
        run = RUNS / "link_failure_r01"
        f = Facts(run)
        meta, answer, text = parse_answer(run / "explanations/mistral_raw.json")
        r = verify_answer(f, meta, answer, text)
        self.assertEqual(r["category"], "link_failure")
        self.assertTrue(r["schema_ok"])
        self.assertIn("s2-s3", r["links_contradicted"])
        self.assertTrue(any("faces s1" in w for w in r["wiring_contradictions"]))

    def test_structured_switch_failure_schema_fail(self):
        run = RUNS / "switch_failure_r02"
        f = Facts(run)
        meta, answer, text = parse_answer(run / "explanations/mistral_structured.json")
        r = verify_answer(f, meta, answer, text)
        self.assertFalse(r["schema_ok"])


class TestDetector(unittest.TestCase):
    def detect(self, run, phase):
        f = facts_of(run)
        base = console.state_of(RUNS / run, "baseline")
        st = console.state_of(RUNS / run, phase)
        return console.detect_change(f, st, base)

    def test_link_failure(self):
        c = self.detect("link_failure_r01", "post_inject_10s")
        self.assertEqual(c["category"], "link_failure")
        self.assertEqual(c["absent_links"], ["s1-s2"])

    def test_switch_failure(self):
        c = self.detect("switch_failure_r02", "post_inject_30s")
        self.assertEqual(c["category"], "switch_failure")
        self.assertEqual(c["unavailable_devices"], ["s3"])

    def test_host_disconnection(self):
        c = self.detect("host_disconnection_r01", "post_inject_30s")
        self.assertEqual(c["category"], "host_disconnection")
        self.assertGreaterEqual(c["missing_hosts"], 1)

    def test_normal_run_no_alarm(self):
        c = self.detect("normal_r01", "post_inject_30s")
        self.assertEqual(c["category"], "none")

    def test_replay_writes_events(self):
        out = RUNS / "_test_live_events.ndjson"
        try:
            evs = console.replay(RUNS / "link_failure_r01", speed=1000.0,
                                 explain="rules", out_path=out)
            alarms = [e for e in evs if e["alarm"]]
            self.assertTrue(any(e["category"] == "link_failure" for e in alarms))
            self.assertTrue(all("explain" in e for e in alarms))
            self.assertTrue(out.exists())
        finally:
            if out.exists():
                out.unlink()


class TestTelemetry(unittest.TestCase):
    def test_csv_roundtrip_and_summary(self):
        import csv as _csv
        tmp = RUNS / "_test_telemetry.csv"
        try:
            row = {"ts": "2026-12-04T00:00:00", "condition": "mistral_raw",
                   "run_id": "t1", "model": "mistral", "prompt_chars": "10",
                   "prompt_eval_count": "5", "eval_count": "20",
                   "tokens_per_s": "4.5", "load_s": "1.0", "prompt_eval_s": "0.5",
                   "eval_s": "4.4", "total_s": "6.0", "cpu_pct_avg": "350.0",
                   "cpu_pct_max": "400.0", "rss_mb_avg": "5000", "rss_mb_max": "5200",
                   "samples": "12"}
            telemetry.append_row(tmp, row)
            telemetry.append_row(tmp, dict(row, condition="mistral_structured",
                                           tokens_per_s="2.0", total_s="10.0"))
            rows = telemetry.read_rows(tmp)
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]["condition"], "mistral_raw")
            self.assertEqual(telemetry._num("4.5"), 4.5)
            self.assertIsNone(telemetry._num(""))
        finally:
            if tmp.exists():
                tmp.unlink()

    def test_proc_reader_on_self(self):
        r = telemetry.read_proc(os.getpid()) if (os := __import__("os")) else None
        if r is None:
            self.skipTest("no process introspection available on this platform")
        cpu_s, rss_mb = r
        self.assertGreaterEqual(cpu_s, 0.0)
        self.assertGreater(rss_mb, 0.0)

    def test_find_ollama_pids_returns_list(self):
        self.assertIsInstance(telemetry.find_ollama_pids(), list)


class TestSecurityAudit(unittest.TestCase):
    def test_compose_flags_docker_sock_and_ports(self):
        text = (PKG / "docker-compose.yml").read_text(encoding="utf-8")
        ids = {f["id"] for f in security_audit.check_compose(text)}
        self.assertIn("PKG-DOCKER-SOCK", ids)
        self.assertIn("PKG-PORT-8181", ids)
        self.assertIn("PKG-PORT-2222", ids)
        self.assertIn("PKG-PRIVILEGED", ids)

    def test_launcher_flags_onos_creds_and_ollama(self):
        text = (PKG / "group11").read_text(encoding="utf-8")
        ids = {f["id"] for f in security_audit.check_launcher(text)}
        self.assertIn("PKG-ONOS-CREDS", ids)
        self.assertIn("PKG-OLLAMA-ALL-IF", ids)

    def test_package_audit_runs(self):
        findings = security_audit.check_package(PKG)
        self.assertTrue(any(f["severity"] == "HIGH" for f in findings))
        self.assertTrue(all("id" in f and "recommendation" in f for f in findings))

    def test_host_checks_tolerate_missing_tools(self):
        findings = security_audit.check_host()
        self.assertTrue(all(f["severity"] in ("HIGH", "MEDIUM", "OK", "SKIP") for f in findings))


class TestReport(unittest.TestCase):
    def test_report_builds_run_page_and_index(self):
        import tempfile
        import report
        with tempfile.TemporaryDirectory() as td:
            n, out = report.build_all(RUNS, Path(td), runs=[RUNS / "link_failure_r01"])
            self.assertEqual(n, 1)
            page = (Path(td) / "link_failure_r01.html").read_text(encoding="utf-8")
            index = (Path(td) / "index.html").read_text(encoding="utf-8")
            self.assertIn("Incident report", page)
            self.assertIn("link_failure_r01", page)
            self.assertIn("link_failure", page)          # detector verdict
            self.assertIn("Operator playbook", page)
            self.assertIn("mistral_structured", page)    # explanation cards
            self.assertIn("link_failure_r01.html", index)  # index links the run

    def test_report_severity_ordering(self):
        import report
        self.assertEqual(report.severity("switch_failure")[0], "SEV1")
        self.assertEqual(report.severity("link_failure")[0], "SEV2")
        self.assertEqual(report.severity("congestion", {"loss_pct": 80})[0], "SEV2")
        self.assertEqual(report.severity("congestion", {"loss_pct": 10})[0], "SEV3")
        self.assertEqual(report.severity("none")[0], "none")


if __name__ == "__main__":
    unittest.main(verbosity=2)
