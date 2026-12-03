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

RUNS = Path(__file__).resolve().parent / "runs"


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


if __name__ == "__main__":
    unittest.main(verbosity=2)
