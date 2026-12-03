#!/usr/bin/env python3
"""Grounding verifier: check every explanation against the raw evidence of its run.

New component (Group 11 enhancement). For each run in project/runs/ this script
reads the recorded explanations (baseline, mistral_raw, mistral_structured) and
verifies four kinds of claims against the run's raw evidence only:

  1. Schema: the answer carries a non-empty incident_category from the known set.
  2. Entities: every host, port and device id the answer mentions must exist in
     the baseline topology (ONOS REST snapshot + OVS dump).
  3. Events: strings quoted in observed_events / evidence_cited are classified
     as log quotes (must appear, modulo whitespace, in the raw logs) or as
     paraphrase (summarising, not checkable verbatim).
  4. Link claims: links named as affected are checked against the links the
     evidence shows left the topology, and any port mentioned alongside a
     claimed link is checked against the wiring map (interface -> neighbour)
     derived from the ONOS link endpoints.

The verifier never reads ground_truth.json for its verdicts; like the model, it
sees only the evidence. ground_truth.json is joined afterwards, separately, in
the aggregate report for evaluation purposes.

Usage:
    python3 grounding_check.py [--runs runs] [--out grounding_report]
Outputs:
    <runs>/grounding_report.json   full per-answer detail
    <runs>/grounding_report.csv    one row per run x condition
Standard library only.
"""
import argparse
import csv
import json
import re
import sys
from pathlib import Path

INJECT_PHASES = ["post_inject_10s", "post_inject_30s", "post_inject_50s"]
CATEGORIES = {"link_failure", "switch_failure", "congestion", "host_disconnection",
              "insufficient_evidence", "no_incident", "no_incident_detected"}
CONDITIONS = ["baseline", "mistral_raw", "mistral_structured"]
RE_ANSI = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")

RE_LINK = re.compile(r"\bs([1-9])(?:\s*(?:-|to|and)\s*)s([1-9])\b")
RE_PORT = re.compile(r"\bs([1-9])-eth(\d+)\b")
RE_HOST = re.compile(r"\bh([1-9])\b")
RE_DPID = re.compile(r"of:[0-9a-f]{16}")
RE_CATEGORY = re.compile(r'"incident_category"\s*:\s*"([^"]*)"')
# Markers of strings that quote raw log / dump output verbatim.
RE_QUOTE_MARKERS = re.compile(
    r"OFPort|WARN:|INFO:|ERROR:|DefaultTopology\{|ovs-vsctl|ovs-ofctl|ping statistics"
    r"|ipert?3|Dropping messages|Dispatcher interrupted|xid=")


def norm(s):
    return re.sub(r"\s+", " ", s).strip()


def canon(s):
    return re.sub(r"[^0-9a-z]", "", s.lower())


def load_json(path):
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


class Facts:
    """Evidence-derived facts for one run. No ground truth involved."""

    def __init__(self, run_dir):
        self.run_dir = Path(run_dir)
        raw = self.run_dir / "raw"
        base = load_json(raw / "rest_baseline.json")["state"]
        self.devices = {}
        for d in base["devices"]["devices"]:
            self.devices[d["id"]] = {"name": "s" + d["id"][-1]}
        self.switches = sorted(v["name"] for v in self.devices.values())
        self.ports = {sw: set() for sw in self.switches}
        ovs = (raw / "ovs_baseline.txt").read_text(encoding="utf-8", errors="replace")
        for m in RE_PORT.finditer(ovs):
            self.ports.setdefault("s" + m.group(1), set()).add(int(m.group(2)))
        # Wiring map: (switch, of-port number) -> neighbour switch.
        self.wiring = {}
        for link in base["links"]["links"]:
            a, b = link["src"], link["dst"]
            sa, sb = self.devices[a["device"]]["name"], self.devices[b["device"]]["name"]
            self.wiring[(sa, int(a["port"]))] = sb
            self.wiring[(sb, int(b["port"]))] = sa
        self.links_baseline = self._link_set(base)
        self.hosts_baseline = self._host_set(base)
        self.absent_links = set()
        self.unavailable_devices = set()
        self.missing_hosts = set()
        for ph in INJECT_PHASES:
            try:
                st = load_json(raw / ("rest_%s.json" % ph))["state"]
            except FileNotFoundError:
                continue
            self.absent_links |= self.links_baseline - self._link_set(st)
            for d in st["devices"]["devices"]:
                if not d.get("available"):
                    self.unavailable_devices.add(self.devices[d["id"]]["name"])
            self.missing_hosts |= self.hosts_baseline - self._host_set(st)
        corpus = []
        for f in sorted(raw.iterdir()):
            if f.suffix in (".json", ".txt", ".log"):
                corpus.append(f.read_text(encoding="utf-8", errors="replace"))
        self.corpus_norm = [norm(c) for c in corpus]
        self.corpus_canon = [canon(c) for c in corpus]
        # Evidence lines with ANSI codes stripped, for token-level quote matching.
        self.lines = []
        for c in corpus:
            for line in c.splitlines():
                clean = norm(re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", line))
                if len(clean) >= 15:
                    self.lines.append(clean)
        self.line_tokens = [set(re.findall(r"[a-z0-9]{3,}", l.lower())) for l in self.lines]
        self._norm_join = "\n".join(self.corpus_norm)
        self._canon_join = "\n".join(self.corpus_canon)

    def _link_set(self, state):
        out = set()
        for link in state["links"]["links"]:
            a = self.devices[link["src"]["device"]]["name"]
            b = self.devices[link["dst"]["device"]]["name"]
            out.add(tuple(sorted((a, b))))
        return out

    def _host_set(self, state):
        return {h["mac"] for h in state["hosts"]["hosts"]}

    def event_verdict(self, text):
        """Classify a quoted event string against the raw evidence.

        Returns (verdict, added_tokens, matched_line):
          "exact"  verbatim in the corpus modulo whitespace
          "tokens" every content token appears in one evidence line
          "near"   most tokens appear in one line; added_tokens
                   lists what the answer added that the line does not contain
          None     unverified
        """
        t = norm(text)
        if t in self._norm_join:
            return "exact", [], t
        q_tokens = set(re.findall(r"[a-z0-9]{3,}", t.lower()))
        if not q_tokens:
            return None, [], None
        for lt, line in zip(self.line_tokens, self.lines):
            if q_tokens <= lt:
                return "tokens", [], line
        best, best_added, best_line = 0.0, [], None
        for lt, line in zip(self.line_tokens, self.lines):
            inter = len(q_tokens & lt)
            if inter:
                ratio = inter / len(q_tokens)
                if ratio > best:
                    best, best_line = ratio, line
                    best_added = sorted(q_tokens - lt)
        if best >= 0.9 and len(best_added) <= 2:
            return "near", best_added, best_line
        return None, [], None

    def neighbour_of(self, switch, port):
        return self.wiring.get((switch, port))


def repair_json(text):
    """Insert commas between adjacent string literals the model forgot."""
    return re.sub(r'"\s*\n(\s*")', '",\\n\\1', text)


def fallback_fields(text):
    """Regex extraction when the model's JSON is too malformed to parse.

    The recorded answers sometimes drop commas or closing quotes; this still
    recovers the category and the event strings line by line.
    """
    out = {}
    m = RE_CATEGORY.search(text)
    if m:
        out["incident_category"] = m.group(1)
    for key in ("observed_events", "evidence_cited", "evidence"):
        km = re.search(r'"%s"\s*:\s*\[' % key, text)
        if not km:
            continue
        block = text[km.end():text.find("]", km.end())]
        items = []
        for line in block.splitlines():
            s = line.strip()
            if not s.startswith('"'):
                continue
            s = s[1:]
            if s.endswith('",'):
                s = s[:-2]
            elif s.endswith('"'):
                s = s[:-1]
            if s:
                items.append(s)
        if items:
            out[key] = items
    im = re.search(r'"network_impact"\s*:\s*(.*?)(?:,\s*\n\s*"(?:likely_cause|evidence_cited|operator_checks|uncertainty)"|\n\})', text, re.S)
    if im:
        out["network_impact"] = im.group(1)
    return out


def parse_answer(path):
    """Return (meta, answer_dict_or_None, text). Tolerant of model malformations."""
    meta = load_json(path)
    if meta.get("explanation_text") is None:
        expl = meta.get("explanation")
        return meta, (expl if isinstance(expl, dict) else None), (json.dumps(expl) if expl is not None else "")
    text = meta["explanation_text"].strip()
    for candidate in (text, repair_json(text)):
        try:
            return meta, json.loads(candidate), text
        except (json.JSONDecodeError, ValueError):
            pass
    fb = fallback_fields(text)
    return meta, (fb if fb else None), text


def strings_of(value, out):
    if isinstance(value, str):
        out.append(value)
    elif isinstance(value, list):
        for v in value:
            strings_of(v, out)
    elif isinstance(value, dict):
        for v in value.values():
            strings_of(v, out)


def extract_event_strings(answer):
    out = []
    if isinstance(answer, dict):
        for key in ("observed_events", "evidence_cited", "evidence"):
            strings_of(answer.get(key, []), out)
    return out


def impact_segment(answer, text):
    """Text of the network_impact section, from parsed JSON or raw text."""
    if isinstance(answer, dict) and "network_impact" in answer:
        out = []
        strings_of(answer["network_impact"], out)
        return "\n".join(out)
    m = re.search(r'"network_impact"\s*:\s*(.*?)(?:,\s*\n\s*"(?:likely_cause|evidence_cited|operator_checks|uncertainty)"|\n\})',
                  text, re.S)
    return m.group(1) if m else ""


def claim_strings(answer):
    """Strings that assert something failed, from any condition's structure."""
    out = []
    if isinstance(answer, dict):
        strings_of(answer.get("network_impact", []), out)
        strings_of(answer.get("evidence", []), out)
    return out


def verify_answer(facts, meta, answer, text):
    r = {
        "condition": meta.get("condition"),
        "schema_ok": False,
        "category": None,
        "entities_unknown": [],
        "events_quote": 0,
        "events_exact": 0,
        "events_modified": 0,
        "events_unverified": 0,
        "events_paraphrase": 0,
        "modifications": [],
        "links_claimed": [],
        "links_contradicted": [],
        "wiring_contradictions": [],
        "primary_claim": None,
    }
    if isinstance(answer, dict):
        cat = answer.get("incident_category") or answer.get("category")
        r["category"] = cat
    elif text:
        m = RE_CATEGORY.search(text)
        r["category"] = m.group(1) if m else None
    r["schema_ok"] = bool(r["category"]) and str(r["category"]).strip().lower() in CATEGORIES

    # Entity checks against the baseline topology.
    for m in RE_DPID.finditer(text):
        if m.group(0) not in facts.devices:
            r["entities_unknown"].append(m.group(0))
    for m in RE_PORT.finditer(text):
        sw, port = "s" + m.group(1), int(m.group(2))
        if sw not in facts.switches or port not in facts.ports.get(sw, set()):
            r["entities_unknown"].append("%s-eth%d" % (sw, port))
    for m in RE_HOST.finditer(text):
        if int(m.group(1)) > len(facts.hosts_baseline):
            r["entities_unknown"].append("h" + m.group(1))

    # Event verification: quotes must be found; paraphrase is counted, not judged.
    for s in extract_event_strings(answer):
        if len(norm(s)) < 12:
            continue
        if RE_QUOTE_MARKERS.search(s):
            r["events_quote"] += 1
            verdict, added, line = facts.event_verdict(s)
            if verdict in ("exact", "tokens"):
                r["events_exact"] += 1
            elif verdict == "near":
                r["events_modified"] += 1
                if added:
                    r["modifications"].append("%s: added %s" % (norm(s)[:60], "/".join(added[:6])))
            else:
                r["events_unverified"] += 1
        else:
            r["events_paraphrase"] += 1

    # Link claims: affected-link assertions from impact and claim strings.
    segments = [impact_segment(answer, text)]
    for s in claim_strings(answer):
        if re.search(r"absent|left the topology|missing|disconnected|unavailable|down", s, re.I):
            segments.append(s)
    claimed, ports_in_claims = set(), set()
    for seg in segments:
        for m in RE_LINK.finditer(seg):
            claimed.add(tuple(sorted(("s" + m.group(1), "s" + m.group(2)))))
        for m in RE_PORT.finditer(seg):
            ports_in_claims.add(("s" + m.group(1), int(m.group(2))))
    for link in sorted(claimed):
        name = "-".join(link)
        r["links_claimed"].append(name)
        if link not in facts.links_baseline:
            r["entities_unknown"].append(name)
        elif link not in facts.absent_links:
            r["links_contradicted"].append(name)
    # Wiring co-mention: a port cited next to a claimed link must match the map.
    for (sw, port) in sorted(ports_in_claims):
        nb = facts.neighbour_of(sw, port)
        if nb is None:
            continue
        related = [l for l in claimed if sw in l]
        if related and not any(nb in l for l in related):
            r["wiring_contradictions"].append(
                "%s-eth%d faces %s, not the claimed %s" %
                (sw, port, nb, "/".join("-".join(l) for l in related)))

    # Primary localisation verdict vs the evidence-derived change.
    if claimed and facts.absent_links:
        r["primary_claim"] = "supported" if claimed & facts.absent_links else "contradicted"
    elif r["category"] in CATEGORIES:
        r["primary_claim"] = "no_evidence_change"
    return r


def main():
    ap = argparse.ArgumentParser(description="Verify explanations against raw evidence")
    ap.add_argument("--runs", default="runs", help="runs directory")
    ap.add_argument("--out", default="grounding_report", help="output basename inside runs/")
    args = ap.parse_args()
    runs_dir = Path(args.runs)
    if not runs_dir.is_dir():
        sys.exit("runs directory not found: %s" % runs_dir)

    rows, detail, skipped = [], [], []
    run_dirs = sorted(d for d in runs_dir.iterdir() if (d / "explanations").is_dir())
    for run_dir in run_dirs:
        gt = load_json(run_dir / "ground_truth.json")
        facts = Facts(run_dir)
        for cond in CONDITIONS:
            path = run_dir / "explanations" / ("%s.json" % cond)
            if not path.exists():
                skipped.append("%s/%s" % (run_dir.name, cond))
                continue
            meta, answer, text = parse_answer(path)
            r = verify_answer(facts, meta, answer, text)
            r["run_id"] = run_dir.name
            r["scenario"] = gt.get("scenario")
            r["elapsed_ms"] = meta.get("elapsed_ms")
            r["evidence_absent_links"] = ["-".join(l) for l in sorted(facts.absent_links)]
            r["evidence_unavailable_devices"] = sorted(facts.unavailable_devices)
            r["evidence_missing_hosts"] = len(facts.missing_hosts)
            detail.append(r)
            rows.append({
                "run_id": r["run_id"],
                "condition": r["condition"],
                "scenario": r["scenario"],
                "schema_ok": int(r["schema_ok"]),
                "category": r["category"],
                "events_quote": r["events_quote"],
                "events_exact": r["events_exact"],
                "events_modified": r["events_modified"],
                "events_unverified": r["events_unverified"],
                "events_paraphrase": r["events_paraphrase"],
                "modifications": " || ".join(r["modifications"]),
                "links_claimed": ";".join(r["links_claimed"]),
                "links_contradicted": ";".join(r["links_contradicted"]),
                "wiring_contradictions": ";".join(r["wiring_contradictions"]),
                "primary_claim": r["primary_claim"],
                "entities_unknown": ";".join(sorted(set(r["entities_unknown"]))),
                "evidence_absent_links": ";".join(r["evidence_absent_links"]),
                "evidence_unavailable_devices": ";".join(r["evidence_unavailable_devices"]),
                "evidence_missing_hosts": r["evidence_missing_hosts"],
                "ground_truth_action": gt.get("injected_action"),
            })

    with open(runs_dir / ("%s.json" % args.out), "w", encoding="utf-8") as fh:
        json.dump({"answers": detail, "skipped": skipped}, fh, indent=2)
    with open(runs_dir / ("%s.csv" % args.out), "w", newline="", encoding="utf-8") as fh:
        if rows:
            w = csv.DictWriter(fh, fieldnames=list(rows[0].keys()))
            w.writeheader()
            w.writerows(rows)

    print("Grounding report: %d runs, %d answers -> %s/%s.csv" % (len(run_dirs), len(rows), runs_dir, args.out))
    for skipped_item in skipped:
        print("  skipped (no answer file): %s" % skipped_item)
    by_cond = {}
    for r in rows:
        c = by_cond.setdefault(r["condition"], [0] * 10)
        c[0] += 1
        c[1] += r["schema_ok"]
        c[2] += r["events_quote"]
        c[3] += r["events_exact"]
        c[4] += r["events_modified"]
        c[5] += r["events_unverified"]
        c[6] += len([x for x in r["links_claimed"].split(";") if x])
        c[7] += len([x for x in r["links_contradicted"].split(";") if x])
        c[8] += len([x for x in r["wiring_contradictions"].split(";") if x])
        c[9] += len([x for x in r["entities_unknown"].split(";") if x])
    print("  %-18s %5s %9s %6s %9s %9s %11s %12s %11s %12s %10s" %
          ("condition", "n", "schema_ok", "quotes", "verbatim", "modified", "unverified", "link_claims", "contradicted", "wiring_bad", "unknown_ent"))
    for cond, c in by_cond.items():
        print("  %-18s %5d %9d %6d %9d %9d %11d %12d %11d %12d %10d" % (cond, *c))
    return 0


if __name__ == "__main__":
    sys.exit(main())
