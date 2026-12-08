#!/usr/bin/env python3
"""Live incident console: detect, explain, and visualise recorded SDN runs.

New component (Group 11 enhancement). Three subcommands, standard library only:

  replay RUN_DIR [--speed N] [--explain rules|mistral|none] [--out FILE]
      Replay one recorded run phase by phase (baseline, post_inject_10s, ...,
      recovery), run the rule-based detector at each phase, optionally ask a
      local Ollama model for an explanation, and append every event as one
      JSON line to the output NDJSON file (default: RUN_DIR/live_events.ndjson).

  serve [--runs runs] [--port 8000] [--live FILE] [--log FILE] [--autotest quick|full|none]
      Serve dashboard.html on localhost and keep /state.json fresh. Pass
      --live RUN_DIR/live_events.ndjson to stream replay events into the
      dashboard while `replay` is running in another terminal, and --log
      RUN_DIR/livedemo_console.log to tail the console output (the [live LLM]
      lines) into the dashboard's Live operations panel.
      Endpoints: GET /api/logs?run=RUN_ID returns the incident logs the LLM
      analyzed (incident_record.json input, raw log excerpts, recorded LLM
      answers, grounding verdicts); POST /api/test {"mode": "quick"|"full"}
      runs the self-tests in the background (quick = unit tests + one run per
      scenario category, full = all 30 runs + grounding re-verification);
      POST /api/analyze {"text": ..., "explain": "rules"|"mistral"} runs the
      detector (and optionally the live LLM) on user-pasted logs and appends
      the result to runs/user_analyses.ndjson, shown in the dashboard.
      --autotest (default quick) starts the quick test when the server starts.

  render [--runs runs] [--out dashboard.html]
      Bake the whole campaign state into one self-contained dashboard.html
      that can be opened from disk with no server.

The detector only reads the recorded raw evidence (REST snapshots, OVS dumps,
probes), never ground_truth.json, exactly like the campaign analysts.
"""
import argparse
import json
import os
import re
import subprocess
import sys
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs

from grounding_check import Facts, load_json, norm

PHASES = ["baseline", "post_inject_10s", "post_inject_30s", "post_inject_50s", "recovery"]
HERE = Path(__file__).resolve().parent


# ---------------------------------------------------------------- detector

def state_of(run_dir, phase):
    return load_json(Path(run_dir) / "raw" / ("rest_%s.json" % phase))["state"]


def link_set(facts, state):
    out = set()
    for link in state["links"]["links"]:
        a = facts.devices[link["src"]["device"]]["name"]
        b = facts.devices[link["dst"]["device"]]["name"]
        out.add(tuple(sorted((a, b))))
    return out


def host_set(state):
    return {h["mac"] for h in state["hosts"]["hosts"]}


def detect_change(facts, state, base_state):
    """Compare one phase against the baseline. Evidence only, no ground truth."""
    changes = {
        "absent_links": sorted("-".join(l) for l in facts.links_baseline - link_set(facts, state)),
        "unavailable_devices": sorted(
            facts.devices[d["id"]]["name"] for d in state["devices"]["devices"] if not d.get("available")),
        "missing_hosts": len(host_set(base_state) - host_set(state)),
    }
    if changes["unavailable_devices"]:
        # A dead switch also removes its links from the REST view, so this
        # check must come first.
        category = "switch_failure"
    elif changes["absent_links"]:
        category = "link_failure"
    elif changes["missing_hosts"]:
        category = "host_disconnection"
    else:
        category = "none"
    changes["category"] = category
    return changes


def probe_windows(run_dir):
    """Bucket probe measurements by phase using the REST capture timestamps."""
    run_dir = Path(run_dir)
    probes = load_json(run_dir / "raw" / "probes.json")
    times = []
    for ph in PHASES:
        p = run_dir / "raw" / ("rest_%s.json" % ph)
        if p.exists():
            times.append((ph, load_json(p).get("captured_at", "")))
    out = {ph: [] for ph, _ in times}
    for probe in probes:
        t = probe.get("time", "")
        best = min(times, key=lambda pt: abs(ord_diff(pt[1], t))) if times else None
        if best:
            out[best[0]].append(probe)
    return out


def ord_diff(a, b):
    """Crude ISO-8601 string distance so probes bucket to the nearest phase."""
    if not a or not b:
        return 0
    import datetime as dt
    try:
        ta = dt.datetime.fromisoformat(a.replace("Z", "+00:00"))
        tb = dt.datetime.fromisoformat(b.replace("Z", "+00:00"))
        return (ta - tb).total_seconds()
    except ValueError:
        return 0


def _num(v):
    """Coerce probe values: some recorded probes store strings or null."""
    try:
        return float(v)
    except (TypeError, ValueError):
        return 0.0


def probe_alarm(run_dir, base_state):
    """Congestion detector: loss or RTT far above the baseline window."""
    windows = probe_windows(run_dir)
    base = windows.get("baseline") or []
    base_loss = max((_num(p.get("loss_pct")) for p in base), default=0.0)
    base_rtt = max((_num(p.get("avg_rtt_ms")) for p in base), default=0.0)
    worst_loss, worst_rtt = base_loss, base_rtt
    for ph in ("post_inject_10s", "post_inject_30s", "post_inject_50s"):
        for p in windows.get(ph, []):
            worst_loss = max(worst_loss, _num(p.get("loss_pct")))
            worst_rtt = max(worst_rtt, _num(p.get("avg_rtt_ms")))
    if worst_loss >= 5.0 or (base_rtt > 0 and worst_rtt >= 5 * base_rtt and worst_rtt >= 50):
        return {"category": "congestion", "loss_pct": worst_loss, "avg_rtt_ms": worst_rtt}
    return None


def rules_explain(changes):
    """Deterministic explanation from the detected changes (the hot path)."""
    cat = changes["category"]
    if cat == "link_failure":
        impact = "Switch-to-switch link(s) %s left the topology; traffic must use the redundant path." % ", ".join(changes["absent_links"])
        cause = "A switch-to-switch link was disabled."
        checks = ["Verify interface state on both endpoints with ip link",
                  "Confirm the alternate path carries the traffic (flow counters)"]
    elif cat == "switch_failure":
        impact = "Switch(es) %s unavailable to the controller." % ", ".join(changes["unavailable_devices"])
        cause = "A switch disconnected from the controller."
        checks = ["Check the switch process and its OpenFlow channel", "Inspect controller logs for Device ... disconnected"]
    elif cat == "host_disconnection":
        impact = "%d host(s) missing from the controller view." % changes["missing_hosts"]
        cause = "A host interface went down."
        checks = ["Ping the host from a neighbour", "Check the host port state on its edge switch"]
    elif cat == "congestion":
        impact = "Loss %.1f%%, avg RTT %.1f ms in the inject window." % (changes.get("loss_pct", 0), changes.get("avg_rtt_ms", 0))
        cause = "Impairment (delay or loss) on a path."
        checks = ["Run iperf3 between endpoints", "Inspect netem qdisc on the path"]
    else:
        impact = "No topology or probe change detected."
        cause = "No incident."
        checks = []
    return {"category": cat, "network_impact": impact, "likely_cause": cause,
            "evidence": ["%d absent links, %d unavailable devices, %d missing hosts" %
                         (len(changes["absent_links"]), len(changes["unavailable_devices"]), changes["missing_hosts"])],
            "operator_checks": checks}


def mistral_explain_record(record, ollama_url, timeout_s=600):
    """Ask a local Ollama model to explain one incident record (dict)."""
    prompt = ("You are an SDN incident analyst. Explain this incident record as JSON with keys "
              "incident_category, network_impact, likely_cause, operator_checks.\n"
              "Record:\n" + json.dumps(record)[:6000])
    body = json.dumps({"model": "mistral:latest", "prompt": prompt, "stream": False,
                       "format": "json", "options": {"temperature": 0, "num_ctx": 8192}}).encode()
    req = urllib.request.Request(ollama_url.rstrip("/") + "/api/generate", data=body,
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            out = json.loads(resp.read().decode())
    except Exception as e:
        return {"error": "ollama call failed: %s" % e, "raw": "",
                "eval_count": None, "total_s": None}
    return {"raw": out.get("response", "")[:4000], "eval_count": out.get("eval_count"),
            "total_s": round(out.get("total_duration", 0) / 1e9, 1)}


def mistral_explain(run_dir, ollama_url, timeout_s=600):
    """Ask a local Ollama model for an explanation of the structured record."""
    record = load_json(Path(run_dir) / "incident_record.json")
    return mistral_explain_record(record, ollama_url, timeout_s)


# ---------------------------------------------------------------- replay

def replay(run_dir, speed=10.0, explain="rules", out_path=None, ollama_url=None):
    run_dir = Path(run_dir)
    facts = Facts(run_dir)
    base_state = state_of(run_dir, "baseline")
    out_path = Path(out_path) if out_path else run_dir / "live_events.ndjson"
    times = {}
    for ph in PHASES:
        p = run_dir / "raw" / ("rest_%s.json" % ph)
        if p.exists():
            times[ph] = load_json(p).get("captured_at", "")
    t0 = times.get("baseline", "")
    events = []
    start = time.monotonic()
    prev_ev = 0.0
    ever_unavailable = set()
    with open(out_path, "w", encoding="utf-8") as fh:
        for ph in PHASES:
            if ph not in times:
                continue
            t_ev = abs(ord_diff(times[ph], t0))
            time.sleep(max(0.0, (t_ev - prev_ev) / max(speed, 0.1)))
            prev_ev = t_ev
            rel = round(time.monotonic() - start, 1)
            st = state_of(run_dir, ph)
            changes = detect_change(facts, st, base_state)
            ever_unavailable |= set(changes["unavailable_devices"])
            if changes["category"] == "link_failure" and ever_unavailable:
                # Links still absent at recovery after a switch failure: the
                # absent links all touch the switch that went down.
                endpoints = {ep for l in changes["absent_links"] for ep in l.split("-")}
                if endpoints & ever_unavailable:
                    changes["category"] = "switch_failure"
            cong = probe_alarm(run_dir, base_state) if ph.startswith("post_inject") else None
            if cong and changes["category"] == "none":
                changes.update(cong)
            alarm = changes["category"] != "none"
            ev = {"t": round(rel, 1), "phase": ph, "alarm": alarm,
                  "category": changes["category"], "changes": changes}
            if alarm and explain != "none":
                if explain == "mistral" and ollama_url:
                    print("  [live LLM] alarm %s @ %s: querying Mistral 7B at %s ..." %
                          (changes["category"], ph, ollama_url), flush=True)
                    t_llm = time.monotonic()
                    ev["explain"] = mistral_explain(run_dir, ollama_url)
                    ev["explain"]["llm_s"] = round(time.monotonic() - t_llm, 1)
                    if ev["explain"].get("error"):
                        print("  [live LLM] call failed: %s" % ev["explain"]["error"], flush=True)
                    else:
                        print("  [live LLM] Mistral 7B answered in %.1fs (eval_count=%s)" %
                              (time.monotonic() - t_llm, ev["explain"].get("eval_count")), flush=True)
                else:
                    ev["explain"] = rules_explain(changes)
                ev["explain"]["source"] = explain
            fh.write(json.dumps(ev) + "\n")
            events.append(ev)
    return events


# ---------------------------------------------------------------- state

def campaign_state(runs_dir, live_file=None):
    runs_dir = Path(runs_dir)
    runs = []
    for run_dir in sorted(d for d in runs_dir.iterdir() if (d / "raw").is_dir() and (d / "ground_truth.json").exists()):
        gt = load_json(run_dir / "ground_truth.json")
        facts = Facts(run_dir)
        base_state = state_of(run_dir, "baseline")
        phases = []
        for ph in PHASES:
            p = run_dir / "raw" / ("rest_%s.json" % ph)
            if not p.exists():
                continue
            st = load_json(p)["state"]
            changes = detect_change(facts, st, base_state)
            phases.append({"phase": ph, "category": changes["category"],
                           "absent_links": changes["absent_links"],
                           "unavailable_devices": changes["unavailable_devices"],
                           "missing_hosts": changes["missing_hosts"]})
        answers = {}
        expl_dir = run_dir / "explanations"
        if expl_dir.is_dir():
            for f in sorted(expl_dir.glob("*.json")):
                meta = load_json(f)
                text = meta.get("explanation_text") or json.dumps(meta.get("explanation", {}))
                import re as _re
                m = _re.search(r'"(?:incident_category|category)"\s*:\s*"([^"]*)"', text)
                answers[f.stem] = {"category": m.group(1) if m else None,
                                   "elapsed_ms": meta.get("elapsed_ms")}
        probes = load_json(run_dir / "raw" / "probes.json") if (run_dir / "raw" / "probes.json").exists() else []
        runs.append({
            "run_id": run_dir.name, "scenario": gt.get("scenario"),
            "injected_action": gt.get("injected_action"),
            "phases": phases,
            "answers": answers,
            "probes": [{"t": p.get("time", "")[11:19], "loss": _num(p.get("loss_pct")),
                        "rtt": _num(p.get("avg_rtt_ms"))} for p in probes],
        })
    grounding = []
    gcsv = runs_dir / "grounding_report.csv"
    if gcsv.exists():
        import csv
        with open(gcsv, newline="", encoding="utf-8") as fh:
            grounding = list(csv.DictReader(fh))
    telemetry = []
    tcsv = runs_dir / "telemetry.csv"
    if tcsv.exists():
        import csv
        with open(tcsv, newline="", encoding="utf-8") as fh:
            telemetry = list(csv.DictReader(fh))
    topo_run = runs_dir / "link_failure_r01"
    topology = None
    if (topo_run / "raw" / "rest_baseline.json").exists():
        facts = Facts(topo_run)
        topology = {"switches": facts.switches,
                    "links": ["-".join(l) for l in sorted(facts.links_baseline)],
                    "wiring": {"%s-eth%d" % (sw, p): nb for (sw, p), nb in sorted(facts.wiring.items())},
                    "hosts": len(facts.hosts_baseline)}
    state = {"runs": runs, "grounding": grounding, "topology": topology,
             "telemetry": telemetry,
             "generated": time.strftime("%Y-%m-%dT%H:%M:%S")}
    if live_file and Path(live_file).exists():
        state["live"] = [json.loads(l) for l in Path(live_file).read_text().splitlines() if l.strip()]
    return state


# ---------------------------------------------------------------- tests

SCENARIOS = ["congestion", "host_disconnection", "link_failure", "normal", "switch_failure"]
TEST_LOCK = threading.Lock()
TEST_THREAD = {"t": None}


def _test_paths(runs_dir):
    runs_dir = Path(runs_dir)
    return runs_dir / "_test_output.log", runs_dir / "_test_status.json"


def replay_check(run_dir, out_path):
    """Replay one recorded run at max speed and check the alarm category."""
    run_dir = Path(run_dir)
    evs = replay(run_dir, speed=1000.0, explain="none", out_path=out_path)
    alarms = [e for e in evs if e["alarm"]]
    scen = run_dir.name.rsplit("_r", 1)[0]
    exp = None if scen == "normal" else scen
    cats = sorted({e["category"] for e in alarms})
    if exp is None:
        ok = not alarms
        detail = "no alarm, as expected for a normal run" if ok else "unexpected alarms %s" % cats
    else:
        ok = cats == [exp]
        detail = "detected %s" % cats[0] if ok else "detected %s, expected %s" % (cats, exp)
    return ok, "%s: %s (%d phases)" % (run_dir.name, detail, len(evs))


def run_tests(mode, runs_dir, log_path, status_path):
    """Background test run; progress goes to log_path, status to status_path."""
    def log(msg):
        with open(log_path, "a", encoding="utf-8") as fh:
            fh.write(msg + "\n")

    def status(**kw):
        st = {"mode": mode, "state": "running", "started": time.strftime("%H:%M:%S")}
        try:
            st.update(json.loads(Path(status_path).read_text()))
        except Exception:
            pass
        st.update(kw)
        Path(status_path).write_text(json.dumps(st))

    Path(log_path).write_text("", encoding="utf-8")
    log("=== %s test started %s (runs: %s) ===" % (mode.upper(), time.strftime("%Y-%m-%d %H:%M:%S"), runs_dir))
    status()
    ok_all = True
    log("-- unit self-tests (test_enhancements.py)")
    p = subprocess.run([sys.executable, "test_enhancements.py"], cwd=str(HERE),
                       capture_output=True, text=True)
    tail = (p.stdout + p.stderr).strip().splitlines()[-6:]
    for l in tail:
        log("   " + l)
    unit_ok = p.returncode == 0 and any(l.strip() == "OK" for l in tail)
    ok_all = ok_all and unit_ok
    log("   unit tests: %s" % ("OK" if unit_ok else "FAILED"))
    runs_dir = Path(runs_dir)
    if mode == "quick":
        todo = [runs_dir / (s + "_r01") for s in SCENARIOS
                if (runs_dir / (s + "_r01") / "raw").is_dir()]
    else:
        todo = sorted(d for d in runs_dir.iterdir()
                      if (d / "raw").is_dir() and (d / "ground_truth.json").exists())
    log("-- detector replay: %d run(s) at max speed, rules explanations" % len(todo))
    out_path = runs_dir / "_api_test_events.ndjson"
    good = 0
    for rd in todo:
        try:
            ok, detail = replay_check(rd, out_path)
        except Exception as e:
            ok, detail = False, "%s: error: %s" % (rd.name, e)
        good += 1 if ok else 0
        ok_all = ok_all and ok
        log("   [%s] %s" % ("OK" if ok else "FAIL", detail))
    log("   replay checks: %d/%d OK" % (good, len(todo)))
    if mode == "full":
        log("-- grounding check over all recorded LLM answers (grounding_check.py --runs runs)")
        p = subprocess.run([sys.executable, "grounding_check.py", "--runs", "runs"], cwd=str(HERE),
                           capture_output=True, text=True)
        tail = (p.stdout + p.stderr).strip().splitlines()[-8:]
        for l in tail:
            log("   " + l)
        ok_all = ok_all and p.returncode == 0
    summary = "%s test %s: unit tests %s, %d/%d run checks OK%s" % (
        mode, "PASSED" if ok_all else "FAILED",
        "OK" if unit_ok else "FAILED", good, len(todo),
        ", grounding re-verified" if mode == "full" else "")
    log("=== %s ===" % summary)
    status(state="done", finished=time.strftime("%H:%M:%S"), summary=summary, ok=bool(ok_all))


# ---------------------------------------------------------------- LLM logs

def logs_payload(runs_dir, run_id):
    """Everything the LLM analyzed for one run: prompt input, raw logs, answers."""
    if not run_id or not re.fullmatch(r"[A-Za-z0-9_.-]+", run_id):
        return {"error": "bad run id"}
    rd = (Path(runs_dir) / run_id).resolve()
    if rd.parent != Path(runs_dir).resolve() or not (rd / "raw").is_dir():
        return {"error": "unknown run"}
    out = {"run_id": run_id}
    gt = rd / "ground_truth.json"
    if gt.exists():
        g = load_json(gt)
        out["ground_truth"] = {"scenario": g.get("scenario"), "injected_action": g.get("injected_action"),
                               "note": "ground truth is never shown to the detector or the LLM"}
    rec = rd / "incident_record.json"
    if rec.exists():
        out["llm_input"] = load_json(rec)
        out["llm_input_note"] = ("exactly what mistral_explain() sends to Ollama as the record "
                                 "(the prompt truncates the JSON to 6000 chars)")
    raw = []
    for f in sorted((rd / "raw").iterdir()):
        if f.is_file():
            txt = f.read_text(errors="replace")
            raw.append({"name": f.name, "bytes": f.stat().st_size,
                        "head": "\n".join(txt.splitlines()[:60])})
    out["raw_logs"] = raw
    expl_dir = rd / "explanations"
    expl = []
    if expl_dir.is_dir():
        for f in sorted(expl_dir.glob("*.json")):
            m = load_json(f)
            expl.append({"condition": m.get("condition"), "elapsed_ms": m.get("elapsed_ms"),
                         "eval_count_tokens": m.get("eval_count_tokens"),
                         "explanation_text": m.get("explanation_text")})
    out["llm_answers"] = expl
    gcsv = Path(runs_dir) / "grounding_report.csv"
    if gcsv.exists():
        import csv
        with open(gcsv, newline="", encoding="utf-8") as fh:
            out["grounding"] = [r for r in csv.DictReader(fh) if r.get("run_id") == run_id]
    lev = rd / "live_events.ndjson"
    if lev.exists():
        out["live_events"] = [json.loads(l) for l in lev.read_text().splitlines() if l.strip()]
    return out


# ---------------------------------------------------------------- user logs

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")


def _facts_for(runs_dir):
    """Topology facts of the recorded ring, used to resolve pasted log lines."""
    ref = Path(runs_dir) / "link_failure_r01"
    if (ref / "raw" / "rest_baseline.json").exists():
        try:
            return Facts(ref)
        except Exception:
            return None
    return None


def parse_user_logs(text, facts=None):
    """Parse pasted raw logs (Karaf/ONOS lines, ping output) or a JSON record.

    Returns the verbatim signal lines plus the detector changes they imply.
    """
    text = text or ""
    out = {"events": [], "absent_links": [], "unavailable_devices": [],
           "loss_pct": None, "avg_rtt_ms": None, "json_record": False}
    stripped = text.strip()
    if stripped.startswith("{"):
        try:
            rec = json.loads(stripped)
            if isinstance(rec, dict) and "karaf_events" in rec:
                out["json_record"] = True
                out["record"] = rec
                out["events"] = [e.get("message", str(e))
                                 for e in rec.get("karaf_events", [])]
                return out
        except Exception:
            pass
    absent, unavail = set(), set()
    loss = rtt = None
    for raw_line in text.splitlines():
        line = ANSI_RE.sub("", raw_line).strip()
        if not line:
            continue
        is_signal = False
        m = re.search(r"port status message from ([0-9a-fA-F:]+)/(\d+).*?name=([A-Za-z0-9_-]+)", line)
        if m and ("LINK_DOWN" in line or "PORT_DOWN" in line):
            dev = "of:" + m.group(1).lower()
            port, pname = int(m.group(2)), m.group(3)
            sw = facts.devices.get(dev, {}).get("name") if facts else None
            if not sw:
                pm = re.match(r"(s\d+)-eth(\d+)$", pname)
                if pm:
                    sw, port = pm.group(1), int(pm.group(2))
            resolved = False
            if facts and sw:
                nb = facts.wiring.get((sw, port))
                if nb:
                    absent.add(tuple(sorted((sw, nb))))
                    resolved = True
            if not resolved:
                absent.add((pname,))
            is_signal = True
        dev = None
        m = re.search(r"Device (of:[0-9a-fA-F]+) disconnected", line)
        if m:
            dev = m.group(1).lower()
        else:
            m = re.search(r"dpid=([0-9a-fA-F:]+)\}", line)
            if m and "disconnected" in line.lower():
                dev = "of:" + m.group(1).lower()
        if dev:
            name = facts.devices.get(dev, {}).get("name") if facts else None
            unavail.add(name or dev)
            is_signal = True
        m = re.search(r"([\d.]+)% packet loss", line)
        if m:
            loss = max(loss or 0.0, float(m.group(1)))
            is_signal = True
        m = re.search(r"rtt min/avg/max/mdev = [\d.]+/([\d.]+)/", line)
        if m:
            rtt = max(rtt or 0.0, float(m.group(1)))
            is_signal = True
        if re.search(r"(?i)port status|disconnected|topology.*changed|packet loss|rtt min", line):
            is_signal = True
        if is_signal and line not in out["events"]:
            out["events"].append(line)
    out["absent_links"] = sorted("-".join(l) for l in absent)
    out["unavailable_devices"] = sorted(unavail)
    out["loss_pct"] = loss
    out["avg_rtt_ms"] = rtt
    return out


import sdn_security_analyzer as sec_analyzer


def analyze_user_logs(text, runs_dir, ollama_url=None, explain="rules", filename=None, on_stage=None):
    """Run the 6-stage SDN security + fault analyzer (rules or live Mistral-7B) on pasted/uploaded logs."""
    facts = _facts_for(runs_dir)
    result = sec_analyzer.run_security_pipeline(
        text,
        ollama_url=ollama_url,
        explain=explain,
        facts=facts,
        filename=filename,
        on_stage=on_stage,
    )
    if result.get("category") == "no_incident":
        parsed = parse_user_logs(text, facts)
        if parsed["unavailable_devices"] or parsed["absent_links"]:
            changes = {
                "absent_links": parsed["absent_links"],
                "unavailable_devices": parsed["unavailable_devices"],
                "missing_hosts": 0,
            }
            cat = "switch_failure" if changes["unavailable_devices"] else "link_failure"
            changes["category"] = cat
            result["category"] = cat
            result["changes"].update(changes)
            result["explain"] = rules_explain(changes)
            result["explain"]["source"] = "rules"
    store = Path(runs_dir) / "user_analyses.ndjson"
    with open(store, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(result) + "\n")
    return result


def reset_dashboard_state(runs_dir, live_file=None, log_file=None):
    """Delete ephemeral dashboard artifacts while keeping all 30 recorded runs."""
    runs_dir = Path(runs_dir)
    removed = []
    targets = [
        runs_dir / "user_analyses.ndjson",
        runs_dir / "_test_output.log",
        runs_dir / "_test_status.json",
        runs_dir / "_api_test_events.ndjson",
    ]
    if live_file:
        targets.append(Path(live_file))
    if log_file:
        targets.append(Path(log_file))
    for p in targets:
        try:
            if p.exists() and p.is_file():
                p.unlink()
                removed.append(p.name)
        except Exception:
            pass
    return removed


def _host_ram_total_mb():
    "Return total host RAM in MB (macOS sysctl or Linux /proc/meminfo)."
    try:
        if sys.platform == "darwin":
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=2).strip()
            return round(int(out) / (1024 * 1024), 1)
        if os.path.exists("/proc/meminfo"):
            for line in Path("/proc/meminfo").read_text().splitlines():
                if line.startswith("MemTotal:"):
                    return round(int(line.split()[1]) / 1024.0, 1)
    except Exception:
        pass
    return None


def sample_local_compute(ollama_url=None):
    "Collect real-time local Ollama PIDs, CPU%, RAM (MB), and /api/ps GPU offload."
    import platform
    url = (ollama_url or os.environ.get("OLLAMA_URL") or "http://127.0.0.1:11434").strip().rstrip("/")
    if url and not url.startswith(("http://", "https://")):
        url = "http://" + url
    procs = []
    try:
        out = subprocess.check_output(
            ["ps", "-axo", "pid=,pcpu=,pmem=,rss=,comm="],
            text=True, stderr=subprocess.DEVNULL, timeout=2,
        )
        for line in out.splitlines():
            s = line.strip()
            if not s or "ollama" not in s.lower():
                continue
            parts = s.split(None, 4)
            if len(parts) < 5:
                continue
            try:
                pid = int(parts[0])
                pcpu = float(parts[1])
                pmem = float(parts[2])
                rss_mb = round(float(parts[3]) / 1024.0, 1)
                comm = parts[4].strip()
                if "python" in comm.lower() or "awk" in comm.lower():
                    continue
                procs.append({
                    "pid": pid, "cpu_pct": round(pcpu, 1),
                    "mem_pct": round(pmem, 1), "rss_mb": rss_mb, "comm": comm,
                })
            except ValueError:
                continue
    except Exception:
        pass

    models = []
    ollama_reachable = False
    try:
        req = urllib.request.Request(url + "/api/ps")
        with urllib.request.urlopen(req, timeout=0.8) as resp:
            data = json.loads(resp.read().decode("utf-8", errors="replace"))
            ollama_reachable = True
            for m in data.get("models") or []:
                sz = int(m.get("size") or 0)
                vram = int(m.get("size_vram") or 0)
                det = m.get("details") or {}
                models.append({
                    "name": m.get("name") or m.get("model") or "unknown",
                    "size_mb": round(sz / (1024 * 1024), 1) if sz else 0.0,
                    "vram_mb": round(vram / (1024 * 1024), 1) if vram else 0.0,
                    "gpu_pct": round(100.0 * vram / sz, 1) if sz else 0.0,
                    "params": det.get("parameter_size") or "",
                    "quant": det.get("quantization_level") or "",
                    "processor": ("Apple Metal / GPU" if sys.platform == "darwin" else "GPU") if vram > 0 else "CPU",
                })
    except Exception:
        pass

    try:
        load1 = round(os.getloadavg()[0], 2)
    except Exception:
        load1 = None

    total_cpu = round(sum(p["cpu_pct"] for p in procs), 1)
    total_rss = round(sum(p["rss_mb"] for p in procs), 1)
    vram_total = round(sum(m["vram_mb"] for m in models), 1)
    eff_mem_mb = round(max(total_rss, vram_total), 1)

    return {
        "ts": time.strftime("%H:%M:%S"),
        "arch": platform.machine(),
        "os": "macOS" if sys.platform == "darwin" else platform.system(),
        "cpu_cores": os.cpu_count() or 1,
        "load_1m": load1,
        "host_ram_mb": _host_ram_total_mb(),
        "endpoint": url,
        "ollama_reachable": ollama_reachable,
        "ollama_cpu_pct": total_cpu,
        "ollama_rss_mb": total_rss,
        "ollama_vram_mb": vram_total,
        "effective_mem_mb": eff_mem_mb,
        "procs": sorted(procs, key=lambda x: (-x["rss_mb"], x["pid"])),
        "models": models,
    }


# ---------------------------------------------------------------- serve

def serve(runs_dir, port, live_file, log_file=None, autotest="quick", ollama_url=None):
    runs_dir = Path(runs_dir)
    page = (HERE / "dashboard.html").read_text(encoding="utf-8")
    # Build the campaign state once at startup; per-request we only refresh
    # the timestamp, the live replay events, the log tail and the test status
    # (cheap file reads).
    base_state = campaign_state(runs_dir)
    test_log, test_status = _test_paths(runs_dir)
    ollama_url = ollama_url or os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    if live_file:
        base_state["live_run"] = Path(live_file).resolve().parent.name
    analysis_lock = threading.Lock()
    analysis_job = {"status": "idle", "started_at": None, "finished_at": None, "filename": None, "explain": None, "stages": [], "error": None}
    compute_lock = threading.Lock()
    compute_state = {"current": sample_local_compute(ollama_url), "history": []}

    def _compute_sampler_loop():
        while True:
            try:
                snap = sample_local_compute(ollama_url)
                with analysis_lock:
                    job_running = (analysis_job.get("status") == "running")
                snap["inferring"] = bool(job_running or snap["ollama_cpu_pct"] >= 18.0)
                pt = {
                    "ts": snap["ts"],
                    "cpu": snap["ollama_cpu_pct"],
                    "mem": snap["effective_mem_mb"],
                    "load": snap["load_1m"] or 0.0,
                    "inf": 1 if snap["inferring"] else 0,
                }
                with compute_lock:
                    compute_state["current"] = snap
                    hist = compute_state["history"]
                    hist.append(pt)
                    if len(hist) > 45:
                        del hist[:-45]
            except Exception:
                pass
            time.sleep(1.0)

    threading.Thread(target=_compute_sampler_loop, daemon=True).start()

    def start_test(mode):
        with TEST_LOCK:
            t = TEST_THREAD.get("t")
            if t is not None and t.is_alive():
                return False
            t = threading.Thread(target=run_tests,
                                 args=(mode, runs_dir, test_log, test_status), daemon=True)
            TEST_THREAD["t"] = t
            t.start()
            return True

    if autotest in ("quick", "full"):
        start_test(autotest)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, body, ctype):
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):
            if self.path == "/api/test":
                n = int(self.headers.get("Content-Length") or 0)
                try:
                    mode = json.loads(self.rfile.read(n) or b"{}").get("mode", "quick")
                except Exception:
                    mode = "quick"
                if mode not in ("quick", "full"):
                    mode = "quick"
                started = start_test(mode)
                self._send(json.dumps({"started": started, "mode": mode}).encode(),
                           "application/json")
            elif self.path == "/api/analyze":
                raw_len = int(self.headers.get("Content-Length") or 0)
                max_bytes = 15 * 1024 * 1024
                if raw_len > max_bytes:
                    self._send(json.dumps({"error": "log payload exceeds 15 MB limit"}).encode(),
                               "application/json")
                    return
                try:
                    body = json.loads(self.rfile.read(raw_len) or b"{}")
                except Exception:
                    body = {}
                text = body.get("text") or ""
                if not isinstance(text, str) or not text.strip():
                    self._send(json.dumps({"error": "empty logs"}).encode(),
                               "application/json")
                    return
                explain = body.get("explain", "rules")
                if explain not in ("rules", "mistral"):
                    explain = "rules"
                filename = body.get("filename") or None
                is_async = bool(body.get("async", False))

                def record_stage(ev):
                    with analysis_lock:
                        stages = [s for s in analysis_job["stages"] if s["stage"] != ev["stage"]]
                        stages.append(ev)
                        stages.sort(key=lambda x: x["stage"])
                        analysis_job["stages"] = stages

                def run_job():
                    try:
                        res = analyze_user_logs(
                            text, runs_dir, ollama_url, explain,
                            filename=filename, on_stage=record_stage
                        )
                        with analysis_lock:
                            analysis_job["status"] = "done"
                            analysis_job["finished_at"] = round(time.time(), 3)
                            analysis_job["last_category"] = res.get("category")
                            analysis_job["last_total_s"] = res.get("total_s")
                        return res
                    except Exception as exc:
                        with analysis_lock:
                            analysis_job["status"] = "error"
                            analysis_job["finished_at"] = round(time.time(), 3)
                            analysis_job["error"] = str(exc)
                        return {"error": str(exc)}

                with analysis_lock:
                    if is_async and analysis_job["status"] == "running":
                        self._send(json.dumps({"error": "an analysis job is already running"}).encode(),
                                   "application/json")
                        return
                    analysis_job.update({
                        "status": "running",
                        "started_at": round(time.time(), 3),
                        "finished_at": None,
                        "filename": filename or "pasted_logs",
                        "explain": explain,
                        "stages": [],
                        "error": None,
                    })

                if is_async:
                    threading.Thread(target=run_job, daemon=True).start()
                    self._send(json.dumps({"started": True, "explain": explain, "filename": filename}).encode(),
                               "application/json")
                else:
                    result = run_job()
                    self._send(json.dumps(result).encode(), "application/json")
            elif self.path == "/api/reset":
                with analysis_lock:
                    if analysis_job.get("status") == "running":
                        self._send(json.dumps({"reset": False, "error": "Wait for the running analysis to finish before resetting."}).encode(),
                                   "application/json")
                        return
                    analysis_job.clear()
                    analysis_job.update({
                        "status": "idle",
                        "started_at": None,
                        "finished_at": None,
                        "filename": None,
                        "explain": None,
                        "stages": [],
                        "error": None,
                    })
                with TEST_LOCK:
                    t = TEST_THREAD.get("t")
                    if t is not None and t.is_alive():
                        self._send(json.dumps({"reset": False, "error": "Wait for the running test suite to finish before resetting."}).encode(),
                                   "application/json")
                        return
                removed = reset_dashboard_state(runs_dir, live_file=live_file, log_file=log_file)
                self._send(json.dumps({"reset": True, "removed": removed}).encode(), "application/json")
            else:
                self.send_response(404)
                self.end_headers()

        def do_GET(self):
            if self.path in ("/", "/dashboard.html"):
                self._send(page.encode(), "text/html; charset=utf-8")
            elif self.path.startswith("/api/logs"):
                q = parse_qs(urlparse(self.path).query)
                payload = logs_payload(runs_dir, (q.get("run") or [""])[0])
                self._send(json.dumps(payload).encode(), "application/json")
            elif self.path.startswith("/api/demo_log"):
                q = parse_qs(urlparse(self.path).query)
                scenario = (q.get("scenario") or ["packet_in_flood_injection"])[0]
                try:
                    lines = max(50, min(int((q.get("lines") or ["4000"])[0]), 25000))
                except Exception:
                    lines = 4000
                text_out = sec_analyzer.generate_demo_log(scenario, scale_lines=lines)
                self._send(json.dumps({
                    "scenario": scenario,
                    "lines": len(text_out.splitlines()),
                    "bytes": len(text_out.encode("utf-8")),
                    "filename": f"{scenario}_{lines}lines.log",
                    "text": text_out,
                }).encode(), "application/json")
            elif self.path == "/reports":
                self.send_response(302)
                self.send_header("Location", "/reports/")
                self.end_headers()
            elif self.path.startswith("/reports/"):
                rel = urlparse(self.path).path[len("/reports/"):] or "index.html"
                found = None
                if re.fullmatch(r"[A-Za-z0-9_.-]+", rel):
                    for candidate_base in (HERE.parent / "reports", HERE / "reports"):
                        base = candidate_base.resolve()
                        f = (base / rel).resolve()
                        if f.parent == base and f.is_file():
                            found = f
                            break
                if found is None:
                    self.send_response(404)
                    self.send_header("Content-Type", "text/plain; charset=utf-8")
                    self.end_headers()
                    self.wfile.write(b"Report not found. Run ./group11 report from the repo root first.\n")
                else:
                    self._send(found.read_bytes(), "text/html; charset=utf-8")
            elif self.path == "/state.json":
                state = dict(base_state)
                state["generated"] = time.strftime("%Y-%m-%dT%H:%M:%S")
                if live_file and Path(live_file).exists():
                    state["live"] = [json.loads(l) for l in
                                     Path(live_file).read_text().splitlines() if l.strip()]
                else:
                    state.pop("live", None)
                if log_file and Path(log_file).exists():
                    lines = Path(log_file).read_text(errors="replace").splitlines()
                    state["log_tail"] = lines[-40:]
                else:
                    state.pop("log_tail", None)
                if test_status.exists():
                    try:
                        st = json.loads(test_status.read_text())
                        st["tail"] = (test_log.read_text(errors="replace").splitlines()[-40:]
                                      if test_log.exists() else [])
                        state["test"] = st
                    except Exception:
                        state.pop("test", None)
                else:
                    state.pop("test", None)
                ua = Path(runs_dir) / "user_analyses.ndjson"
                if ua.exists():
                    entries = []
                    for l in ua.read_text(errors="replace").splitlines()[-10:]:
                        try:
                            entries.append(json.loads(l))
                        except Exception:
                            pass
                    state["user_analyses"] = entries
                else:
                    state.pop("user_analyses", None)
                with analysis_lock:
                    state["analysis_job"] = dict(analysis_job)
                with compute_lock:
                    cur_c = dict(compute_state["current"])
                    cur_c["inferring"] = bool(state["analysis_job"].get("status") == "running" or cur_c.get("ollama_cpu_pct", 0) >= 18.0)
                    state["live_compute"] = {
                        "current": cur_c,
                        "history": list(compute_state["history"]),
                    }
                self._send(json.dumps(state).encode(), "application/json")
            else:
                self.send_response(404)
                self.end_headers()

    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    except OSError as e:
        print("ERROR: cannot listen on 127.0.0.1:%d (%s). A previous demo server "
              "may still hold the port: stop it with  pkill -f 'console.py serve'  "
              "or pick another port (--port %d)." % (port, e, port + 1),
              file=sys.stderr)
        sys.exit(1)
    print("Console dashboard: http://127.0.0.1:%d (Ctrl+C to stop)" % port)
    httpd.serve_forever()


def render(runs_dir, out_path):
    state = campaign_state(runs_dir)
    page = (HERE / "dashboard.html").read_text(encoding="utf-8")
    baked = page.replace("/*__STATE__*/", "window.STATE = " + json.dumps(state) + ";")
    Path(out_path).write_text(baked, encoding="utf-8")
    print("Wrote self-contained dashboard to %s (%d runs)" % (out_path, len(state["runs"])))


def main():
    ap = argparse.ArgumentParser(description="Live incident console")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pr = sub.add_parser("replay", help="replay one recorded run through the detector")
    pr.add_argument("run_dir")
    pr.add_argument("--speed", type=float, default=10.0, help="evidence seconds per real second")
    pr.add_argument("--explain", choices=["rules", "mistral", "none"], default="rules")
    pr.add_argument("--out", default=None)
    pr.add_argument("--ollama", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"))
    ps = sub.add_parser("serve", help="serve the dashboard")
    ps.add_argument("--runs", default="runs")
    ps.add_argument("--port", type=int, default=8000)
    ps.add_argument("--live", default=None, help="NDJSON file with replay events")
    ps.add_argument("--log", default=None, help="console log file tailed into the dashboard")
    ps.add_argument("--autotest", choices=["quick", "full", "none"], default="quick",
                    help="test mode started automatically when the server starts")
    ps.add_argument("--ollama", default=os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434"),
                    help="Ollama base URL used by POST /api/analyze with explain=mistral")
    pe = sub.add_parser("render", help="bake a self-contained dashboard.html")
    pe.add_argument("--runs", default="runs")
    pe.add_argument("--out", default="dashboard.html")
    args = ap.parse_args()
    if args.cmd == "replay":
        evs = replay(args.run_dir, args.speed, args.explain, args.out, args.ollama)
        alarms = [e for e in evs if e["alarm"]]
        print("Replayed %s: %d phases, %d alarm(s): %s" %
              (args.run_dir, len(evs), len(alarms),
               ", ".join("%s@%s" % (e["category"], e["phase"]) for e in alarms) or "none"))
        print("Events written to %s" % (args.out or (Path(args.run_dir) / "live_events.ndjson")))
    elif args.cmd == "serve":
        serve(args.runs, args.port, args.live, args.log, args.autotest, args.ollama)
    elif args.cmd == "render":
        render(args.runs, args.out)


if __name__ == "__main__":
    sys.exit(main())
