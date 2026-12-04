#!/usr/bin/env python3
"""Auto-generated incident reports (Group 11 enhancement).

Turns every recorded run into one self-contained, evidence-cited HTML report
(no server, no JS dependencies, prints to PDF from the browser), plus a
campaign index page comparing the three explanation methods.

Per run the report contains: detector verdict with severity, ring topology
with the fault highlighted, phase timeline, probe chart, the verbatim Karaf
evidence, every recorded LLM explanation with its latency/token counts and
grounding scorecard (schema, verbatim quotes, contradicted claims, wiring
catches), and an operator playbook. Detection is evidence-only, exactly like
the campaign analysts; ground truth is shown only in a clearly labelled
metadata line.

Usage (from project/ or via the launcher):
  python3 report.py                 # all runs -> reports/
  python3 report.py link_failure_r01 switch_failure_r02 --out reports/
  ./group11 report                  # same, from the repo root
"""
import argparse
import csv
import html
import json
import re
import time
from pathlib import Path

import console
from console import PHASES, detect_change, state_of, rules_explain, _num
from grounding_check import Facts, load_json, parse_answer

HERE = Path(__file__).resolve().parent
RUNS = HERE / "runs"
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

CATEGORY_ORDER = {"switch_failure": 4, "link_failure": 3, "congestion": 2,
                  "host_disconnection": 1, "none": 0}

CSS = """
:root{--bg:#FBFBF8;--surface:#F5F4EF;--text:#171722;--muted:#6F6F84;--hair:#DCDCE8;
--accent:#0F766E;--bad:#B3261E;--warn:#8A6D00}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 Inter,system-ui,sans-serif}
.mono{font-family:"Source Code Pro",ui-monospace,monospace}
header{padding:26px 34px 16px;border-bottom:1px solid var(--hair)}
header .eyebrow{font:11px "Source Code Pro",monospace;color:var(--muted);letter-spacing:.08em}
header h1{margin:4px 0 2px;font-size:26px;letter-spacing:-.02em}
header .sub{color:var(--muted);font-size:13px}
main{padding:18px 34px 44px;max-width:1080px}
.card{background:#fff;border:1px solid var(--hair);border-radius:12px;padding:16px 18px;margin:16px 0}
.card h2{margin:0 0 10px;font-size:13px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted)}
.badge{display:inline-block;padding:3px 12px;border-radius:99px;font:700 12px "Source Code Pro",monospace;margin:2px 6px 2px 0}
.badge.bad{background:#FDECEA;color:var(--bad);border:1px solid #F5C6C2}
.badge.ok{background:#E6F4F2;color:var(--accent);border:1px solid #BFE3DF}
.badge.warn{background:#FBF3D9;color:var(--warn);border:1px solid #EAD9A0}
.chip{display:inline-block;padding:2px 8px;border-radius:99px;font:11px "Source Code Pro",monospace;
border:1px solid var(--hair);background:var(--surface);margin:2px 4px 2px 0}
.chip.alarm{background:#FDECEA;border-color:#F5C6C2;color:var(--bad);font-weight:700}
.chip.ok{color:var(--accent)}
table{border-collapse:collapse;width:100%;font:12.5px "Source Code Pro",monospace}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--hair);vertical-align:top}
th{color:var(--muted);font-weight:600}
.flag{color:var(--bad);font-weight:700}.ok{color:var(--accent)}
pre{font:11.5px "Source Code Pro",monospace;background:var(--surface);border:1px solid var(--hair);
border-radius:8px;padding:10px 12px;max-height:300px;overflow:auto;white-space:pre-wrap;word-break:break-all}
.legend{font:11px "Source Code Pro",monospace;color:var(--muted);margin-top:6px}
ol.playbook li{margin:4px 0}
footer{color:var(--muted);font:11px "Source Code Pro",monospace;padding:14px 34px;border-top:1px solid var(--hair)}
a{color:var(--accent)}
@media print{body{background:#fff} .card{break-inside:avoid}}
"""


def esc(s):
    return html.escape("" if s is None else str(s))


def safe_json(path):
    """load_json that tolerates empty or corrupt files (recorded evidence has
    at least one 0-byte incident_record.json)."""
    try:
        return load_json(path)
    except Exception:
        return {}


def severity(category, changes=None):
    changes = changes or {}
    if category == "switch_failure":
        return "SEV1", "critical"
    if category == "link_failure":
        return "SEV2", "major"
    if category == "congestion":
        loss = changes.get("loss_pct") or 0
        return ("SEV2", "major") if loss >= 50 else ("SEV3", "minor")
    if category == "host_disconnection":
        return "SEV3", "minor"
    return "none", "informational"


def run_context(run_dir):
    """Everything the report needs for one run, from recorded evidence only."""
    run_dir = Path(run_dir)
    facts = Facts(run_dir)
    base_state = state_of(run_dir, "baseline")
    phases = []
    for ph in PHASES:
        p = run_dir / "raw" / ("rest_%s.json" % ph)
        if not p.exists():
            continue
        raw = safe_json(p)
        st = raw.get("state")
        if st is None:
            continue
        ch = detect_change(facts, st, base_state)
        phases.append({"phase": ph, "category": ch["category"], "changes": ch,
                       "captured_at": raw.get("captured_at", "")})
    alarms = [p for p in phases if p["category"] != "none"]
    detected = max((p["category"] for p in alarms), key=lambda c: CATEGORY_ORDER[c], default="none")
    det_changes = next((p["changes"] for p in alarms if p["category"] == detected), {})
    gt = safe_json(run_dir / "ground_truth.json")
    record = safe_json(run_dir / "incident_record.json")
    probes = safe_json(run_dir / "raw" / "probes.json") or []
    explanations = []
    expl_dir = run_dir / "explanations"
    if expl_dir.is_dir():
        for f in sorted(expl_dir.glob("*.json")):
            meta, answer, text = parse_answer(f)
            explanations.append({"file": f.name, "meta": meta, "answer": answer, "text": text})
    grounding = []
    gcsv = RUNS / "grounding_report.csv"
    if gcsv.exists():
        with open(gcsv, newline="", encoding="utf-8") as fh:
            grounding = [r for r in csv.DictReader(fh) if r.get("run_id") == run_dir.name]
    evaluation = []
    ecsv = RUNS / "evaluation_summary.csv"
    if ecsv.exists():
        with open(ecsv, newline="", encoding="utf-8") as fh:
            evaluation = [r for r in csv.DictReader(fh) if r.get("run_id") == run_dir.name]
    return {"run_dir": run_dir, "run_id": run_dir.name, "facts": facts, "phases": phases,
            "detected": detected, "det_changes": det_changes, "gt": gt, "record": record,
            "probes": probes, "explanations": explanations,
            "grounding": grounding, "evaluation": evaluation}


def topo_svg(facts, bad_links, bad_devs):
    sw = facts.switches
    cx, cy, r = 170, 120, 78
    pos = {}
    for i, name in enumerate(sw):
        a = -3.141592653589793 / 2 + i * 2 * 3.141592653589793 / len(sw)
        pos[name] = (cx + r * __import__("math").cos(a), cy + r * __import__("math").sin(a))
    out = []
    for l in sorted(facts.links_baseline):
        a, b = l
        pa, pb = pos[a], pos[b]
        bad = "-".join(l) in bad_links
        out.append('<line x1="%.1f" y1="%.1f" x2="%.1f" y2="%.1f" stroke="%s" stroke-width="%d"/>' %
                   (pa[0], pa[1], pb[0], pb[1], "#B3261E" if bad else "#ABAAA1", 4 if bad else 2))
    for name in sw:
        p = pos[name]
        bad = name in bad_devs
        out.append('<circle cx="%.1f" cy="%.1f" r="17" fill="%s"/>' % (p[0], p[1], "#B3261E" if bad else "#0F766E"))
        out.append('<text x="%.1f" y="%.1f" fill="#fff" font-size="11" text-anchor="middle">%s</text>' % (p[0], p[1] + 4, name))
    out.append('<text x="%d" y="%d" font-size="10" fill="#6F6F84" text-anchor="middle">%d hosts</text>' % (cx, cy + 4, len(facts.hosts_baseline)))
    return '<svg viewBox="0 0 340 240" width="320">' + "".join(out) + "</svg>"


def probe_svg(probes):
    if not probes:
        return ""
    W, H, pad = 560, 150, 8
    loss = [_num(p.get("loss_pct")) for p in probes]
    rtt = [_num(p.get("avg_rtt_ms")) for p in probes]
    max_loss = max([1.0] + loss)
    max_rtt = max([1.0] + rtt)

    def pts(vals, mx, y0, h, color):
        step = (W - 2 * pad) / max(1, len(vals) - 1)
        d = "".join(("M" if i == 0 else "L") + "%.1f,%.1f" % (pad + i * step, y0 - h * (v / mx)) for i, v in enumerate(vals))
        return '<path d="%s" fill="none" stroke="%s" stroke-width="2"/>' % (d, color)

    return ('<svg viewBox="0 0 %d %d" width="100%%">' % (W, H) + pts(loss, max_loss, 60, 48, "#B3261E") +
            pts(rtt, max_rtt, 140, 60, "#0F766E") +
            '<text x="%d" y="14" font-size="10" fill="#B3261E">loss %% (max %.1f)</text>' % (pad, max_loss) +
            '<text x="%d" y="94" font-size="10" fill="#0F766E">avg rtt ms (max %.1f)</text>' % (pad, max_rtt) + "</svg>")


def answer_fields(answer):
    if not isinstance(answer, dict):
        return None
    cat = answer.get("incident_category") or answer.get("category")
    imp = answer.get("network_impact")
    if isinstance(imp, dict):
        parts = []
        for k in ("devices_affected", "link_down", "host_ips_affected"):
            if imp.get(k):
                parts.append("%s: %s" % (k.replace("_", " "), ", ".join(map(str, imp[k]))))
        imp = "; ".join(parts) if parts else json.dumps(imp)
    checks = answer.get("operator_checks") or []
    return {"category": cat, "impact": imp, "cause": answer.get("likely_cause"),
            "checks": checks if isinstance(checks, list) else [str(checks)]}


def explanation_card(ex, ground_row, eval_row):
    meta = ex["meta"]
    cond = meta.get("condition", ex["file"])
    ans = answer_fields(ex["answer"])
    ms = meta.get("elapsed_ms")
    runtime = ("%.1f s" % (ms / 1000.0)) if ms is not None else "n/a"
    tok = meta.get("eval_count_tokens")
    er = eval_row or {}
    correct = er.get("identification_correct")
    corr_badge = ('<span class="badge %s">%s</span>' % ("ok" if correct == "1" else "bad",
                   "category correct" if correct == "1" else "category wrong")) if correct not in ("", None) else ""
    gr = ground_row or {}
    schema = gr.get("schema_ok")
    schema_badge = ('<span class="badge %s">schema %s</span>' % ("ok" if schema == "1" else "bad", "ok" if schema == "1" else "FAIL")) if schema not in ("", None) else ""
    verbatim = "%s/%s quotes verbatim" % (gr.get("events_exact", "?"), gr.get("events_quote", "?"))
    contra = gr.get("links_contradicted") or ""
    wiring = gr.get("wiring_contradictions") or ""
    h = ['<div class="card"><h2>Explanation: %s</h2>' % esc(cond),
         '<div>%s %s <span class="chip">runtime %s</span>%s <span class="chip">%s</span> <span class="chip">%s</span></div>' %
         (corr_badge, schema_badge, esc(runtime),
          (' <span class="chip">%s tokens</span>' % tok) if tok else "", esc(verbatim),
          ('<span class="chip alarm">contradicted: %s</span>' % esc(contra)) if contra else '<span class="chip ok">no contradicted link claims</span>'),
         ('<div class="legend">wiring catches: %s</div>' % esc(wiring)) if wiring else ""]
    if ans:
        h.append('<table><tr><th>category</th><td>%s</td></tr>' % esc(ans["category"]))
        if ans["impact"]:
            h.append('<tr><th>network impact</th><td>%s</td></tr>' % esc(ans["impact"]))
        if ans["cause"]:
            h.append('<tr><th>likely cause</th><td>%s</td></tr>' % esc(ans["cause"]))
        h.append("</table>")
        if ans["checks"]:
            h.append('<div class="legend">operator checks in the answer:</div><ol class="playbook">')
            h.extend("<li>%s</li>" % esc(c) for c in ans["checks"])
            h.append("</ol>")
    else:
        h.append('<pre>%s</pre>' % esc(ex["text"][:1500]))
    h.append("</div>")
    return "".join(h)


def build_run_page(ctx):
    det = ctx["detected"]
    sev, sev_label = severity(det, ctx["det_changes"])
    alarm_phases = [p["phase"] for p in ctx["phases"] if p["category"] != "none"]
    bad_links, bad_devs = set(), set()
    for p in ctx["phases"]:
        bad_links |= set(p["changes"]["absent_links"])
        bad_devs |= set(p["changes"]["unavailable_devices"])
    gt = ctx["gt"]
    record = ctx["record"]
    full_changes = {"category": det, "absent_links": [], "unavailable_devices": [],
                    "missing_hosts": 0, **ctx["det_changes"]}
    karaf_events = [ANSI_RE.sub("", e.get("message", "")) for e in record.get("karaf_events", [])]
    phases_html = "".join(
        '<span class="chip %s">%s: %s</span>' % ("alarm" if p["category"] != "none" else "ok", p["phase"], p["category"])
        for p in ctx["phases"])
    summary = ("Evidence-only detector observed <b>%s</b> at phase(s) %s. %s" %
               (esc(det), esc(", ".join(alarm_phases) or "none"),
                esc(rules_explain(full_changes)["network_impact"])))
    expl_cards = []
    for ex in ctx["explanations"]:
        cond = ex["meta"].get("condition", ex["file"])
        g = next((r for r in ctx["grounding"] if r.get("condition") == cond), None)
        e = next((r for r in ctx["evaluation"] if r.get("condition") == cond), None)
        expl_cards.append(explanation_card(ex, g, e))
    playbook = None
    for ex in ctx["explanations"]:
        if ex["meta"].get("condition") == "mistral_structured":
            a = answer_fields(ex["answer"])
            if a and a["checks"]:
                playbook = a["checks"]
    if not playbook:
        playbook = rules_explain(full_changes)["operator_checks"]
    page = ["""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Incident report %s</title><style>%s</style></head><body>
<header><div class="eyebrow">GROUP 11 · SECURITY OF SDN · AUTO-GENERATED INCIDENT REPORT</div>
<h1>Incident report: %s</h1>
<div class="sub">run <span class="mono">%s</span> · scenario <b>%s</b> (ground truth, not used by the detector) · injected: %s · generated %s</div>
</header><main>""" % (esc(ctx["run_id"]), CSS, esc(ctx["run_id"]), esc(ctx["run_id"]),
                      esc(gt.get("scenario", "?")), esc(gt.get("injected_action", "none")),
                      time.strftime("%Y-%m-%d %H:%M:%S"))]
    page.append('<div class="card"><h2>Verdict</h2><div>'
                '<span class="badge %s">detected: %s</span><span class="badge warn">%s (%s)</span>%s</div>'
                '<div style="margin-top:8px">%s</div></div>' %
                ("bad" if det != "none" else "ok", esc(det), esc(sev), esc(sev_label),
                 '<span class="badge ok">no alarm</span>' if det == "none" else "", summary))
    page.append('<div class="card"><h2>Topology at incident (from ONOS evidence)</h2>%s'
                '<div class="legend">red = absent link / unavailable switch in the alarm phases; grey = healthy ring</div></div>' %
                topo_svg(ctx["facts"], bad_links, bad_devs))
    page.append('<div class="card"><h2>Phase timeline</h2><div>%s</div>%s'
                '<div class="legend">loss %% (red) and avg RTT ms (teal) over the run probes</div></div>' %
                (phases_html, probe_svg(ctx["probes"])))
    if karaf_events:
        page.append('<div class="card"><h2>Verbatim controller evidence (Karaf log lines)</h2><pre>%s</pre></div>' %
                    esc("\n".join(karaf_events[:40])))
    page.extend(expl_cards)
    page.append('<div class="card"><h2>Operator playbook</h2><ol class="playbook">%s</ol>'
                '<div class="legend">severity %s: %s</div></div>' %
                ("".join("<li>%s</li>" % esc(c) for c in playbook), esc(sev),
                 "restore redundancy and verify failover" if det in ("link_failure", "switch_failure") else
                 "check impairment on the path (netem/qdisc, iperf)" if det == "congestion" else
                 "re-attach the host port and re-ping" if det == "host_disconnection" else "no action"))
    page.append('</main><footer>Generated by ./group11 report · Group 11 · Shrikant Nimkar and Eris Mustafa · '
                'evidence-only detection (no ground truth in the detector) · <a href="index.html">campaign index</a></footer>'
                '</body></html>')
    return "".join(page)


def build_index(ctxs):
    rows = []
    for ctx in ctxs:
        det = ctx["detected"]
        sev, _ = severity(det, ctx["det_changes"])
        ev = {r.get("condition"): r for r in ctx["evaluation"]}
        gr = {r.get("condition"): r for r in ctx["grounding"]}

        def cell(cond):
            e, g = ev.get(cond, {}), gr.get(cond, {})
            correct = e.get("identification_correct", "")
            ms = e.get("runtime_ms", "")
            rt = ("%.1fs" % (float(ms) / 1000.0)) if ms not in ("", None) else "n/a"
            verb = "%s/%s" % (g.get("events_exact", "?"), g.get("events_quote", "?"))
            contra = g.get("links_contradicted") or ""
            return correct, rt, verb, contra

        raw = cell("mistral_raw")
        st = cell("mistral_structured")
        rows.append((ctx, det, sev, raw, st))
    head = """<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>Group 11 campaign reports</title>
<style>%s</style></head><body>
<header><div class="eyebrow">GROUP 11 · SECURITY OF SDN · CAMPAIGN INDEX</div>
<h1>Incident reports, 30-run campaign</h1>
<div class="sub">one evidence-cited report per run · generated %s · click a run to open its report</div></header><main>
<div class="card"><h2>Campaign summary</h2><table>
<tr><th>metric</th><th>baseline (rules)</th><th>mistral_raw</th><th>mistral_structured</th></tr>""" % (CSS, time.strftime("%Y-%m-%d %H:%M:%S"))
    evals = []
    ecsv = RUNS / "evaluation_summary.csv"
    if ecsv.exists():
        with open(ecsv, newline="", encoding="utf-8") as fh:
            evals = list(csv.DictReader(fh))
    sums = {}
    for r in evals:
        c = sums.setdefault(r.get("condition", "?"), {"n": 0, "ok": 0, "ms": []})
        c["n"] += 1
        c["ok"] += 1 if r.get("identification_correct") == "1" else 0
        if r.get("runtime_ms") not in ("", None):
            c["ms"].append(float(r["runtime_ms"]))
    line = []
    for cond in ("baseline", "mistral_raw", "mistral_structured"):
        c = sums.get(cond)
        if not c:
            line.append("<td>n/a</td>")
            continue
        acc = 100.0 * c["ok"] / c["n"]
        avg = (sum(c["ms"]) / len(c["ms"]) / 1000.0) if c["ms"] else 0.0
        line.append("<td>%d/%d correct (%.0f%%) · avg %.1f s</td>" % (c["ok"], c["n"], acc, avg))
    head += ("<tr><td>identification accuracy / avg runtime</td>%s</tr>" % "".join(line))
    gq = ge = 0
    gcsv = RUNS / "grounding_report.csv"
    if gcsv.exists():
        with open(gcsv, newline="", encoding="utf-8") as fh:
            for r in csv.DictReader(fh):
                gq += int(r.get("events_quote") or 0)
                ge += int(r.get("events_exact") or 0)
    head += ('<tr><td>log quotes verbatim in evidence (all answers)</td><td colspan="3">%d/%d (%.1f%%)</td></tr>' %
             (ge, gq, 100.0 * ge / gq if gq else 0.0))
    head += "</table></div>"
    head += ('<div class="card"><h2>Per-run verdicts</h2><table><tr><th>run</th><th>scenario (gt)</th>'
             '<th>detected (evidence-only)</th><th>severity</th><th>raw correct</th><th>raw verbatim</th>'
             '<th>raw time</th><th>struct correct</th><th>struct verbatim</th><th>struct time</th><th>contradicted</th></tr>')
    for ctx, det, sev, raw, st in rows:
        contra = raw[3] or st[3]
        head += ('<tr><td><a href="%s.html">%s</a></td><td>%s</td><td class="%s">%s</td><td>%s</td>'
                 '<td class="%s">%s</td><td>%s</td><td>%s</td><td class="%s">%s</td><td>%s</td><td>%s</td>'
                 '<td class="%s">%s</td></tr>' % (
                     esc(ctx["run_id"]), esc(ctx["run_id"]), esc(ctx["gt"].get("scenario", "?")),
                     "flag" if det not in ("none", ctx["gt"].get("scenario")) else "ok", esc(det), esc(sev),
                     "ok" if raw[0] == "1" else "flag", raw[0] or "n/a", raw[2], raw[1],
                     "ok" if st[0] == "1" else "flag", st[0] or "n/a", st[2], st[1],
                     "flag" if contra else "ok", esc(contra or "none")))
    head += ("</table></div></main><footer>Generated by ./group11 report · Group 11 · Shrikant Nimkar and Eris Mustafa · "
             "evidence-only detection</footer></body></html>")
    return head


def build_all(runs_dir=RUNS, out_dir=None, runs=None):
    runs_dir = Path(runs_dir)
    out_dir = Path(out_dir) if out_dir else runs_dir.parent / "reports"
    out_dir.mkdir(parents=True, exist_ok=True)
    if runs is None:
        runs = sorted(d for d in runs_dir.iterdir()
                      if (d / "raw").is_dir() and (d / "ground_truth.json").exists())
    else:
        runs = [Path(r) if "/" in str(r) else runs_dir / str(r) for r in runs]
    ctxs = [run_context(r) for r in runs]
    for ctx in ctxs:
        (out_dir / ("%s.html" % ctx["run_id"])).write_text(build_run_page(ctx), encoding="utf-8")
    (out_dir / "index.html").write_text(build_index(ctxs), encoding="utf-8")
    return len(ctxs), out_dir


def main():
    ap = argparse.ArgumentParser(description="Auto-generated incident reports")
    ap.add_argument("runs", nargs="*", help="run ids (default: all recorded runs)")
    ap.add_argument("--runs-dir", default=str(RUNS))
    ap.add_argument("--out", default=None, help="output directory (default: reports/)")
    args = ap.parse_args()
    n, out = build_all(Path(args.runs_dir), Path(args.out) if args.out else None,
                       args.runs or None)
    print("Wrote %d run report(s) + index.html to %s" % (n, out))
    print("Open %s in a browser (prints to PDF) or serve it from the dashboard at /reports/index.html" %
          (out / "index.html"))


if __name__ == "__main__":
    main()
