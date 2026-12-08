# Live demo runbook (Group 11, presentation day)

Project: Explaining Network Incidents in SDN Through Log Analysis Using Mistral 7B
Team: Eris Mustafa, Shrikant Nimkar - Security of SDN, Universite du Luxembourg

The demo shows the actual implementation running on the recorded 30-run
campaign. It needs only host python3 and the checked-out repository; the
Docker testbed and Ollama stay down (use `--explain mistral` only if Ollama
is running, and expect minutes per call on CPU).

## 60 seconds before going on stage

```bash
cd ~/group11-git
git checkout main && git pull                 # PR #1 is merged on main
chmod +x group11                              # once, if the exec bit was lost
cd project && python3 test_enhancements.py   # expect: Ran 26 tests ... OK
```

If `./group11` says "Permission denied", use `bash group11 ...` instead.

## The one command

```bash
./group11 demo                                # from the repo root
# or with options:
./group11 demo switch_failure_r02 --speed 5 --port 8000
```

It runs four steps, printing each one:

1. **Self-tests**: 26 unittest checks (core campaign + SDN security guardrails) against the recorded runs (wiring map,
   quote matching, detector categories, telemetry, security audit). Ends with
   `Ran 26 tests ... OK`.
2. **Security audit gate**: `security_audit.py` lists the package findings
   (Docker socket mount, privileged container, published ports, default
   `onos:rocks`, Ollama on all interfaces) with fixes. Exit 1 is expected
   while HIGH findings are present; say so out loud, it is the point of the
   gate.
3. **Grounding verifier**: checks all 90 analyst answers against the raw
   evidence and prints the per-condition summary (schema ok, log quotes
   verbatim, contradicted link claims, wiring-map catches).
4. **Dashboard + live replay**: starts the console dashboard on
   http://127.0.0.1:8000 and replays `runs/link_failure_r01` through the
   evidence-only detector at 10x speed, streaming events into the dashboard.

## What to show in the browser (http://127.0.0.1:8000)

- KPI row: 30 recorded runs, verbatim log quotes, contradicted link claims,
  wiring catches, live replay alarms (the counter ticks up during the replay).
- Topology card: the s1-s2 link and its endpoints turn red while the alarm is
  active, then back when the recovery phase is replayed.
- Run list / dropdown: pick `link_failure_r01`. Phase chips go red phase by
  phase (baseline, post_inject_10s, ... recovery) as the replay progresses.
- Probe chart: loss % and avg RTT across the run's probes.
- "Live replay events" panel (left column): each phase streams in with its
  detected category and the rule-based explanation (impact, likely cause,
  operator checks).
- Grounding tables: per-run verdicts for the selected run and the summary over
  all 90 answers.
- Resource telemetry card appears once `runs/telemetry.csv` has rows (run
  `./group11 telemetry call ...` beforehand on the demo machine if you want
  this card populated).

Suggested line for the audience: "This is the code we wrote running on the
evidence we collected: the detector reads only the raw ONOS/OVS/probe data,
never the ground truth, and the verifier checks every LLM quote against the
actual Karaf log lines."

## Timings

- Steps 1-3 take under a minute.
- Step 4 replay of link_failure_r01 at speed 10 takes about 10-15 seconds of
  wall clock; the dashboard polls every 1.5 s, so alarms appear within a
  couple of seconds of each replayed phase.
- Total demo: about 3-5 minutes including talking.

## Variant: livedemo (real controller + live LLM explanations)

If you want the audience to see a fresh incident, not a replay:

    ./group11 livedemo                       # default: link_failure, live Mistral 7B explanations

What happens: the real ONOS controller starts (GUI http://localhost:8181);
on a Linux host with the OVS datapath (your WSL2 machine) it then injects one
REAL link failure into the live Mininet ring and captures fresh evidence into
project/runs_live/ (~2-3 min); the detector then replays the run in real time
and Mistral 7B (Ollama on the host) explains every alarm LIVE, printed in the
terminal and streamed into the dashboard at http://127.0.0.1:8000.

On the Mac (Docker Desktop 29.x VM has no OVS datapath) the injection is
skipped with a NOTE and a recorded run is replayed instead, but the live
detection and the live Mistral explanations still run. If Docker misbehaves
on demo day: `./group11 livedemo --no-testbed --explain mistral` (dashboard
+ live LLM only, no containers). Ctrl+C stops the server.

While it runs, open http://127.0.0.1:8000 and watch the **Live operations**
panel at the top: it refreshes every second and shows the phase timeline
lighting up, the ring topology with the failed link in red, one card per
alarm with the Mistral 7B explanation and its latency, live KPIs, and a
tail of the console output (the `[live LLM]` lines) for the projector.

Two more panels for Q&A: the **Tests** panel (the quick test, one run per
scenario category, starts automatically; the full test button replays all
30 runs and re-verifies every LLM answer) and, per run, **View incident logs
analyzed by the LLM**, which shows the exact `incident_record.json` sent to
Mistral 7B, the raw controller/OVS log excerpts, the recorded LLM answers
with latency, and the grounding verdicts. There is also an **Analyze your
own logs** panel: paste any controller log lines or ping output (three real
sample excerpts are one click away) and the detector classifies it live,
optionally with a Mistral 7B explanation. To show where incident logs come
from: `run_experiment.py` captures the raw evidence per phase (REST
snapshots, OVS dumps, Karaf log window, probes) and `preprocess_logs.py`
distills it into `incident_record.json`, the record the LLM analyzes.

Master-level extra to show if the professor asks for a deliverable: run
`./group11 report` (host python3 only, testbed stays down). It writes
`reports/index.html` plus one self-contained HTML report per run (verdict +
severity, topology with the fault in red, verbatim log evidence, all LLM
explanations with grounding scorecards, operator playbook; prints to PDF).
While the dashboard server runs, the same pages are at
`http://127.0.0.1:8000/reports/index.html`, linked in the dashboard header.

## Fallbacks

| Situation | Fix |
|---|---|
| `./group11`: Permission denied | `chmod +x group11` once, or `bash group11 demo`; if it recurs after every pull, `git config core.fileMode false` in the clone |
| Port 8000 busy | `./group11 demo --port 8001` (the launcher first stops its own leftover dashboard server on that port; for anything else: `pkill -f "console.py serve"`) |
| Want a different scenario live | `./group11 demo congestion_r02 --speed 5` (any run under `project/runs/`) |
| Want Mistral explanations live | Ollama running with the model pulled, then `./group11 demo --explain mistral`; on CPU each explanation takes minutes, so keep `--explain rules` (default) on stage |
| Projector machine has no repo | `git clone` the repo, `git checkout main`, then the 60-second prep above |
| Dashboard shows no live events | make sure you started via `./group11 demo` (it passes `--live`); manual variant: `./group11 console serve --runs runs --live runs/link_failure_r01/live_events.ndjson --port 8000` in one terminal, `./group11 console replay runs/link_failure_r01 --speed 10 --explain rules` in another |

## After the demo

```bash
pkill -f "console.py serve"                  # stop the dashboard (if not Ctrl+C'd)
rm -f project/runs/link_failure_r01/live_events.ndjson   # remove the demo artifact
```

Everything the demo reads is committed in the repository (`project/runs/`),
so the demo is reproducible on any machine with python3.
