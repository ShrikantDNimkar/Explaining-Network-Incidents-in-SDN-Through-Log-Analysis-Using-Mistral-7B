# Group 11 - SDN Incident Explanation with Mistral 7B (Docker Package)

**Project:** Explaining Network Incidents in SDN Through Log Analysis Using Mistral 7B
**Team:** Eris Mustafa, Shrikant Nimkar
**Course:** Security of Software Defined Networking, Université du Luxembourg

This package runs the complete project in a consistent, reproducible Docker
environment: an emulated SDN topology (4 OVS switches in a ring, 6 hosts) under
the ONOS controller, a 30-run incident campaign (link failure, switch failure,
congestion, host disconnection, plus normal controls), and an analysis pipeline
that explains each incident three ways: a rule-based baseline and Mistral 7B on
raw and on structured evidence.

## One-time preparation

1. Requirements: a Linux machine with **Docker Engine + Compose v2** and
   about 10 GB of free disk space. Any standard Ubuntu/Debian kernel already
   ships the Open vSwitch datapath the emulation needs; no custom kernel is
   required on native Linux. 8 GB RAM is enough unless you also run the CPU
   Mistral calls on the same machine (then 16 GB is comfortable).
2. Nothing else to copy: this repository already contains the project
   scripts in `project/` and the recorded 30-run evidence in `project/runs/`,
   so `analysis` replays the recorded evidence out of the box. You only
   need `experiment` if you want to re-run the campaign yourself.
3. Ollama (the LLM server for Mistral 7B) is provisioned **automatically**:
   when a mode needs it and it is missing, the launcher installs it, sets
   `OLLAMA_HOST=0.0.0.0`, and pulls the `mistral` model. You can also do it
   explicitly first:

       ./group11 setup-ollama

4. Verify everything is ready:

       ./group11 check

## Running

Full experiment, testbed to final evaluation (campaign about 1.5 h, Mistral
stage several hours on CPU):

    ./group11 experiment

Analysis-only replay of the recorded 30-run evidence (about 6.5 h for the 60
Mistral calls on a 4-core laptop CPU; the rest is minutes):

    ./group11 analysis

Both modes are resumable: if interrupted, re-run the same command and it
continues where it stopped.

Starting from scratch: `./group11 reset` stops the dashboard server and the
compose stack and deletes every generated artifact (live replays, console
logs, test output, pasted-log analyses, caches, `runs_live/`), keeping the
recorded campaign evidence. `./group11 reset --purge-runs` also deletes the
recorded runs and generated reports, so the whole project can be rebuilt from
the beginning with `./group11 experiment` on a Linux host with OVS (the
`rubric_human_template.csv` input is always kept).

Convenience commands:

    ./group11 up | down          start/stop the testbed
    ./group11 reset [--purge-runs]  clean slate (see above)
    ./group11 shell              root shell inside the lab container
    ./group11 logs [onos|sdn-lab]  follow container logs
    ssh -p 2222 mininet@localhost  interactive lab access (mininet/mininet)

Analysis and operations add-ons (host python3 only, testbed can stay down):

    ./group11 console serve --runs project/runs --port 8000
        live dashboard at http://127.0.0.1:8000: topology, per-run phases,
        probe charts, analyst answers, grounding verdicts, telemetry
    ./group11 console replay runs/link_failure_r01 --speed 10 --explain rules
        replay one recorded run through the evidence-only detector; pair with
        `console serve --live runs/link_failure_r01/live_events.ndjson` for a
        live demo
    ./group11 console render --runs runs --out dashboard.html
        bake the whole campaign into one self-contained HTML file
    python3 project/grounding_check.py --runs project/runs
        verify every explanation against the raw evidence (quote verbatim
        matching, link-claim contradictions, wiring-map catches) and write
        runs/grounding_report.csv / .json
    ./group11 telemetry call --prompt-file prompt.txt --condition mistral_raw --run-id link_failure_r01
        one measured Ollama call: samples the ollama process via /proc on
        Linux or ps on macOS while the call runs, and appends a row to
        runs/telemetry.csv
    ./group11 telemetry summarize
        per-condition aggregates (tokens/s, wall time, peak CPU %, peak RSS)
    ./group11 sec-audit
        security audit of this package and the host; exits 1 on HIGH findings
        (usable as a pre-demo gate)

## Live demo (for the presentation)

One command runs the whole tangible demo on the recorded campaign: self-tests,
security gate, grounding report, then the dashboard on
http://127.0.0.1:8000 with a live detector replay streamed into it:

    ./group11 demo
    ./group11 demo switch_failure_r02 --speed 5 --port 8000   # options

See `DEMO.md` for the full runbook: what to click in the browser, suggested
script lines, timings and fallbacks. If `./group11` reports
"Permission denied" (zip downloads drop the executable bit), run
`chmod +x group11` once or use `bash group11 demo`.

### Live demo with a fresh incident (livedemo)

For the strongest "see it running live" effect, `livedemo` starts the real
ONOS controller, and when the host has the Open vSwitch kernel datapath
(Linux host: stock Ubuntu/Debian kernel or the custom WSL2 kernel) it injects
ONE REAL incident into the live Mininet ring and captures its evidence fresh
into `project/runs_live/` (takes about 2-3 minutes). It then replays that run
through the evidence-only detector in real time and has Mistral 7B explain
every alarm LIVE via Ollama, streamed into the dashboard:

    ./group11 livedemo                                   # link_failure, live Mistral explanations
    ./group11 livedemo --scenario switch_failure --speed 5 --port 8000
    ./group11 livedemo --no-testbed --explain mistral    # no controller: dashboard + live LLM only

While the replay runs, the dashboard shows a **Live operations** panel that
updates every second: a LIVE badge, replay KPIs (elapsed, phases replayed,
alarms, live LLM explanations, last Mistral answer latency), the five-phase
timeline lighting up as it is replayed, the ring topology with every failed
link/switch from the alarms so far drawn in red, one card per alarm with the
full Mistral 7B explanation (category, impact, likely cause, operator checks,
tokens generated and seconds taken), and a dark tail of the console output
(the `[live LLM]` lines) so the background work is visible on the projector
too. The raw event stream stays in the "Live replay events" card, and the
full output is also saved to `project/runs/<run>/livedemo_console.log`.

The dashboard also has a **Tests** panel: the quick test (unit self-tests plus
one replayed run per scenario category, checking the detected category matches
the scenario) runs automatically when the server starts, and buttons allow
re-running it or the full test (all 30 runs replayed plus re-verification of
every recorded LLM answer against the raw evidence). Progress and the summary
stream into the panel live. The **View incident logs analyzed by the LLM**
button (per run, and for the live run) shows exactly what Mistral 7B analyzed:
the `incident_record.json` prompt input, the raw log excerpts
(`karaf_window.log`, OVS dumps, probes), the recorded LLM answers with their
latency/token counts, and the grounding verdicts. Finally, the **Analyze
your own logs** panel lets anyone paste raw controller log lines, ping output
or a full `incident_record.json` (three real sample excerpts from the
campaign are one click away); the evidence-only detector classifies it
(link/switch failure, congestion, or no incident) with a rules explanation,
optionally followed by a live Mistral 7B explanation, and every analysis is
appended to `runs/user_analyses.ndjson` and shown in the panel.

Incident logs are generated by `run_experiment.py`, which captures raw
evidence per phase into `runs/<run>/raw/` (ONOS REST snapshots, OVS dumps,
the Karaf controller log window, ping/iperf probes) after injecting one
fault into the Mininet ring; `preprocess_logs.py` then distills those raw
files into `incident_record.json`, the structured record the LLM analyzes.

On macOS (Docker Desktop 29.x VM has no OVS datapath) the packet-level
injection is skipped automatically and a recorded run is replayed instead,
but the detection and the Mistral 7B explanations still run live (Ollama on
the Mac host, fast on Apple Metal). `--no-testbed` skips the controller
entirely, which is also the fallback if Docker misbehaves on demo day.

### Auto-generated incident reports (report)

One command turns the campaign into a set of self-contained, evidence-cited
HTML reports (no server needed, prints to PDF from the browser):

    ./group11 report                      # all 30 runs -> reports/
    ./group11 report link_failure_r01     # just one run

Each run page has: the evidence-only detector verdict with a severity badge
(SEV1 switch failure, SEV2 link failure / heavy congestion, SEV3 minor), the
ring topology with the fault highlighted in red, the phase timeline and probe
chart, the verbatim Karaf log evidence, every recorded explanation (baseline,
mistral_raw, mistral_structured) with runtime, token count and its grounding
scorecard (schema, verbatim quotes, contradicted claims, wiring catches), and
an operator playbook. `reports/index.html` compares the three methods over
the whole campaign (accuracy, runtime, verbatim-quote totals) and links every
run. While the dashboard server runs, the reports are also served at
`/reports/index.html` (linked in the dashboard header). Ground truth is shown
only in a clearly labelled metadata line; detection never reads it.

## What each mode does

| Mode | Steps |
|---|---|
| `experiment` | build images, start ONOS + lab, activate `openflow-base`/`openflow`/`fwd`, run the 30-run campaign (ONOS restart before every family and before every switch_failure run, per the project protocol), audit all 30 runs against acceptance criteria, regenerate the experiment matrix, preprocess evidence, rule baseline, Mistral stage (60 calls), evaluate. |
| `analysis` | start the lab container only, preprocess the recorded evidence, rule baseline, Mistral stage (60 calls), evaluate. |

## Results

All outputs land in `project/runs/`:

- `evaluation_summary.csv` - per-run metrics and per-condition averages
- `experiment_matrix.json` - ground truth of the 30 runs
- `<scenario>_r*/` - raw evidence, incident records, and the three
  explanation files per run (`baseline.json`, `mistral_raw.json`,
  `mistral_structured.json`)
- `rubric_human_template.csv` - the joint human rubric (90 rows); it is the
  one manual step and cannot be automated. After filling it, re-run
  `./group11 experiment` (or `./group11 shell` then `python3 evaluate.py`)
  to merge the human columns.

Reference results from the project report:

| Condition | Identification accuracy | Avg grounding (0-2) | Avg runtime |
|---|---|---|---|
| Baseline (rules) | 26/30 (86.7%) | 0.93 | < 1 ms |
| Mistral-raw | 25/30 (83.3%) | 0.60 | 242 s |
| Mistral-structured | 24/30 (80.0%) | 0.53 | 453 s |

## Package contents

```
README.md            this file
DEMO.md              live-demo runbook for the presentation (./group11 demo)
Dockerfile           lab image: ubuntu:20.04, Mininet 2.3.0, OVS, docker CLI, iperf, sshd:2222
entrypoint.sh        lab container entrypoint (module load, OVS start, sshd)
docker-compose.yml   ONOS (10.0.0.10) + privileged sdn-lab (10.0.0.20) on sdn-net
group11              one-command launcher (all modes)
project/             project scripts, recorded 30-run evidence and results
```

## Troubleshooting

| Symptom | Fix |
|---|---|
| `./group11`: Permission denied | the executable bit was dropped (zip download or API push); run `chmod +x group11` once, or invoke with `bash group11 ...`; if it recurs after pulls, `git config core.fileMode false` in the clone |
| `host kernel has no Open vSwitch datapath` | `sudo apt-get install -y linux-modules-extra-$(uname -r) openvswitch-switch` and re-run. |
| Port 8181 or 2222 already in use | edit the `ports:` lines in `docker-compose.yml`. |
| `Ollama is installed but still unreachable` | ensure `OLLAMA_HOST=0.0.0.0` (systemd override is at `/etc/systemd/system/ollama.service.d/override.conf`), restart Ollama, and check the firewall (`sudo ufw status`; Docker's bridge must be allowed). |
| Mistral calls very slow | normal on CPU (about 2-8 min per call); the iGPU on the reference laptop could not accelerate it either. |
| Results owned by root | the lab container runs as root; inspect with `sudo` or `sudo chown -R $USER project/runs` afterwards. |
| Running under WSL2 | stock WSL2 kernels lack Open vSwitch entirely; use a custom WSL2 kernel as documented in the project report, then run this package inside it. |
| `docker compose` reports "not a docker command" | on Debian/Kali install the `docker-compose` package (Compose v2) and register it: `sudo ln -s /usr/bin/docker-compose /usr/local/lib/docker/cli-plugins/docker-compose`. On Ubuntu the package is `docker-compose-v2`. |

## Security notes

- Ollama with `OLLAMA_HOST=0.0.0.0` listens on all interfaces and has no
  authentication: only run it on a trusted network (home/office LAN), and stop
  it when not experimenting.
- The lab container is privileged and mounts the Docker socket: that is what
  Mininet's kernel datapath and the ONOS Karaf log capture require. Run this
  package on a machine you control.
- Run `./group11 sec-audit` before a demo or a push: it lists the exact
  findings above (Docker socket mount, privileged container, published
  ports, hardcoded `onos:rocks`, Ollama on all interfaces) with fixes, and
  exits non-zero while any HIGH finding is present.