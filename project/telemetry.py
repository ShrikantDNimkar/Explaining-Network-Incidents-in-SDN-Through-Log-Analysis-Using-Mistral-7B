#!/usr/bin/env python3
"""Resource telemetry for Mistral 7B calls (Group 11 enhancement).

Standard library only. Two subcommands:

  call      Make ONE measured /api/generate call against a local Ollama
            server. While the call runs, the ollama server process is
            sampled through /proc on Linux or `ps` on macOS (CPU % and
            RSS MB), and the response's own timing counters are recorded.
            One row is appended to the CSV telemetry log (default:
            runs/telemetry.csv).

  summarize Read the CSV telemetry log and print per-condition aggregates
            (tokens/s, wall time, peak CPU %, peak RSS) as a table, and
            write runs/telemetry_summary.json next to it.

The sampler never needs root: /proc/<pid>/stat and /proc/<pid>/status are
world-readable for processes owned by the same user (Ollama normally runs
as the invoking user). On macOS there is no /proc, so the sampler falls
back to `ps -o rss=,time=` and `ps -axo pid=,comm=` instead.

Example (WSL2 or macOS, Ollama running):

  python3 telemetry.py call --model mistral --prompt "Explain this incident: ..." \
      --condition mistral_raw --run link_failure_r01
  python3 telemetry.py summarize --runs runs
"""
import argparse
import csv
import json
import os
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

CLK_TCK = os.sysconf("SC_CLK_TCK") if hasattr(os, "sysconf") else 100
PAGE_KB = os.sysconf("SC_PAGE_SIZE") // 1024 if hasattr(os, "sysconf") else 4

CSV_FIELDS = [
    "ts", "condition", "run_id", "model", "prompt_chars",
    "prompt_eval_count", "eval_count", "tokens_per_s",
    "load_s", "prompt_eval_s", "eval_s", "total_s",
    "cpu_pct_avg", "cpu_pct_max", "rss_mb_avg", "rss_mb_max", "samples",
]


def find_ollama_pids():
    """PIDs of running ollama server processes (best effort, same user)."""
    pids = []
    try:
        for entry in os.listdir("/proc"):
            if not entry.isdigit():
                continue
            try:
                with open("/proc/%s/comm" % entry, "r") as fh:
                    if "ollama" in fh.read():
                        pids.append(int(entry))
            except OSError:
                continue
        return pids
    except OSError:
        pass
    # macOS/BSD fallback: no /proc, enumerate processes via ps
    try:
        out = subprocess.check_output(["ps", "-axo", "pid=,comm="],
                                      text=True, stderr=subprocess.DEVNULL)
        for line in out.splitlines():
            line = line.strip()
            if not line:
                continue
            pid_s, _, comm = line.partition(" ")
            if "ollama" in comm.lower():
                try:
                    pids.append(int(pid_s))
                except ValueError:
                    continue
    except OSError:
        pass
    return pids


def _parse_ps_time(t):
    """Parse ps cumulative CPU time: 'M:SS.ss', 'H:MM:SS.ss', 'D-HH:MM:SS'."""
    try:
        days = 0
        if "-" in t:
            d, t = t.split("-", 1)
            days = int(d)
        segs = t.split(":")
        if len(segs) < 2:
            return None
        total = days * 86400 + float(segs[-1])
        mult = 60
        for seg in reversed(segs[:-1]):
            total += int(seg) * mult
            mult *= 60
        return total
    except ValueError:
        return None


def _ps_proc(pid):
    """macOS/BSD fallback: (cpu_seconds_total, rss_mb) via ps, or None."""
    try:
        out = subprocess.check_output(
            ["ps", "-o", "rss=", "-o", "time=", "-p", str(pid)],
            text=True, stderr=subprocess.DEVNULL).strip()
    except (OSError, subprocess.CalledProcessError):
        return None
    parts = out.split()
    if len(parts) != 2:
        return None
    try:
        rss_kb = float(parts[0])
    except ValueError:
        return None
    cpu_s = _parse_ps_time(parts[1])
    if cpu_s is None:
        return None
    return cpu_s, rss_kb / 1024.0


def read_proc(pid):
    """Return (cpu_seconds_total, rss_mb) for a pid, or None.

    Linux reads /proc/<pid>/stat + /proc/<pid>/status; macOS/BSD (no /proc)
    falls back to ps.
    """
    try:
        with open("/proc/%d/stat" % pid, "r") as fh:
            parts = fh.read().rsplit(")", 1)[1].split()
        utime, stime = int(parts[11]), int(parts[12])
        cpu_s = (utime + stime) / CLK_TCK
        with open("/proc/%d/status" % pid, "r") as fh:
            rss_kb = 0
            for line in fh:
                if line.startswith("VmRSS:"):
                    rss_kb = int(line.split()[1])
                    break
        return cpu_s, rss_kb / 1024.0
    except (OSError, IndexError, ValueError):
        return _ps_proc(pid)


def sample_loop(pids, stop, interval=0.5):
    """Sample the given pids until stop.is_set(). Returns aggregate stats."""
    prev = {}
    for p in pids:
        r = read_proc(p)
        if r:
            prev[p] = (time.monotonic(), r[0], r[1])
    samples = 0
    cpu_pcts, rss_mbs = [], []
    while not stop.is_set():
        time.sleep(interval)
        now = time.monotonic()
        for p in pids:
            r = read_proc(p)
            if not r:
                continue
            cpu_s, rss_mb = r
            if p in prev:
                dt = now - prev[p][0]
                dcpu = cpu_s - prev[p][1]
                if dt > 0:
                    cpu_pcts.append(100.0 * dcpu / dt)
            rss_mbs.append(rss_mb)
            prev[p] = (now, cpu_s, rss_mb)
        if prev:
            samples += 1
    return {
        "samples": samples,
        "cpu_pct_avg": round(sum(cpu_pcts) / len(cpu_pcts), 1) if cpu_pcts else None,
        "cpu_pct_max": round(max(cpu_pcts), 1) if cpu_pcts else None,
        "rss_mb_avg": round(sum(rss_mbs) / len(rss_mbs), 1) if rss_mbs else None,
        "rss_mb_max": round(max(rss_mbs), 1) if rss_mbs else None,
    }


def generate(ollama_url, model, prompt, num_ctx=8192, timeout_s=1800):
    """One /api/generate call. Returns the parsed response dict."""
    body = json.dumps({
        "model": model, "prompt": prompt, "stream": False, "format": "json",
        "options": {"temperature": 0, "num_ctx": num_ctx},
    }).encode()
    req = urllib.request.Request(
        ollama_url.rstrip("/") + "/api/generate", data=body,
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout_s) as resp:
        return json.loads(resp.read().decode())


def append_row(csv_path, row):
    csv_path = Path(csv_path)
    exists = csv_path.exists()
    with open(csv_path, "a", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=CSV_FIELDS)
        if not exists:
            w.writeheader()
        w.writerow({k: row.get(k, "") for k in CSV_FIELDS})


def cmd_call(args):
    import threading
    runs_dir = Path(args.runs)
    csv_path = runs_dir / "telemetry.csv"
    runs_dir.mkdir(parents=True, exist_ok=True)
    prompt = Path(args.prompt_file).read_text(encoding="utf-8") if args.prompt_file \
        else args.prompt
    pids = find_ollama_pids()
    if not pids:
        print("NOTE: no running ollama process found; CPU/RSS columns will be empty.",
              file=sys.stderr)
    stop = threading.Event()
    result = {}

    def sampler():
        nonlocal result
        result = sample_loop(pids, stop)

    t = threading.Thread(target=sampler, daemon=True)
    t.start()
    t0 = time.monotonic()
    out = generate(args.ollama, args.model, prompt)
    wall = time.monotonic() - t0
    stop.set()
    t.join(timeout=5)

    eval_count = out.get("eval_count") or 0
    total_ns = out.get("total_duration") or 0
    load_ns = out.get("load_duration") or 0
    peval_ns = out.get("prompt_eval_duration") or 0
    eval_ns = out.get("eval_duration") or 0
    row = {
        "ts": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "condition": args.condition, "run_id": args.run_id, "model": args.model,
        "prompt_chars": len(prompt),
        "prompt_eval_count": out.get("prompt_eval_count", ""),
        "eval_count": eval_count,
        "tokens_per_s": round(eval_count / (eval_ns / 1e9), 2) if eval_ns else "",
        "load_s": round(load_ns / 1e9, 2),
        "prompt_eval_s": round(peval_ns / 1e9, 2),
        "eval_s": round(eval_ns / 1e9, 2),
        "total_s": round(total_ns / 1e9, 2),
        "cpu_pct_avg": result.get("cpu_pct_avg", ""),
        "cpu_pct_max": result.get("cpu_pct_max", ""),
        "rss_mb_avg": result.get("rss_mb_avg", ""),
        "rss_mb_max": result.get("rss_mb_max", ""),
        "samples": result.get("samples", 0),
    }
    append_row(csv_path, row)
    print("call done: eval_count=%s tokens/s=%s total=%.1fs wall=%.1fs -> %s" % (
        eval_count, row["tokens_per_s"], total_ns / 1e9, wall, csv_path))
    if args.out_answer:
        Path(args.out_answer).write_text(out.get("response", ""), encoding="utf-8")
        print("answer written to %s" % args.out_answer)


def read_rows(csv_path):
    if not Path(csv_path).exists():
        return []
    with open(csv_path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _num(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


def cmd_summarize(args):
    rows = read_rows(Path(args.runs) / "telemetry.csv")
    if not rows:
        print("no telemetry rows yet in %s/telemetry.csv; run `telemetry.py call` first"
              % args.runs)
        return
    groups = {}
    for r in rows:
        g = groups.setdefault(r.get("condition") or "(unspecified)", [])
        g.append(r)
    summary = {}
    for cond, rs in groups.items():
        def agg(field):
            vals = [v for v in (_num(r.get(field)) for r in rs) if v is not None]
            return {"n": len(vals), "avg": round(sum(vals) / len(vals), 2) if vals else None,
                    "max": round(max(vals), 2) if vals else None} if vals else None
        summary[cond] = {
            "calls": len(rs),
            "tokens_per_s": agg("tokens_per_s"),
            "total_s": agg("total_s"),
            "cpu_pct": agg("cpu_pct_max"),
            "rss_mb": agg("rss_mb_max"),
        }
    out_json = Path(args.runs) / "telemetry_summary.json"
    out_json.write_text(json.dumps(summary, indent=2), encoding="utf-8")
    print("%-18s %5s %12s %10s %10s %10s" % ("condition", "calls", "tok/s avg", "total_s avg", "cpu% max", "rssMB max"))
    for cond, s in summary.items():
        tps = s["tokens_per_s"] or {}
        tot = s["total_s"] or {}
        cpu = s["cpu_pct"] or {}
        rss = s["rss_mb"] or {}
        print("%-18s %5d %12s %10s %10s %10s" % (
            cond, s["calls"],
            tps.get("avg"), tot.get("avg"), cpu.get("max"), rss.get("max")))
    print("summary written to %s" % out_json)


def main():
    ap = argparse.ArgumentParser(description="Mistral 7B resource telemetry")
    sub = ap.add_subparsers(dest="cmd", required=True)
    pc = sub.add_parser("call", help="one measured Ollama generate call")
    pc.add_argument("--ollama", default=os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434"))
    pc.add_argument("--model", default=os.environ.get("OLLAMA_MODEL", "mistral"))
    pc.add_argument("--prompt", default=None)
    pc.add_argument("--prompt-file", default=None)
    pc.add_argument("--condition", default="mistral_raw")
    pc.add_argument("--run-id", default="adhoc")
    pc.add_argument("--runs", default="runs")
    pc.add_argument("--out-answer", default=None)
    ps = sub.add_parser("summarize", help="aggregate the telemetry CSV")
    ps.add_argument("--runs", default="runs")
    args = ap.parse_args()
    if args.cmd == "call":
        if not args.prompt and not args.prompt_file:
            ap.error("call needs --prompt or --prompt-file")
        cmd_call(args)
    else:
        cmd_summarize(args)


if __name__ == "__main__":
    sys.exit(main())
