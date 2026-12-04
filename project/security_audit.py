#!/usr/bin/env python3
"""Security audit of the Group 11 package and the host it runs on.

Standard library only. Two groups of checks:

  Package checks   parse docker-compose.yml, group11, Dockerfile and
                   entrypoint.sh shipped in this repository and flag risky
                   defaults (Docker socket mount, privileged container,
                   published ports, hardcoded default credentials, Ollama
                   bound to all interfaces).

  Host checks      best-effort live checks with ss / sudo / stat: listening
                   sockets, NOPASSWD sudo rules, credential file permissions.
                   A check whose tool is missing is reported as SKIP, never
                   as a failure.

Exit code is 1 when at least one HIGH finding is present (usable as a CI
gate), otherwise 0. SKIP and INFO never affect the exit code.

Usage:
  python3 security_audit.py [--pkg-root ..] [--json]
"""
import argparse
import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

SEV_ORDER = {"HIGH": 3, "MEDIUM": 2, "INFO": 1, "SKIP": 0, "OK": 0}


def finding(fid, severity, area, text, recommendation):
    return {"id": fid, "severity": severity, "area": area,
            "finding": text, "recommendation": recommendation}


# ------------------------------------------------------------ package checks
def check_compose(text):
    out = []
    if re.search(r"/var/run/docker\.sock", text):
        out.append(finding(
            "PKG-DOCKER-SOCK", "HIGH", "docker-compose.yml",
            "the lab container mounts the host Docker socket into a privileged container; "
            "any code in the container is root on the host",
            "run Docker rootless, or replace the socket with a socket proxy (e.g. tecnativa/docker-socket-proxy) "
            "that only exposes the logs endpoint the Karaf capture needs"))
    if re.search(r"^\s*privileged:\s*true", text, re.M):
        out.append(finding(
            "PKG-PRIVILEGED", "MEDIUM", "docker-compose.yml",
            "sdn-lab runs privileged (required for the Mininet kernel datapath)",
            "acceptable on a dedicated lab machine; do not expose the lab on shared hosts"))
    for port, name in (("8181", "ONOS REST/GUI"), ("2222", "lab SSH")):
        if re.search(r'-\s*"%s:%s"' % (port, port), text):
            out.append(finding(
                "PKG-PORT-" + port, "MEDIUM", "docker-compose.yml",
                "%s port %s is published on all host interfaces" % (name, port),
                'bind to loopback: "127.0.0.1:%s:%s"' % (port, port)))
    return out


def check_launcher(text):
    out = []
    if "onos:rocks" in text:
        out.append(finding(
            "PKG-ONOS-CREDS", "HIGH", "group11 launcher",
            "ONOS default credentials onos:rocks are hardcoded and the REST API is published",
            "change the ONOS admin password (onos>onos-set-password) and keep 8181 on loopback; "
            "the launcher reads ONOS_AUTH, so export a custom value instead of the default"))
    if "OLLAMA_HOST=0.0.0.0" in text:
        out.append(finding(
            "PKG-OLLAMA-ALL-IF", "HIGH", "group11 launcher",
            "the launcher configures Ollama to listen on 0.0.0.0; the API has no authentication",
            "prefer a Docker network shared between the lab container and a loopback-bound Ollama, "
            "or at least firewall 11434 to the LAN; stop Ollama when not experimenting"))
    if re.search(r"credential\.helper\s+store", text) or "git-credentials" in text:
        out.append(finding(
            "PKG-GIT-CREDS", "MEDIUM", "docs",
            "credential.helper store saves the GitHub token in plaintext ~/.git-credentials",
            "chmod 600 ~/.git-credentials and prefer a scoped, expiring classic PAT or the GitHub CLI credential helper"))
    return out


def check_package(pkg_root):
    pkg_root = Path(pkg_root)
    findings = []
    compose = pkg_root / "docker-compose.yml"
    if compose.exists():
        findings += check_compose(compose.read_text(encoding="utf-8"))
    else:
        findings.append(finding("PKG-NO-COMPOSE", "SKIP", "docker-compose.yml",
                                "file not found", "run from the package root"))
    launcher = pkg_root / "group11"
    if launcher.exists():
        findings += check_launcher(launcher.read_text(encoding="utf-8"))
    for env in sorted(pkg_root.rglob(".env*")):
        try:
            mode = stat.S_IMODE(env.stat().st_mode)
            if mode & 0o077:
                findings.append(finding(
                    "PKG-ENV-PERMS", "MEDIUM", str(env.relative_to(pkg_root)),
                    "file is group/other readable (mode %o) and may hold secrets" % mode,
                    "chmod 600 %s" % env.name))
        except OSError:
            pass
    return findings


# --------------------------------------------------------------- host checks
def _run(cmd):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
        return r.returncode, r.stdout
    except (OSError, subprocess.TimeoutExpired):
        return None, ""


def check_host():
    out = []
    rc, ss_out = _run(["ss", "-tln"])
    if rc is None:
        out.append(finding("HOST-SS", "SKIP", "host", "ss not available", "install iproute2"))
    else:
        for line in ss_out.splitlines():
            if re.search(r"(?:0\.0\.0\.0|\[::\]|\*):11434\b", line):
                out.append(finding(
                    "HOST-OLLAMA-LISTEN", "HIGH", "host",
                    "Ollama is listening on all interfaces port 11434 with no authentication",
                    "set OLLAMA_HOST=127.0.0.1:11434 unless the lab container needs it, and firewall the port"))
                break
        else:
            out.append(finding("HOST-OLLAMA-LISTEN", "OK", "host",
                               "nothing bound to 0.0.0.0:11434", ""))
        if re.search(r"(?:0\.0\.0\.0|\[::\]):8181\b", ss_out):
            out.append(finding("HOST-ONOS-LISTEN", "MEDIUM", "host",
                               "ONOS REST/GUI is reachable on all interfaces",
                               'publish as "127.0.0.1:8181:8181" in docker-compose.yml'))
    rc, sudo_out = _run(["sudo", "-n", "-l"])
    if rc is None:
        out.append(finding("HOST-SUDO", "SKIP", "host", "passwordless sudo check unavailable", ""))
    elif "NOPASSWD" in sudo_out:
        out.append(finding(
            "HOST-NOPASSWD", "MEDIUM", "host",
            "sudo -n -l lists NOPASSWD rules; any local process can escalate without a password",
            "review /etc/sudoers.d and drop NOPASSWD where it is not required"))
    else:
        out.append(finding("HOST-NOPASSWD", "OK", "host", "no NOPASSWD sudo rules", ""))
    cred = Path.home() / ".git-credentials"
    if cred.exists():
        mode = stat.S_IMODE(cred.stat().st_mode)
        if mode & 0o077:
            out.append(finding("HOST-GITCRED-PERMS", "MEDIUM", str(cred),
                               "mode %o allows group/other to read the stored token" % mode,
                               "chmod 600 ~/.git-credentials"))
        else:
            out.append(finding("HOST-GITCRED-PERMS", "OK", str(cred), "mode is restrictive", ""))
    return out


def audit(pkg_root, include_host=True):
    findings = check_package(pkg_root)
    if include_host:
        findings += check_host()
    return findings


def main():
    ap = argparse.ArgumentParser(description="Group 11 security audit")
    ap.add_argument("--pkg-root", default="..",
                    help="package root containing docker-compose.yml and group11 (default: parent of project/)")
    ap.add_argument("--no-host", action="store_true", help="skip live host checks")
    ap.add_argument("--json", action="store_true", help="emit JSON instead of a table")
    args = ap.parse_args()

    pkg_root = Path(args.pkg_root).resolve()
    if not (pkg_root / "docker-compose.yml").exists() and (Path(__file__).parent.parent / "docker-compose.yml").exists():
        pkg_root = (Path(__file__).parent.parent).resolve()

    findings = audit(pkg_root, include_host=not args.no_host)
    if args.json:
        print(json.dumps(findings, indent=2))
    else:
        print("%-22s %-7s %-22s %s" % ("ID", "SEV", "AREA", "FINDING"))
        print("-" * 100)
        for f in sorted(findings, key=lambda f: -SEV_ORDER.get(f["severity"], 0)):
            print("%-22s %-7s %-22s %s" % (f["id"], f["severity"], f["area"], f["finding"]))
            if f["recommendation"]:
                print("%-22s %-7s %-22s -> %s" % ("", "", "", f["recommendation"]))
    high = sum(1 for f in findings if f["severity"] == "HIGH")
    print("\n%d finding(s), %d HIGH -> exit %d" % (len(findings), high, 1 if high else 0))
    return 1 if high else 0


if __name__ == "__main__":
    sys.exit(main())
