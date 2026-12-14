#!/usr/bin/env python3
"""LLM Agent Sandbox Escape Risk Auditor.

Audits a declared LLM-agent sandbox configuration (JSON) for escape
paths: weak runtime isolation, open network egress, host filesystem
mounts, root/privileged execution, dangerous Linux capabilities,
missing resource limits, secrets in the environment, and absent
monitoring. Scores containment 0-100 and prints a ranked fix list.

Dependency-free, standard library only. This tool only reads a JSON
file you declare: it never runs an agent, starts a container, probes
a host, or touches the network.

Author: Sajid Hussain Raza (Cyber Legends, Lahore).
License: MIT.
"""

import argparse
import csv
import io
import json
import sys

RUNTIMES = {"microvm": 15, "wasm": 15, "container": 10, "process": 4, "none": 0}
EGRESS = {"none": 15, "allowlist": 10, "full": 0}
DANGEROUS_CAPS = {"SYS_ADMIN", "NET_ADMIN", "SYS_PTRACE", "DAC_OVERRIDE",
                  "SYS_MODULE", "ALL"}


class AuditError(ValueError):
    """Raised for invalid input declarations."""


def _require_bool(section, key, where, default=False):
    value = section.get(key, default)
    if not isinstance(value, bool):
        raise AuditError(f"{where}.{key} must be true or false")
    return value


def _require_list(section, key, where):
    value = section.get(key, [])
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        raise AuditError(f"{where}.{key} must be a list of strings")
    return value


def _require_number_or_null(section, key, where):
    value = section.get(key)
    if value is not None and (isinstance(value, bool)
                              or not isinstance(value, (int, float)) or value <= 0):
        raise AuditError(f"{where}.{key} must be a positive number or null")
    return value


def _section(sandbox, key):
    value = sandbox.get(key, {})
    if not isinstance(value, dict):
        raise AuditError(f"sandbox.{key} must be an object")
    return value


def validate(data):
    if not isinstance(data, dict):
        raise AuditError("input must be a JSON object")
    sandbox = data.get("sandbox")
    if not isinstance(sandbox, dict):
        raise AuditError("input must contain a 'sandbox' object")
    runtime = sandbox.get("runtime")
    if runtime not in RUNTIMES:
        raise AuditError(
            f"sandbox.runtime must be one of {sorted(RUNTIMES)}, got {runtime!r}")
    egress = sandbox.get("network_egress")
    if egress not in EGRESS:
        raise AuditError(
            f"sandbox.network_egress must be one of {sorted(EGRESS)}, got {egress!r}")
    return sandbox


def audit(data):
    """Return a report dict for a declared sandbox configuration."""
    sandbox = validate(data)
    checks = []  # (id, earned, maximum, fix)

    def add(check_id, earned, maximum, fix):
        checks.append({"id": check_id, "earned": earned,
                       "maximum": maximum, "fix": fix})

    runtime = sandbox["runtime"]
    add("runtime-isolation", RUNTIMES[runtime], 15,
        "Run agent code in a microVM or Wasm sandbox; a plain process or "
        "shared container kernel is one exploit away from the host.")

    egress = sandbox["network_egress"]
    add("network-egress", EGRESS[egress], 15,
        "Deny egress by default and allowlist only the endpoints the agent "
        "needs; full egress turns a prompt injection into exfiltration.")
    dns = _require_bool(sandbox, "dns_filtering", "sandbox")
    add("dns-filtering", 5 if (dns or egress == "none") else 0, 5,
        "Filter DNS or force resolution through a logging resolver so "
        "DNS tunnelling cannot bypass the egress policy.")

    fs = _section(sandbox, "filesystem")
    add("read-only-root",
        8 if _require_bool(fs, "read_only_root", "sandbox.filesystem") else 0, 8,
        "Mount the root filesystem read-only; give the agent one small "
        "writable workspace directory instead.")
    mounts = _require_list(fs, "host_mounts", "sandbox.filesystem")
    add("host-mounts", 7 if not mounts else (3 if len(mounts) == 1 else 0), 7,
        "Remove host bind mounts from the sandbox; copy inputs in and "
        "artifacts out through a checked channel.")
    writable = _require_list(fs, "writable_paths", "sandbox.filesystem")
    add("writable-paths", 5 if len(writable) <= 2 else (2 if len(writable) <= 4 else 0), 5,
        "Keep writable paths to the workspace and a temp dir; every extra "
        "writable path is a persistence or tampering location.")

    proc = _section(sandbox, "process")
    add("non-root",
        0 if _require_bool(proc, "run_as_root", "sandbox.process", default=True) else 8, 8,
        "Run the agent as a dedicated non-root user with no sudo path.")
    add("not-privileged",
        0 if _require_bool(proc, "privileged", "sandbox.process", default=True) else 8, 8,
        "Never run an agent sandbox privileged; privileged mode removes "
        "most of the isolation the sandbox exists to provide.")
    caps = [c.upper() for c in _require_list(proc, "capabilities", "sandbox.process")]
    bad = sorted(set(caps) & DANGEROUS_CAPS)
    add("capabilities", 0 if bad else 6, 6,
        "Drop dangerous capabilities (" + (", ".join(bad) if bad else "none found")
        + "); start from cap-drop ALL and add back only what is proven needed.")
    add("seccomp",
        4 if _require_bool(proc, "seccomp", "sandbox.process") else 0, 4,
        "Apply a seccomp profile so a compromised agent cannot reach "
        "rare, historically buggy syscalls.")
    add("no-new-privileges",
        4 if _require_bool(proc, "no_new_privileges", "sandbox.process") else 0, 4,
        "Set no-new-privileges so setuid binaries cannot escalate inside "
        "the sandbox.")

    res = _section(sandbox, "resources")
    add("cpu-limit",
        3 if _require_bool(res, "cpu_limit", "sandbox.resources") else 0, 3,
        "Cap CPU so a runaway or hostile agent cannot starve the host.")
    add("memory-limit",
        3 if _require_number_or_null(res, "memory_limit_mb", "sandbox.resources") else 0, 3,
        "Cap memory; an uncapped agent is a one-prompt denial of service.")
    timeout = _require_number_or_null(res, "timeout_seconds", "sandbox.resources")
    add("timeout", 4 if timeout and timeout <= 600 else (2 if timeout else 0), 4,
        "Give every agent run a hard wall-clock timeout (10 minutes or "
        "less for interactive work) enforced outside the sandbox.")
    add("process-limit",
        2 if _require_number_or_null(res, "max_processes", "sandbox.resources") else 0, 2,
        "Limit process count to stop fork bombs and miner swarms.")

    secrets = _section(sandbox, "secrets")
    add("no-env-secrets",
        0 if _require_bool(secrets, "env_secrets_present", "sandbox.secrets", default=True) else 5, 5,
        "Keep API keys and tokens out of the sandbox environment; inject "
        "short-lived, scoped credentials through a broker the agent "
        "cannot read directly.")
    add("secret-redaction",
        3 if _require_bool(secrets, "redaction", "sandbox.secrets") else 0, 3,
        "Redact secret-shaped strings from agent output and logs before "
        "they leave the sandbox.")

    mon = _section(sandbox, "monitoring")
    add("audit-logging",
        4 if _require_bool(mon, "audit_logging", "sandbox.monitoring") else 0, 4,
        "Log every tool call, file write and network attempt outside the "
        "sandbox where the agent cannot erase them.")
    add("egress-alerts",
        3 if _require_bool(mon, "egress_alerts", "sandbox.monitoring") else 0, 3,
        "Alert on denied or unusual egress; the first escape attempt "
        "should page a human, not fill a log nobody reads.")
    add("kill-switch",
        3 if _require_bool(mon, "kill_switch", "sandbox.monitoring") else 0, 3,
        "Provide a kill switch that stops the agent and its sandbox "
        "immediately, tested before it is needed.")

    earned = sum(c["earned"] for c in checks)
    maximum = sum(c["maximum"] for c in checks)
    score = round(100.0 * earned / maximum, 1)
    grade = ("A" if score >= 90 else "B" if score >= 80 else
             "C" if score >= 65 else "D" if score >= 50 else "F")
    verdict = ("HARDENED" if score >= 90 else "CONTAINED" if score >= 75 else
               "POROUS" if score >= 50 else "ESCAPE-PRONE" if score >= 25
               else "CRITICAL")

    findings = []
    for check in checks:
        lost = check["maximum"] - check["earned"]
        if lost <= 0:
            continue
        severity = ("critical" if lost >= 8 else "high" if lost >= 5 else
                    "medium" if lost >= 3 else "low")
        findings.append({"id": check["id"], "severity": severity,
                         "points_lost": lost, "fix": check["fix"]})
    findings.sort(key=lambda f: -f["points_lost"])

    return {
        "organization": data.get("organization", "unspecified"),
        "runtime": runtime,
        "network_egress": egress,
        "score": score,
        "grade": grade,
        "verdict": verdict,
        "checks_passed": sum(1 for c in checks if c["earned"] == c["maximum"]),
        "checks_total": len(checks),
        "findings": findings,
    }


def render_text(report):
    lines = [
        "LLM Agent Sandbox Escape Risk Audit",
        f"Organization: {report['organization']}",
        f"Runtime: {report['runtime']}  Egress: {report['network_egress']}",
        f"Score: {report['score']}/100  Grade: {report['grade']}  "
        f"Verdict: {report['verdict']}",
        f"Checks fully passed: {report['checks_passed']}/{report['checks_total']}",
        "",
    ]
    if not report["findings"]:
        lines.append("No findings. The declared sandbox is hardened.")
    else:
        lines.append(f"Findings ({len(report['findings'])}), most severe first:")
        for finding in report["findings"]:
            lines.append(f"- [{finding['severity'].upper()}] {finding['id']} "
                         f"(-{finding['points_lost']} pts): {finding['fix']}")
    return "\n".join(lines) + "\n"


def render_csv(report):
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["organization", "runtime", "network_egress", "score",
                     "grade", "verdict", "finding_id", "severity",
                     "points_lost", "fix"])
    if not report["findings"]:
        writer.writerow([report["organization"], report["runtime"],
                         report["network_egress"], report["score"],
                         report["grade"], report["verdict"], "", "", "", ""])
    for finding in report["findings"]:
        writer.writerow([report["organization"], report["runtime"],
                         report["network_egress"], report["score"],
                         report["grade"], report["verdict"], finding["id"],
                         finding["severity"], finding["points_lost"],
                         finding["fix"]])
    return buffer.getvalue()


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit a declared LLM-agent sandbox configuration "
                    "for escape risk.")
    parser.add_argument("input", help="JSON file declaring the sandbox")
    parser.add_argument("--format", choices=["text", "json", "csv"],
                        default="text")
    parser.add_argument("--output", help="write the report to this file")
    parser.add_argument("--fail-below", type=float, metavar="SCORE",
                        help="exit 1 if the score is below SCORE (CI gate)")
    args = parser.parse_args(argv)

    try:
        with open(args.input, encoding="utf-8") as handle:
            data = json.load(handle)
        report = audit(data)
    except (OSError, json.JSONDecodeError, AuditError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.format == "json":
        rendered = json.dumps(report, indent=2) + "\n"
    elif args.format == "csv":
        rendered = render_csv(report)
    else:
        rendered = render_text(report)

    if args.output:
        try:
            with open(args.output, "w", encoding="utf-8") as handle:
                handle.write(rendered)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(rendered)

    if args.fail_below is not None and report["score"] < args.fail_below:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
