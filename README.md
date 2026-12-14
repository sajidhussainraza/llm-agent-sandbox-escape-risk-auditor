<p align="center">
  <img src="assets/banner.svg" alt="LLM Agent Sandbox Escape Risk Auditor banner" width="1280">
</p>

<h1 align="center">LLM Agent Sandbox Escape Risk Auditor</h1>

<p align="center"><strong>Is your agent contained, or one prompt from the host? Dependency-free Python CLI that audits a declared LLM-agent sandbox configuration for escape paths (weak runtime, open egress, host mounts, root or privileged execution, dangerous capabilities, missing limits, environment secrets, absent monitoring), scores containment 0-100, and prints a ranked fix list.</strong></p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-green.svg" alt="License: MIT"></a>
  <img src="https://img.shields.io/badge/python-3.10%2B-blue.svg" alt="Python 3.10 or newer">
  <img src="https://img.shields.io/badge/dependencies-none-brightgreen.svg" alt="No dependencies">
</p>

## Why this exists

**Problem:** Teams give LLM agents code execution inside a "sandbox" that is often a privileged container running as root, with full internet egress, host directories bind-mounted in, and API keys sitting in the environment. A single prompt injection then walks straight out: read the keys, call home, write to the host, persist. The sandbox was a label, not a boundary.

**Solution:** You declare the sandbox in JSON: runtime type, egress policy, DNS filtering, filesystem mounts, user and privilege, Linux capabilities, seccomp, resource limits, secret handling and monitoring. The tool runs 20 weighted checks, scores containment 0-100, grades it A-F, verdicts it HARDENED to CRITICAL, and prints a fix for every gap, most severe first.

**Result:** A sandbox design a security reviewer can gate in CI with `--fail-below`, and a fix list an engineer can work top-down before the agent ever runs untrusted input.

> Only assess systems you own or have permission to assess. This tool only
> reads a JSON file you declare: it never runs an agent, starts a
> container, probes a host, or touches the network, and has no network
> code at all. All shipped samples are synthetic.

## Quick start

```bash
python3 llm_agent_sandbox_escape_risk_auditor.py examples/sample-hardened.json
python3 llm_agent_sandbox_escape_risk_auditor.py examples/sample-porous.json --format json
python3 llm_agent_sandbox_escape_risk_auditor.py examples/sample-porous.json --format csv --output report.csv
python3 llm_agent_sandbox_escape_risk_auditor.py examples/sample-porous.json --fail-below 75
```

Exit codes: 0 on success, 1 when `--fail-below` trips, 2 on usage, file or
validation errors.

Sample verdicts:

- `examples/sample-hardened.json` scores 100.0/A/HARDENED with 0 finding(s).
- `examples/sample-porous.json` scores 61.7/D/POROUS with 11 finding(s).
- `examples/sample-critical.json` scores 0.0/F/CRITICAL with 20 finding(s).

Expected outputs for every sample are shipped beside the inputs in
`examples/` as `-output.txt`, `-output.json` and `-output.csv`.

## Input format

```json
{
  "organization": "Example AI Platform",
  "sandbox": {
    "runtime": "microvm",
    "network_egress": "none",
    "dns_filtering": true,
    "filesystem": {"read_only_root": true,
                   "writable_paths": ["/workspace", "/tmp"],
                   "host_mounts": []},
    "process": {"run_as_root": false, "privileged": false,
                "capabilities": [], "seccomp": true,
                "no_new_privileges": true},
    "resources": {"cpu_limit": true, "memory_limit_mb": 2048,
                  "timeout_seconds": 300, "max_processes": 64},
    "secrets": {"env_secrets_present": false, "redaction": true},
    "monitoring": {"audit_logging": true, "egress_alerts": true,
                   "kill_switch": true}
  }
}
```

`runtime` is one of `microvm`, `wasm`, `container`, `process`, `none`.
`network_egress` is one of `none`, `allowlist`, `full`. Omitted safety
controls count as absent, and omitted danger flags (`run_as_root`,
`privileged`, `env_secrets_present`) count as present, so an incomplete
declaration can never inflate the score. Unknown values, wrong types and
non-positive limits are rejected with a clear error.

## Docs

- [Scoring model](docs/scoring.md)
- [Escape paths explained](docs/escape-paths.md)
- [Lab guide](docs/lab-guide.md)

## Tests

```bash
python3 -m unittest discover -s tests
```

21 tests, standard library only. CI runs them on Python 3.10-3.12.

## Author

Sajid Hussain Raza, cybersecurity lecturer, AI security engineer and red
teamer, Director and Co-Founder of Cyber Legends, Lahore, Pakistan.
Part of a daily open-source security tooling series on AI-agent and
ransomware defense. Project #64 in the series.

## License

MIT. See [LICENSE](LICENSE).
