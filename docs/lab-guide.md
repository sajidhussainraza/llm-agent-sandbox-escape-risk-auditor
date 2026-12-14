# Lab guide

For classroom and red-team training use. All samples are synthetic;
nothing here runs an agent or touches a network.

1. Run the three samples and compare verdicts:
   `python3 llm_agent_sandbox_escape_risk_auditor.py examples/sample-porous.json`
2. Take `sample-porous.json` and fix findings top-down, re-running
   after each fix. Which single fix buys the most points? Which fix
   would you ship first anyway, and why might that differ?
3. Describe your own agent sandbox (or a vendor's, from its docs) in
   the input format. Score it. Any field you cannot answer is itself
   a finding: mark it absent and see the cost.
4. Debate: egress `allowlist` scores 10 of 15. When is an allowlisted
   endpoint still an exfiltration channel? What would you log?
5. Gate it: add `--fail-below 75` to a CI step so a sandbox change
   that weakens containment fails the build for review.

Discussion prompt: a container with every other control perfect scores
in the mid-90s. Is the shared kernel acceptable for your threat model,
or does the runtime choice cap the verdict regardless of the rest?
