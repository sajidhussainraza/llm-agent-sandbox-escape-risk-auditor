# Escape paths explained

An LLM agent that executes code is running untrusted input by design:
the prompt, the retrieved documents and the tool outputs can all steer
it. The sandbox is the boundary that decides whether a successful
prompt injection stays a bad answer or becomes a host compromise.

- **Runtime.** A plain process has no boundary at all. A container
  shares the host kernel, so one kernel exploit is a full escape.
  MicroVMs and Wasm runtimes put a second, smaller boundary in the way.
- **Egress.** Full internet access turns any injection into data
  exfiltration and command-and-control. Allowlisting shrinks it;
  denying it removes it. Unfiltered DNS is an egress channel even when
  HTTP is blocked.
- **Filesystem.** Host bind mounts hand the agent your files directly.
  A writable root filesystem lets it tamper with its own tools and
  persist between runs.
- **Privilege.** Root inside a container, privileged mode, and
  capabilities such as SYS_ADMIN each dismantle pieces of the
  isolation. Combined, they are effectively host access.
- **Limits.** Without CPU, memory, process and time caps, a hostile or
  looping agent is a denial of service against everything sharing the
  host, and a free cryptominer.
- **Secrets.** Keys in the environment are readable by any code the
  agent runs. Broker short-lived, scoped credentials instead, and
  redact secret-shaped output.
- **Monitoring.** Logs the agent can erase, alerts nobody receives and
  no kill switch mean the first escape is discovered from the damage,
  not from the attempt.

No single control is the boundary. Containment is the stack, which is
why the auditor scores all of it and ranks the gaps.
