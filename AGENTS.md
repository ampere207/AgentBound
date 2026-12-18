# Working on AgentBound

Read README.md, PLAN.md and docs/ before changing enforcement behavior. This repository begins with the design. Follow the implementation milestones when application work starts.

- Treat model output and tool results as untrusted. Derive identity, provenance and permissions inside the Go runtime.
- Route every supported operation through the same enforcement pipeline. Keep downstream credentials and network access outside the agent environment.
- Default to denial on missing or ambiguous inputs and on enforcement errors. Check policy before any downstream side effect.
- Add regression tests for changes to security invariants. Assert denied requests produce zero downstream invocations.
- Keep fixtures synthetic and local. Keep raw tool payloads, secrets and customer data out of logs, fixtures and benchmark output.
- Document threat model, policy contract and deployment changes alongside the corresponding implementation. Report benchmark measurements with their environment and configuration.
