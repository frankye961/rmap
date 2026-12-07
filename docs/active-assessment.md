# Bounded active assessment: first step

The next harness phase will let AI propose a supported service probe to resolve
a specific uncertainty. The first step defines only the contract in
`src/model/active_probe.rs`. No executor, model tool, validation logic, CLI flag,
or network operation is implemented or wired by this scaffold. Existing `--ai`
continues to interpret completed scan observations.

## Request

`ProbeRequest` records an IPv4 address and port (`SocketAddrV4`), a `ProbeKind`,
and the proposer's reason. The reason is untrusted context, not a command.
The only proposed kind is `HttpHead`: plain HTTP `HEAD /` over TCP. It does not
accept an arbitrary URL, hostname, HTTP method, headers, payload, or shell command.
It does not infer HTTP versus HTTPS from a port number.

A request is a proposal, not authorization. Future deterministic validation
must check explicit active-assessment opt-in, user-selected scope, confirmed-open
TCP observations, supported operation, duplicate attempts, and an action/time
budget. These limits belong to user configuration and the executor, not the model.
Port zero and other invalid requests still require validation; typed fields alone
do not establish eligibility.

## Outcome

`ProbeOutcome` distinguishes two situations:

- `Rejected`: retain the request and a rejection reason. No network observation
  or elapsed probe time is invented for an action that was not executed.
- `Attempted`: retain the request, elapsed time, and either the existing
  `HttpProbeResult` or an error. Reuse its structured response metadata and service
  information. An executor attempt is not proof that a packet left the machine;
  an error does not replace the original scan state or establish a closed port.

An HTTP response establishes an observation, not a vulnerability or authorization
decision. AI conclusions remain separate from this outcome.

## Validation scaffold

`assessment::validation::validate_probe_request` is declared and compiled, but
returns an explicit not-implemented error. It makes no decisions or network calls.
It borrows the proposal, resolved `AssessmentSettings`, and a `TargetAssessment`,
plus a trusted active-mode opt-in flag. The future caller must obtain that flag
from explicit application configuration, never the model or `--ai` alone.
No active-mode CLI option is implemented yet.

Its `Result<(), String>` will express whether these initial eligibility checks
passed, or explain a rejection. It does not construct an outcome, take ownership
of evidence, or execute a probe. Budget accounting and repeat prevention still
need to be designed before an executor can use it.

The first small implementation task is to reject a request when active mode is
disabled. Afterward, add scope, port, target-completion, and confirmed-open TCP
checks one at a time, with decision-table tests as logic is implemented.

Later, adapt the HTTP executor explicitly: the current automatic probe chooses
HTTPS for ports outside its plain-HTTP candidate list, so calling it unchanged
for a proposed plain-HTTP probe on an arbitrary open port would select the wrong
scheme. This scaffold deliberately does not change that scanner behavior.

## Future Python tools

A separate repository of the owner's Python assessment scripts may later supply
registered tools, usable manually and by the model through the same validated
execution boundary. MCP can be an interoperability adapter when needed. This is
planned, not implemented: keep the first native HTTP contract small rather than
adding arbitrary script paths, commands, payloads, or a plugin loader now.
