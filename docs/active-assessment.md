# Bounded active assessment: contract and base validation

The next harness phase will let AI propose a supported service probe to resolve
a specific uncertainty. The contract is defined in `src/model/active_probe.rs`;
its deterministic base eligibility checks live in `src/assessment/validation.rs`.
No executor, model tool, active CLI flag, or network operation is wired.
Existing `--ai`
continues to interpret completed scan observations.

## Request

`ProbeRequest` records an IPv4 address and port (`SocketAddrV4`), a `ProbeKind`,
and the proposer's reason. The reason is untrusted context, not a command.
The only proposed kind is `HttpHead`: plain HTTP `HEAD /` over TCP. It does not
accept an arbitrary URL, hostname, HTTP method, headers, payload, or shell command.
It does not infer HTTP versus HTTPS from a port number.

A request is a proposal, not authorization. Deterministic validation checks
explicit active-assessment opt-in, user-selected scope, completed target evidence,
and a matching confirmed-open TCP observation. It rejects port zero. Duplicate
attempt prevention and an action/time budget remain mandatory later gates before
execution. These limits belong to user configuration and the executor, not the
model; typed request fields alone do not establish eligibility.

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

## Base validation

`assessment::validation::validate_probe_request` implements the decision table
below without making network calls or changing measurements.
It borrows the proposal, resolved `AssessmentSettings`, and a `TargetAssessment`,
plus a trusted active-mode opt-in flag. The future caller must obtain that flag
from explicit application configuration, never the model or `--ai` alone.
No active-mode CLI option is implemented yet.

Its `Result<(), String>` expresses whether these initial eligibility checks
passed, or explains a rejection. It does not construct an outcome, take ownership
of evidence, or execute a probe. Budget reservation is separate; session state,
repeat prevention, and deadlines still need to be designed before execution.

| Condition | Base validation result |
| --- | --- |
| Active mode disabled | Reject |
| Requested IP or port outside resolved scope, or port zero | Reject |
| Supplied target record belongs to another IP, even another selected IP | Reject |
| Target scan unfinished or failed, including partial open results | Reject |
| Scan method UDP, ACK, or FIN | Reject: these do not supply confirmed-open TCP service evidence |
| Matching port absent or state closed, filtered, open-or-filtered, undetermined, or unfiltered | Reject |
| Observation transport is not TCP, or its method differs from the run settings | Reject |
| Completed TCP connect or SYN scan, matching selected port observed open | Pass base checks |

A later identification error does not erase the established open state. Service
identification is not required for an eligible port. Passing base checks is not
permission to bypass remaining budget, repeat-attempt, or executor checks.

Offline decision-table fixtures cover these conditions. No validation outcome
claims that a live probe ran. Probe-attempt history and session deadlines are the
next design step; execution and model integration remain unimplemented.

## Budget reservation checkpoint

`ProbeBudget` holds trusted `max_actions` and the current `action_used` count.
`assessment::budget::reserve_probe_action` rejects usage at or above the maximum
without changing it. Otherwise it increments once and returns success. The guard
also handles zero limits, overused budgets, and the final representable `usize`
value without overflowing. Tests cover sequential calls and these boundaries.

Reservation does not execute a probe or initialize a session. The future caller
must validate eligibility and duplicate history before reserving, and reserve
before execution. Failed execution still consumes its reservation. Per-target
initialization, history tracking, deadline enforcement, and orchestration are not
wired yet. The next small task is a probe key based on endpoint and kind, excluding
the proposed reason so a reworded request cannot bypass duplicate prevention.

Later, adapt the HTTP executor explicitly: the current automatic probe chooses
HTTPS for ports outside its plain-HTTP candidate list, so calling it unchanged
for a proposed plain-HTTP probe on an arbitrary open port would select the wrong
scheme. This scaffold deliberately does not change that scanner behavior.

## Future Python tools

A separate repository, [rmap-tools](https://github.com/rmap-security/rmap-tools),
contains documentation/interface scaffolding and may later supply
registered tools, usable manually and by the model through the same validated
execution boundary. MCP can be an interoperability adapter when needed. This is
planned, not implemented: keep the first native HTTP contract small rather than
adding arbitrary script paths, commands, payloads, or a plugin loader now.
