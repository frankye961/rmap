# Bounded active assessment

`--ai` interprets completed scan results. Adding `--active` explicitly permits a
bounded AI proposal and native HTTP-probing phase. The scanner, deterministic
validator, executor, recorded evidence, and AI interpretation remain separate.
No external Python runner or MCP integration is introduced.

## Run the workflow

```bash
mkdir -p reports
rmap --tcp --target 192.0.2.10 --ports 22,80,1883,9000 --timeout-ms 1000 \
  --ai --active --active-max-probes 64 --active-timeout-ms 60000 --report-dir reports
```

This is a documentation example, not a measured experiment. Replace the example
address with an authorized target. Existing DeepSeek environment settings apply;
see [AI integration](ai-integration.md). `--active` requires `--ai` and TCP connect
or SYN evidence. ACK, FIN, and UDP do not establish confirmed-open TCP service
state for this workflow and are rejected by CLI validation.

| Setting | Default | Meaning |
| --- | --- | --- |
| `--active-max-probes` | 64 | Maximum proposed follow-ups per target, from 1 to 65535; accepted attempts also consume the native action budget |
| `--active-timeout-ms` | 60000 | Total planning/probing time per target, from 1 to 3600000 milliseconds |
| `--timeout-ms` | 1000 | Original scan timeout and additional maximum for each follow-up probe |
| `RMAP_AI_TIMEOUT_MS` | 60000 | Per-plan provider timeout, capped by remaining active time; also controls the later interpretation session |

Limits cannot be supplied without `--active`. Duplicate flags, invalid limits,
and unsupported method combinations are rejected before scanning. `--ai` alone
keeps its existing interpretation-only behavior. Follow-ups are sequential; scan
concurrency does not increase active-probe concurrency.

## Every open TCP port is accounted for

The owner-selected objective is coverage of **every observed-open TCP port**,
including already identified services. rmap, rather than the model, enumerates
these endpoints and deduplicates them. Console filtering never changes coverage.
The workflow does not contact additional ports or discover additional targets.

Completed HTTP or HTTPS HEAD metadata from automatic identification is reused as
existing evidence. Remaining endpoints are sent to DeepSeek in batches of at most
16. The model must return exactly one `http_head` request for each supplied
endpoint. It cannot silently omit a port, request another endpoint, or select an
arbitrary operation. Requests are reordered into the trusted endpoint order.

Malformed JSON, unsupported fields/kinds, duplicate or omitted endpoints, and
empty or excessive reasons reject the batch before native execution. Decoded
model plan text is capped at 32 KiB; reasons are limited to 512 characters. These
are application validation limits, not a transport-level provider-body limit.

Action limits and deadlines remain mandatory. If they stop the session, every
remaining endpoint stays visible as **Not attempted**, with a reason. Missing AI
configuration, provider errors, and invalid plans likewise preserve an explicit
coverage gap. No network request is invented to fill a missing model proposal.
Larger scopes may require explicitly increased limits; finite limits do not
promise that every port will receive a new probe.

## What the current probe establishes

The only native follow-up operation is plain HTTP `HEAD /` over TCP. It accepts a
typed IPv4 endpoint, not an arbitrary URL, hostname, method, headers, body, or
shell command. A port number does not select HTTPS for this operation. Existing
HTTP/HTTPS automatic identification keeps its own candidate selection.

HTTP HEAD is not a general service assessment. Sending it to SSH, MQTT, or another
protocol can produce an HTTP/protocol error and leave service details unresolved.
An HTTP response, including a redirect or 4xx/5xx status, is an observation rather
than proof of safety, authentication, vulnerability, or exploitability. Coverage
is not an attackability score or an assurance that no vulnerability exists.
Protocol-specific follow-up operations remain later work.

## Native validation and reservation

`assessment/validation.rs` checks explicit active permission, selected IPv4/port
scope, a completed successful target scan, and matching confirmed-open TCP connect
or SYN evidence. Port zero and absent/mismatched evidence are rejected. Service
identity alone is not an exclusion. A later identification failure does not erase
an observed-open state. ACK, FIN, UDP, closed, uncertain, and local-failure outcomes
do not qualify. Existing plain HTTP HEAD metadata prevents repeating that operation.

`assessment/session.rs` initializes one target-bound session with an action budget,
reserved endpoint/kind keys, and a monotonic deadline. Zero limits and clock-range
overflow are rejected. The session persists across all batches. A changed reason
does not create a new operation. Eligibility failures, another target's session,
inconsistent counts/history, duplicates, exhausted actions, and expired sessions
are rejected without changing reservation state. Accepted attempts consume one
action before execution, including later failures or cancellation.

Failed automatic identification attempts do not have structured attempt history;
missing HTTP response metadata does not prove that no earlier request was tried.
Do not infer missing history from port hints or diagnostic strings.

## Executor and stored outcomes

`assessment/execution.rs` reserves first, starts an elapsed timer, and invokes
`scan/http.rs::execute_http_head`. Its effective deadline is the earlier of the
session deadline and the per-probe timeout. This can shorten but never extend the
session. The executor rechecks expiry after request preparation, awaits under
Tokio `timeout_at`, and rejects a completion at or beyond its deadline. Proxies,
redirects, and automatic protocol retries are disabled; no response body is read.

Existing response mapping retains protocol/status, service information, and
selected client-decoded headers. Retained headers are capped at 32 entries and
4096 bytes including names, with truncation marked. These are capture limits,
not a 4096-byte bound on all incoming headers or raw packet evidence.

The coordinator moves completed records into `TargetAssessment.probe_outcomes`
and returns a borrow of the stored record:

- `Rejected`: the proposal and reason, with no invented response or executor time.
- `Attempted`: the proposal, elapsed execution time, and response evidence or error.
  This does not prove that packets were transmitted. Errors never replace the
  original port state or refund reservations.

`TargetAssessment.active_coverage` retains effective limits, elapsed session time,
a notice when applicable, and every open endpoint's coverage status. References to
completed outcomes use indices into the ordered history. Unknown/missing outcomes
remain incomplete rather than being presented as success.

While execution is pending, the endpoint is marked in progress. Cancellation keeps
that incomplete status and does not fabricate a completed outcome. The workflow
refuses reuse of a target that already has active coverage or follow-up history;
resuming an interrupted assessment is not implemented. Process signal handling and
crash recovery remain outside this milestone.

## Reporting and AI feedback

The original measured console output and Markdown file are produced **before**
active AI planning. Coverage and follow-up sections are displayed and appended
before final AI interpretation. A provider failure never erases measured results.
Report I/O errors retain their existing exit status 1 and stop later targets;
invalid CLI arguments exit 2. AI failures, incomplete coverage, and probe errors
retain the existing nonfatal AI convention: a successful scan can still exit 0.
Exit 0 is not a security or coverage pass.

`report/coverage.rs` lists every observed-open endpoint, existing HTTP evidence,
responses, attempt errors, rejections, unattempted ports, and incomplete execution.
`report/probes.rs` shows ordered proposals, reasons, timing, response details, and
counts. Rejections have no duration. Empty inactive histories add no section.
Untrusted text is escaped for terminals and Markdown; console preview truncation
does not change stored data. Markdown remains a summary, not a lossless export.

The final DeepSeek interpretation receives original measured context plus coverage
counts and up to 64 per-port follow-up summaries, each bounded to 512 characters.
Omitted detail is disclosed explicitly. Original scan context remains bounded to
eight observations. These limits prevent a large scan from silently becoming an
unbounded model prompt; they also limit what the final answer can assess. The
interpretation stage has no native probe tool and cannot initiate a second loop.
Existing bounded public-web CVE research remains separate from target probing.

## Validation and limitations

Offline tests cover explicit opt-in, CLI limits, exact plan matching, provider
failure, deadline cancellation, identified services, multiple batches, duplicate
scan ports, reused HTTP evidence, unattempted endpoints, original measurement
preservation, and Markdown ordering before unavailable AI interpretation. Injected
plans and exchanges are fixtures, not experimental findings. Timeout tests use
Tokio's test-only paused clock where appropriate; no live scans or AI calls are
needed to validate the workflow.

Actual DeepSeek JSON-mode interoperability, target HTTP behavior, on-wire timing,
and full lab qualification remain unverified. Next work is controlled lab testing
and protocol-appropriate follow-ups. Broader probes, external tools, MCP, exploit
execution, policy comparison, and historical storage are not implemented here.
