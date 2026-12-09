# Bounded active assessment

`--ai` interprets completed scan results. Adding `--active` explicitly enables an
AI-directed native tool conversation. The model chooses a supported operation,
rmap validates and executes it, and the model receives measured feedback before
its next decision. Scanning, authorization, execution, evidence, and interpretation
remain separate. No Python runner, arbitrary command tool, or MCP is introduced.

## Run the workflow

```bash
mkdir -p reports
rmap --tcp --target 192.0.2.10 --ports 22,80,1883,9080,9092 --timeout-ms 1000 \
  --ai --active --active-max-probes 64 --active-timeout-ms 60000 --report-dir reports
```

This is a documentation example, not a measured experiment. Substitute your
explicitly authorized lab target. Existing AI connection settings apply; see
[AI integration](ai-integration.md). Active mode requires `--ai` and TCP connect
or SYN discovery. UDP, ACK, and FIN do not establish the required confirmed-open
TCP service evidence and are rejected by CLI validation. `--ai` alone remains
interpretation-only.

| Setting | Default | Meaning |
| --- | --- | --- |
| `--active-max-probes` | 64 | Proposed tool-call allowance per target, 1–65535; invalid proposals consume allowance and accepted attempts also reserve native budget |
| `--active-timeout-ms` | 60000 | Total model/probe session duration per target, 1–3600000 milliseconds |
| `--timeout-ms` | 1000 | Original scan timeout and additional maximum for each follow-up |
| `RMAP_AI_TIMEOUT_MS` | 60000 | Maximum per active model call, capped by remaining session time; also bounds the later research session |

Limits require `--active`. Invalid combinations and duplicate flags fail before
scanning. Follow-ups are sequential; scan concurrency does not increase active
probe concurrency. Limits are never raised implicitly to complete coverage.

## The model chooses; the native coordinator authorizes

rmap enumerates every unique observed-open TCP endpoint, including identified
services, independently of console filtering. Batches contain at most sixteen
ports. The model receives exact endpoints, scan method, service/product/version,
bounded banners and observations, prior-evidence flags, and remaining allowance.
Initial scan evidence informs its choice; it does not prevent an explicitly
requested fresh check. Existing evidence is not counted as AI-executed work.

| Native tool | Fixed operation | Limits of the observation |
| --- | --- | --- |
| `tcp_banner` | Connect and read a bounded server greeting; send no application payload | Useful for SSH/server-first services; silence does not identify a service |
| `http_head` | Plain HTTP `HEAD /` over TCP | No HTTPS selection by port, custom URL/path, credentials, proxy, redirects, body, or protocol retries |
| `mqtt_connect` | Existing MQTT 3.1.1 clean-session CONNECT and CONNACK validation; disconnect accepted session | No authentication guesses, publishing, subscriptions, or persistent session; protocol level is not software version |
| `kafka_api_versions` | Existing Kafka ApiVersions v0 metadata exchange | No topics, messages, credentials, or administrative writes; API ranges are not software version |
| `https_head` | HTTPS `HEAD /` with normal certificate validation | No certificate bypass, TLS audit, custom hostname, or arbitrary path; IP/name mismatch may prevent a response |
| `portmapper_null` | Portmapper v2 NULL over TCP | RPC program/version evidence, not software identity or authorization |
| `portmapper_dump` | Bounded portmapper v2 registration DUMP | Advertised program/version/transport/port records stay unprobed; no scope expansion |
| `nfs_null` | Argument-free NFSv3 NULL over TCP | No mount, export enumeration, filesystem access, or writes |
| `smb_negotiate` | Bounded SMB2 NEGOTIATE over Direct TCP | Dialect/negotiation evidence; no login, share enumeration, or file access |

Rig sends actual function definitions to the provider. Each call accepts only an
exact IPv4 endpoint and a reason of 1–512 characters. The coordinator derives the
operation from the registered tool name and records the provider's tool-call ID.
The model cannot supply commands or payloads. Scope/open-state checks, duplicate
keys, budget reservations, and deadlines remain native Rust decisions.

Measured results or rejections are returned as tool messages correlated with the
original call/provider identifiers. The model can then choose a different supported
operation on that endpoint or end the batch. It is not required to manufacture an
HTTP request for every port. Unsupported services, omissions, errors, and exhausted
limits remain visible gaps; probing every open port is an objective within finite
limits, not a guarantee or safety claim.

Each batch permits at most eight model turns and sixteen calls per turn. Decoded
model choices are limited to 32 KiB, tool arguments to 4 KiB, and outgoing conversation
history to 128 KiB. These application checks are not transport-level provider-body
limits. History resets between batches while target budget/deadline persist.
There are no automatic retries. If the last turn requests tools, their completed
outcomes are retained even though no further model decision is allowed.

## Native validation and execution

`assessment/validation.rs` requires explicit active permission, selected IPv4/port
scope, a successful completed target scan, and matching confirmed-open TCP connect
or SYN evidence. Port zero and absent/mismatched observations are rejected.
Identification errors do not erase open-state evidence. ACK, FIN, UDP, closed,
uncertain, and local-failure outcomes do not qualify. Only endpoints in the current
batch may reach execution.

`assessment/session.rs` owns one target-bound action budget, endpoint/operation
reservation keys, and a monotonic deadline. A different reason or tool-call ID
cannot bypass duplicate protection. Different supported operations may be attempted
on the same endpoint. Validation failures do not mutate reservation state. Accepted
operations consume budget before execution, including later failures/cancellation.
Automatic identification has no complete attempt history; missing metadata must
not be interpreted as proof that no earlier network request occurred.

`assessment/execution.rs` reserves first, starts timing, invokes the fixed dispatch
in `scan/probes/`, and stores the outcome. Effective execution deadline is
min(session deadline, now + scan timeout); it cannot extend the session. Operations
run under `timeout_at` and expiry is rechecked after completion. All registered operations implement `ServiceProbe`; the common executor applies
the same absolute deadline envelope. Protocol adapters reuse existing validation/mapping rather than inventing a second scanner.

TCP greeting collection retains at most 512 bytes. MQTT and Kafka reuse their
existing bounded exchanges; partial returned replies and errors remain evidence.
HTTP retains at most 32 selected client-decoded headers and 4096 bytes including
names, marking truncation; these are capture limits, not limits on all incoming
headers or raw packet evidence. Timeout/cancellation may prevent a pending adapter
from returning partial data; such data must not be invented in the report.

Completed `TargetAssessment.probe_outcomes` entries are separate from scan results:

- **Rejected:** proposal and reason; no executor timing or response is fabricated.
- **Attempted:** proposal, tool-call ID when AI-requested, elapsed time, and HTTP or
  protocol evidence/error. Attempted does not prove that packets were transmitted.

`active_coverage` retains effective limits, elapsed session time, and each open
endpoint's status. When a later operation fails, an earlier response remains the
coverage reference; all attempts remain in the ordered history. Pending execution
is marked in progress. Cancellation does not refund reservations or fabricate a
completed result. Targets with existing active history cannot be reused; resume,
process-signal handling, and crash recovery remain outside this workflow.

## Reporting and final interpretation

The original measured console/Markdown report is produced before active work.
Coverage and ordered follow-up sections are displayed/appended before the final
AI interpretation. Reports include operation, reason, AI tool-call ID when present,
response/error, timing, and counts. Rejections have no duration. Unsupported tool
arguments that cannot form a typed request are returned as rejections to the model
and surfaced as a coverage notice rather than fabricated typed history entries.
Untrusted text is escaped for terminals and Markdown; previews do not alter stored
bytes. Markdown is a summary, not a lossless export or complete model transcript.

Each recorded follow-up also has a plain-language explanation shared by reports
and AI feedback:

- **Attempted:** the fixed operation invoked, or a request rejected before execution.
- **Received:** retained response/status/header/byte evidence; prepared request bytes
  are not described as proof of transmission.
- **Processed:** what the native parser established, including protocol validation,
  reported product/version, refusals, malformed replies, and retained diagnostics.
- **Attack surface to review (unverified):** evidence-supported entry points and
  candidate defensive review areas, separate from measured facts.
- **Limits:** what this operation did not test. Generic executor errors do not
  invent the exact connection/write/read stage or assert that nothing was sent.

For example, a fixture with an accepted MQTT CONNACK is explained as CONNECT
session acceptance without credentials. It does **not** establish permission to
publish, subscribe, or read messages. A refusal is explicitly described as a
refusal. Kafka ApiVersions establishes capability negotiation, not topic access
or the broker release version. These are explanation examples, not lab findings.

Coverage reports endpoint counts for response evidence, attempt errors, and
unresolved/unattempted work. Each endpoint contributes once, regardless of how
many operations were requested. A valid protocol refusal (such as MQTT CONNACK
refusal or HTTP 401) can count as response evidence; it does not establish access.
Percentage scoring is deferred until a scoring method and validation data exist.
Neither coverage counts nor protocol replies estimate compromise probability or
establish service safety.

The final interpretation receives original scan context, coverage totals, up to
64 endpoint coverage references, and the first 64 ordered follow-up records.
This preserves earlier failures and alternative checks that a single coverage
reference would hide. Records include call IDs, reasons, operation descriptions,
received evidence, processing results, and limitations; omitted records/endpoints
are counted explicitly. Observation/error/explanation previews are capped at 512
characters, and raw response previews at 512 input bytes. Full retained data stays
in memory; Markdown contains every recorded follow-up explanation. Validated RPC DUMP registrations are retained
separately as advertisements. AI feedback includes at most 16 registrations,
with the total and omission count; these never authorize extra target probes.

Original scan context remains limited to eight observations. The active conversation
receives each returned tool result; the later interpretation is a separate bounded
research session with no native probe tools. Its prompt requests concrete active
probe findings and attack-surface implications before CVE research, distinguishes
possible review areas from confirmed attack paths, and prohibits invented attack
probabilities. Public web research is separate from target probing. Model prose
never substitutes for recorded execution evidence.

Exit conventions are unchanged: invalid CLI arguments exit 2; report I/O errors
exit 1 and stop later targets. AI failures, gaps, and follow-up errors are nonfatal
after a successful scan, which may still exit 0. Exit 0 is not a security pass.
A reply does not establish authentication, authorization, vulnerability, exploitability,
or absence of weaknesses. Protocol identification and coverage are narrower facts.

## Validation and next experiment

Offline tests use scripted tool conversations, typed Rig messages, injected protocol
responses, and virtual clocks. They cover protocol choices, feedback reaching the
next turn, provider call-ID correlation, subsequent different operations, exact scope,
duplicates, action/turn/deadline limits, cancellation, omissions, multi-batch coverage,
partial protocol errors, escaping, reporting order, and unchanged scan observations.
No live scans or AI/provider requests were made for this change.

Live provider tool-calling interoperability, model choices, target protocol behavior,
and on-wire timing remain unverified. Next, run a controlled authorized lab with SSH,
HTTP, MQTT, and Kafka endpoints: retain the code revision, exact command/settings,
reports, target configurations, and packet captures. Check that recorded tool IDs
map to actual protocol-specific exchanges and that returned results inform subsequent
choices. Compare expected choices with measured behavior; do not assume success from
this example. Remaining protocol coverage, external tools/MCP, policy comparison,
historical storage, and exploit execution are outside this change.

## Extension contract

See [probe architecture and coverage](probe-architecture.md) for the `ServiceProbe`
contract, registry, metadata, source locations, and staged protocol roadmap. The
current provider adapter is an implementation detail of AI connection settings;
new native probes do not require provider-specific orchestration changes.
