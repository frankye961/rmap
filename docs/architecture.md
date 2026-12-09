# Architecture

Version **1.1.0** displays confirmed-open ports in per-target Markdown reports
and appends optional AI interpretation after preserving measured observations.
It combines in-memory run and target assessment capture with bounded TCP
SMB2 and NFSv3 identification, portmapper v2
identification and DUMP enumeration, HTTP/HTTPS probing, and passive SSH, FTP,
and SMTP recognition. The
IPv4 SYN pipeline continues to perform port discovery without application
identification. A separate ACK pipeline now reports validated reset reachability
as `unfiltered`, without inferring a listening service.
FIN probing is also available, retaining matching resets as closed and silence
as open|filtered without inferring an open service.

NFSv3 NULL identification runs on selected, confirmed-open
TCP port 2049 through the same bounded RPC exchange. See the
[NFS learning notes](nfs-identification.md).

rmap is also the author's research project in networking and cybersecurity.
The current architecture separates measurements, protocol identification, and
optional AI interpretation. Assessment context now retains complete observations
in memory, with an opt-in Markdown view saved after each completed target.
Lossless structured export, connectivity-policy evaluation, and cross-run
comparison remain planned. See [research direction](research.md).

rmap is a Rust network scanner inspired by Nmap, with optional AI research into observed services, possible CVEs, and public exploit references. It scans selected ports concurrently through bounded Tokio tasks for each unique IPv4 target using TCP connect, raw TCP SYN, ACK, or FIN probes, or empty UDP probes. Hosts are processed sequentially.

## Flow through the application

```mermaid
flowchart TD
    CLI[CLI validation and target deduplication] --> Capture[assessment: initialize run and capture target attempts]
    Capture --> Hosts[main.rs: each unique target]
    Hosts --> Entry[scan/mod.rs]
    Entry --> Pool[worker.rs: bounded async tasks]
    Pool --> TCP[tcp.rs: TCP connect and banner reads]
    Pool --> UDP[udp.rs: empty UDP probes]
    Pool --> SYN[syn module: raw SYN and validated reply loop]
    Pool --> ACK[ack module: raw ACK and validated reset correlation]
    Pool --> FIN[fin module: raw FIN and bounded reset matching]
    TCP --> HTTP[http.rs: HEAD probes on open HTTP and HTTPS candidate ports]
    TCP --> RPC[rpc.rs: bounded NULL probe on open TCP port 111]
    TCP --> NFS[nfs.rs: NFSv3 NULL probe on open TCP port 2049]
    TCP --> SMB[smb.rs: SMB2 NEGOTIATE probe on open TCP port 445]
    TCP --> Results[Structured ScanResult values]
    HTTP --> Results
    RPC --> Results
    NFS --> Results
    SMB --> Results
    UDP --> Results
    SYN --> Results
    ACK --> Results
    FIN --> Results
    Results --> Stored[In-memory target record with execution metadata]
    Stored --> Report[Measured console report borrows results]
    Stored --> AI[Optional AI service with --ai borrows results]
    Local[Optional local advisory file] --> AI
    AI --> Agent[Model agent through Rig]
    Agent --> Search[search_web tool]
    Search --> Brave[Brave Search API]
    Brave --> Search
    Search --> Agent
    Agent --> Analysis[Separate interpretation]
    Search --> Evidence[Retrieved web sources and research notes]
    Analysis --> AIReport[AI console report]
    Evidence --> AIReport
```

`main.rs` parses CLI arguments, validates optional AI settings once, then loops over the validated target list. For each target it creates progress, calls the common scan entry point, prints measured results, and optionally requests AI interpretation for that host. The collector invokes the callback on the caller thread as probes finish, while presentation remains in `src/report/progress.rs`. AI settings are borrowed across hosts; measured results and interpretations are not combined across hosts. AI configuration failures are reported early without preventing scanning. The scanner has no dependency on the AI service. AI configuration and failures cannot change measured port outcomes or prevent the initial report from being displayed.

## Module responsibilities

See the [project layout](project-layout.md) for the complete tree and constants map.

| Module | Responsibility |
| --- | --- |
| `src/cli/mod.rs` | Validate input; default to TCP, ports 1–65535, 1000 ms, and 256 concurrent probes; reject conflicting transport flags |
| `src/cli/config.rs` | Validated `CliConfig` settings, including concurrency and open-only reporting selection |
| `src/scan/mod.rs` | Dispatch TCP connect, SYN, ACK, FIN, or UDP through one entry point |
| `src/scan/raw_tcp/packet.rs` | Shared byte encoding, IPv4/TCP validation, and reversed endpoint checks; correlation rules stay in method modules |
| `src/scan/raw_tcp/socket.rs` | Common raw-socket preflight, readiness, and bounded packet I/O |
| `src/scan/fin/mod.rs` | Retain FIN probe resources and coordinate sending and bounded reply handling |
| `src/mapper/scan_result.rs` | Preserve method, transport, timing, and diagnostics for local probe failures |
| `src/scan/syn/mod.rs` | Prepare and own probe resources; send and orchestrate response handling |
| `src/scan/syn/packet.rs` | Pure byte construction, IPv4/TCP parsing, and checksums |
| `src/scan/syn/reply.rs` | Match, classify, handle deadlines, and preserve results on cleanup failure |
| `src/scan/syn/socket.rs` | Source selection, socket setup/registration, shared readiness waits, and packet I/O |
| `src/model/syn.rs` | Parsed packet, reply, and original-probe values |
| `src/mapper/syn.rs` | Map SYN measurements into TCP results |
| `src/scan/worker.rs` | Schedule bounded async tasks on a shared Tokio runtime, report completions, and restore input order |
| `src/scan/tcp/mod.rs` | TCP connection measurements; `service.rs` selects and applies identification, while `banner.rs` bounds passive reads |
| `src/scan/identify.rs` | Parse supported SSH, HTTP, FTP and SMTP banners into service information |
| `src/scan/http.rs` | HTTP/HTTPS candidate and request selection, bounded `HEAD` probes, and structured `Server` header extraction |
| `src/scan/rpc/mod.rs` | Portmapper entry points, delegating request encoding, record assembly, reply validation and transport to child modules |
| `src/scan/nfs.rs` | NFSv3 NULL request, bounded shared RPC exchange, candidate selection, and validated `nfs` identification |
| `src/scan/smb/mod.rs` | SMB2 entry points and client identity, with request encoding, validation and transport in child modules |
| `src/scan/smb/constants.rs` | Fixed SMB2 field values, dialect codes, response flags, and framing limits |
| `src/model/smb/header.rs`, `body.rs`, `mod.rs` | Structured request data, separate from byte encoding and measured service information |
| `src/scan/udp.rs` | One empty UDP probe, receive timeout, and outcome classification |
| `src/model/mod.rs` | Shared measured results, transport and status enums; separate AI data lives in `model/ai.rs` |
| `src/model/rpc.rs` | Advertised program/version/protocol/port mappings, distinct from measured connectivity |
| `src/report/progress.rs` | Display selected port count, timeout and throttled completion progress on stderr |
| `src/report/measured.rs` | Format measured results, uncertainty notes and advertised RPC registrations |
| `src/report/ai.rs` | Display separate interpretation, research notes and sources |
| `src/settings.rs` | Shared scan defaults and bounds used by parsing and dispatch |
| `src/mapper/service_information.rs` | Map parsed service fields into owned `ServiceInformation` values and apply them to scan results |
| `src/utils/banner.rs` | Shared CRLF lines, byte escaping, version-token checks and banner decoding |
| `src/ai/config.rs` | Model-provider and search credentials, timeout, optional local advisory path, and `.env` loading |
| `src/ai/retrieval.rs` | Optional exact product/version text matching against local advisories |
| `src/ai/web.rs` | Bounded Brave Search HTTP requests exposed as a Rig tool and capture of returned evidence |
| `src/ai/service.rs` | Model/tool orchestration and error handling |
| `src/ai/prompt.rs`, `src/ai/prompts/research.txt` | Format bounded observations and supply research instructions |
| `src/ai/constants.rs` | Session, context and web-evidence limits |

Protocol parsers retain their format-specific rules. Shared byte operations live in utility functions, and model construction lives in mapper functions. SSH, HTTP, FTP, SMTP, and RPC reuse the same service mapper; TCP banner previews, UDP response previews and HTTP header previews reuse the same byte-escaping helper. AI context and local advisory matching reuse the same banner-text decoder. These modules use ordinary Rust functions and do not add dependencies.

## Shared types

- `ScanMode` selects TCP connect, SYN, ACK, FIN, or UDP. Its transport mapping labels SYN, ACK, and FIN results as TCP. Omitted mode flags default to TCP connect.
- `PortStatus` represents open, closed, tentative filtered, open or filtered, or undetermined outcomes.
- `ServiceInformation` stores the identified protocol label, transport, optional product and version, and optional banner comments. Banner comments are separate from the read stop reason in `ScanResult.observation`.
- `ScanResult` records the selected port and transport, outcome, elapsed time, optional service label, error, observation, and collected banner bytes. Passive banner bytes and the reason reading stopped are stored separately; reporting generates a bounded preview without changing the stored data. Its optional `http_response` field retains bounded client-decoded HTTP evidence. Its optional `rpc_mappings` field holds advertised registrations from successful DUMP enumeration separately from those measurements.
- `RpcMapping` retains four unsigned wire values: RPC program, program version, IP transport protocol, and port. Its program version is not a software release version, and its advertised endpoint is not a new measured open port.
- `AiConfig` holds model connection settings, a separate search key, the session timeout, and an optional local advisory path.
- `AiAnalysis` contains generated interpretation, retrieved `WebSource` values, research notes, and optional local `CveCandidate` values.
- `WebSource` holds a title, URL, and bounded snippet returned by a search request. It is evidence retrieved by the application independently of generated prose.
- `CveCandidate` holds a local advisory matched to observed product/version text and the associated port and transport.

`CliConfig` in `src/cli/config.rs` holds a validated target vector, ports, timeout, transport, concurrency, open-only display selection, and the AI enable flag. AI connection settings remain separate in `AiConfig`.

## Target selection and CIDR expansion

`parse_targets` in `src/cli/targets.rs` accepts comma-separated IPv4 addresses and CIDR subnets. CIDR entries call `parse_subnet` to validate the address and prefix, then `subnet_bounds` to obtain network and broadcast boundaries. The validated prefix is always from 0 through 32 before the boundary helper is called. A standard-library `HashSet` tracks membership while the output vector preserves first-occurrence order. Duplicate targets are omitted before scanning, so they receive one scan/report and at most one optional AI session each. Empty and invalid entries still fail validation, including when they follow duplicate entries.

The scanner entry point continues to handle one host at a time. For prefixes below 31, expansion excludes network and broadcast boundaries; `/31` and `/32` retain all endpoints. Counts use `u64` to avoid `/0` overflow, and each subnet is checked against `MAX_TARGETS` (4,096) before iteration. The same maximum is enforced across unique entries from the combined list; overlaps and duplicates do not consume extra slots. Expansion is completed and validated before the existing host loop starts. Concurrent host scheduling and host discovery are not implemented.

CLI port selection and exclusions share `parse_ports` in `src/cli/ports.rs`. It accepts comma-separated individual ports and inclusive ranges, validates nonzero `u16` endpoints and ascending bounds, then expands them to the configuration's port strings. Expansion preserves order and duplicates. `--exclude-ports` requires an earlier explicit `--ports` list and removes matching entries without changing the order of remaining ports. Exclusions cannot remove every selected port. Range parsing and exclusion behavior are tested without network calls.

## Concurrent scheduling

The common entry point validates all targets, creates one current-thread Tokio runtime, and runs asynchronous probes through a `JoinSet`. The scheduler fills available slots, waits for a completion, then schedules more work. It never creates a task for every port at once. The default limit is 256 active probes; `--concurrency` accepts 1–1024 and is capped by the selected port count. A limit of 1 runs sequentially. TCP and UDP each expose an asynchronous single-port probe, independent of scheduling and AI.

`src/scan/resources.rs` also caps active probes using Linux's soft open-file limit
from `/proc/self/limits` and current usage from `/proc/self/fd`. It runs after
runtime creation to include reactor descriptors. It subtracts current usage and
32 descriptors of headroom, then divides the remainder by two for SYN or one
for TCP/UDP. SYN holds both a source-port reservation and a raw socket; TCP drops
the initial stream before opening its separate HTTP connection. The smaller of this budget and the
requested concurrency reaches the worker. A reduction is reported on stderr;
no selected ports are removed. An exhausted budget is a scan-level error. If
`/proc` cannot be inspected, the requested bound remains in effect.

The budget is a starting snapshot, not a reservation of operating-system
resources. Later local failures still produce undetermined outcomes and are
summarized in open-only reports. This guard does not implement network pacing,
adaptive timeouts, or retries, and cannot guarantee parity with another scanner.

TCP connect and banner collection use Tokio sockets and deadlines. UDP uses a Tokio socket and bounded send/receive waits. The HTTP probe is awaited in the same runtime, without creating a nested runtime. Network waits yield to other tasks rather than occupying one OS thread per probe. Tokio was already a dependency; its networking, I/O and synchronization features are explicitly enabled.

The collector invokes progress callbacks on the caller thread in task completion order, then assembles the final vector in requested order, including duplicate ports. Task IDs track each port so a task panic becomes an undetermined result without discarding other measurements. Dropping the task set cancels unfinished work.

Reporting filters to confirmed open ports when `--ports` was omitted or contains at least one range. Explicit lists of individual ports retain all rows. `CliConfig.open_only` selects this presentation mode; exclusion ranges alone do not enable it. Empty open-port reports have an explicit message. The result vector stays intact, and AI still receives bounded context selected from all measured outcomes.

## Measured outcomes and timing

Passive TCP banner reads continue across short reads until an existing parser recognizes a complete service identification line, the byte limit, timeout or connection close. The collector reuses the identification module to decide when enough data has arrived. A newline in an unrecognized notice does not end collection; the number of read calls does not determine the byte limit. Reaching the 512-byte cap without recognized identification records an explicit collection-limit diagnostic, preserved independently of the display preview and passed into AI context. TCP elapsed time measures the initial connection attempt. Later passive reads and HTTP probes have their own waits and are excluded from that value. A refused connection is closed; a connection timeout is tentatively filtered. Successful connections remain open even when later banner collection fails. After a TCP result is assembled, the identification module examines its preserved banner. Complete supported SSH identification lines supply an `ssh` label, and the `OpenSSH_` software identifier supplies the product and version. Optional comments preserve distribution information. The extracted fields also enter AI context. Unknown SSH implementations retain a protocol label without guessed product/version fields. A valid HTTP probe response supplies an `http` label; other observations may retain an unknown service label. Passive HTTP recognition validates a supported HTTP/1.0 or HTTP/1.1 status line, its status code and separators, and permitted reason-phrase bytes. A malformed HTTP-looking line remains unrecognized so collection can continue to later evidence.

Passive identification tries SSH, HTTP, FTP, then SMTP. Passive parsers use `complete_lines` for CRLF-terminated lines; service identification uses `map_tcp_service` to construct its model. `starts_with_digit` supplies the shared version-prefix check. `collect_banner` applies identification through `apply_service_information`, preserving the port state, elapsed time, raw banner bytes, and read stop reason.

HTTP/HTTPS candidate ports first get a passive first-byte window of up to 200 ms,
capped by the configured timeout. Once a greeting starts, all subsequent reads
share the original full banner deadline. A recognized greeting overrides the
port hint and skips HEAD. Otherwise, unknown bytes and diagnostics survive while
HTTP HEAD is selected for ports 80, 8000, 8080, 8888, and 9080, or HTTPS HEAD for 443 and
8443. The measured stream closes before the separate probe connection. Its own
request timeout remains independent of passive collection and connection timing.

`http::response_result` combines parsed identity, concise display detail, and
separate bounded response metadata. `http/evidence.rs` retains decoded version,
status, scheme, and selected header bytes, capped at 32 entries and 4096 bytes of
names plus values. Capture-limit flags distinguish clipped values or omitted
entries. Full captured Server values feed the existing parser before display
truncation; clipped or unsupported values leave software identity unknown.
`http/constants.rs` owns HTTP candidate hints, selected header names,
and capture caps; the shared greeting wait lives in `tcp/banner.rs`. See [service evidence](service-identification.md#http-candidate-selection-and-evidence).

`tcp::collect_http` accepts an injected stream and probe for offline tests.
`apply_http_probe_result` preserves passive bytes, appends diagnostics, and
stores successful response metadata on ScanResult without changing the open
state or connection timing. Failure also preserves earlier identification and
response metadata. Default certificate trust and name verification remain enabled;
there is no TLS bypass or automatic plaintext fallback. These tests do not run
TLS handshakes or establish live certificate-validation behavior. SYN, ACK, FIN,
RPC, NFS, and SMB retain their validated exchanges, now preceded by the shared passive greeting opportunity.

RPC has a separate completed-response integration boundary. `is_rpc_candidate`
selects TCP port 111 as an initial hint. `response_information` validates a fully
reassembled reply body against the original XID, then calls
`map_portmapper_service` in the existing service mapper. The resulting `rpcbind`
label records program 100000, protocol version 2, and NULL procedure success as
observations. Product and software version remain unknown.

`tcp::apply_rpc_probe_result` accepts a completed exchange result only for an
open TCP-connect candidate. Successful identification uses
`apply_service_information`; diagnostics are appended to existing observations.
Connection state, elapsed time, socket error, and passive bytes are preserved.
Failure also retains any previous service identification. Tests supply fixture
replies and exchange errors at this boundary; they do not open sockets.
`scan_port` delegates identification to `collect_service` after measuring the
connection. For confirmed-open TCP port 111, that helper closes the initial
stream before `collect_rpc` starts a separate exchange. This preserves
the descriptor budget of one TCP connection per active task. `collect_rpc`
uses `run_rpc_exchange` to generate an XID with the existing `getrandom`
dependency, compute an absolute deadline from the configured timeout, and invoke
`rpc::probe` with a 4096-byte assembled-reply limit. The original XID reaches the
result handler for matching. An XID-generation error becomes an identification
diagnostic without sending a request or changing the open state.

The exchange connects, sends the complete framed NULL call, and assembles reply
fragments under that shared deadline. Each fragment's total size is checked
before allocation. The deadline is also checked each iteration to bound empty
fragments. TCP elapsed time still measures only the initial connection attempt;
identification has its own timeout budget. UDP and SYN do not enter this path.
Tests inject exchanges into `collect_rpc` and use in-memory streams for record
reading; no test here validates a live RPC server. Portmapper probing on other
ports remains outside the initial scope. See
[RPC learning notes](rpc-identification.md).

The common `build_rpc_call` accepts XID, program, program version, and procedure
to encode an argument-free RPC request. CALL and RPC protocol version 2 remain
fixed. Portmapper NULL and DUMP wrappers supply program 100000 and version 2,
varying only the procedure number. Both wrappers return byte vectors directly.
The NFS module uses the builder for program 100003, version 3, procedure 0.
`validate_rpc_success_reply` validates the common envelope
and returns the result-body offset. NULL then requires no remaining payload;
the DUMP parser reads its list from that offset.

Both probe wrappers reuse `exchange_rpc_call` and `exchange_rpc_stream`; the
latter permits in-memory request/response tests without sockets. After NULL
identifies portmapper, `collect_service` calls `collect_rpc_dump`, which uses
`run_rpc_exchange` with `rpc::probe_dump`. This is a fresh connection, XID, and
timeout budget; NULL's connection is already closed. Both exchanges share the
4096-byte reply bound. DUMP parsing additionally enforces `MAX_DUMP_ENTRIES`
(128) before adding another registration. `apply_rpc_dump_result` stores the
parsed list and preserves NULL identification and measured state on enumeration
failure. Repeated observation handling uses `append_observation` rather than
replacing evidence.

`ScanResult.rpc_mappings` uses `None` for no successful enumeration and
`Some(Vec::new())` for a successful empty result. The report renders populated
data as a separate advertised-registration table, using TCP/UDP labels or the
raw IP protocol number when unknown. These rows do not affect scan counts or
the open-port summary. The list parser validates markers, entry limits, truncation,
and trailing bytes. Runtime enumeration only follows successful NULL
identification on an open TCP port 111; no extra endpoint is probed based on a
registration. UDP and SYN never call the enumeration helper.

NFS follows a separate candidate path in `collect_service`. After a successful initial
connection to selected TCP port 2049, the scanner closes that stream and calls
`collect_nfs`. The existing `run_rpc_exchange` supplies the XID, deadline, and
4096-byte reply bound. `nfs::probe` delegates framing and I/O to
`rpc::exchange_rpc_call`; `nfs::response_information` validates the successful
reply envelope and requires its result-body cursor to equal the reply length.

`apply_service_probe_result` shares result application and diagnostic handling
between portmapper NULL, NFS, and SMB. It uses the existing service mapper, preserves
connection evidence, and appends errors without clearing earlier identification.
Success gives the `nfs` label and protocol version 3 in the observation; software
product/version remain unknown. No filesystem operation or automatic probe of
an advertised endpoint is performed. The current NFS path supports only TCP
port 2049 and NFSv3, and its live behavior remains unverified.

SMB identification runs only on confirmed-open TCP port 445. `collect_service`
closes the initial stream and calls `collect_smb`. The collector uses message ID
zero for the fresh connection, a process-wide randomly generated client GUID,
one identification deadline, and a 4096-byte reply limit. `smb::probe` encodes the
request, adds Direct TCP framing, connects, writes, and reads one bounded reply.
`response_information` validates the reply before the shared mapper supplies
`smb` and a negotiated dialect observation. It offers SMB 2.0.2 and 2.1 only.
The existing report and optional AI context consume that structured information;
product, software version, and OS remain unknown. Failures preserve measured
state and timing, earlier identification, and raw banner bytes. Offline tests
inject exchanges into `collect_smb` and exercise stream I/O entirely in memory.
No live SMB interoperability, authentication, or share enumeration is claimed.
The AI context retains SMB observations only when they fall within its existing
eight-observation limit. See [SMB learning notes](smb-identification.md).

The SMTP parser first checks for an exact uppercase `SMTP` or `ESMTP` whitespace token, then requires a `220 ` or `220-` greeting prefix. It searches the remaining tokens for `Postfix` or `Exim`; the immediately following token is retained as a version only when it starts with an ASCII digit and contains ASCII alphanumeric characters, dots, hyphens, or underscores. Product and version are optional, so an unknown implementation still receives an `smtp` label. The same logic applies on nonstandard ports and is covered by in-memory fixtures.

SMTP identification is passive. There is no `EHLO`, `STARTTLS`, implicit TLS handling, slash-style product/version parsing, or complete multiline greeting collection. Passive reads stop when an existing parser recognizes an identification line, so the complete multiline greeting is not guaranteed to be available. Unrecognized lines alone do not stop collection. Structured SMTP fields enter the existing AI context when that result is selected within the observation limit; identifying SMTP does not itself trigger any AI request.

UDP uses a fresh socket bound to `0.0.0.0:0` for each selected port. UDP `connect` selects the remote peer and restricts incoming datagrams without a handshake. The scanner sends an empty datagram and waits for a response. A reply is open, an OS-reported refusal is closed, and receive timeout is open or filtered. Setup and other I/O errors remain undetermined. UDP elapsed time includes setup, sending, and receiving. Empty datagrams often receive no reply from services requiring protocol-specific requests; UDP service identification is not implemented.

The report uses `/tcp` or `/udp` and an `ELAPSED` column. Both measured results and advisory candidates retain their transport throughout the AI flow.

## AI research boundaries

AI is disabled unless explicitly requested. The selected model receives at most eight measured outcomes, prioritizing open ports, with bounded observations or errors. A configured Brave Search key enables the model to query the public web and Exploit-DB through `search_web`. An optional local file can supplement the results; it is not required for online research.

The tool captures actual returned source links separately from the model's answer. Snippets and banners are untrusted data. The prompt requires applicability checks and citations, but model conclusions remain interpretations. A source link does not prove the model has interpreted it correctly or that a target is vulnerable.

## Assessment capture and optional Markdown reports

One assessment record is initialized per invocation. `assessment::capture_targets`
keeps the existing sequential target order while the scanner continues bounded
per-port scheduling. Typed settings record resolved scope and the requested
limit. ScanOutcome returns the actual scheduler limit, selected after descriptor
budgeting, alongside results or a ScanFailure containing partial measurements.
No scan method or outcome classification changes for assessment capture.

Each target record receives every returned observation before console filtering.
Reporting and optional AI borrow stored results, and target finish timestamps
are captured before those callbacks. A scan-level failure stores the failed
attempt and available observations, retains earlier targets, stops later hosts,
and preserves the CLI error. Per-port Unknown results do not abort the run.
The run is marked finished only after all targets and presentation callbacks
complete. With `--report-dir`, the callback borrows the run metadata and saves
one Markdown report per successfully completed target before AI or the next scan.
Saving failures propagate after measured results are displayed, preserving earlier
files and stopping later hosts. Failed or unattempted targets produce no report.
The full evidence record remains in memory; Markdown contains metadata, settings,
full counts, and confirmed-open port/transport/state/service rows rather than raw
evidence. When requested, the existing AI result is appended as a separate section
after the measured report is saved. AI failures append an availability message;
they do not invalidate measurements or block the next host. Report append errors
are I/O failures and stop later hosts while preserving the measured section.
No database, structured export, or import is introduced. See
[assessment capture](assessment-record.md) for lifecycle and report boundaries.

## Shared mechanics and method boundaries

SYN, ACK, and FIN use one raw-TCP availability check before scheduling. They
also share reversed IP/port matching and a local-failure mapper. The mapper
preserves the requested method, derives transport, and keeps the original
diagnostic while leaving service fields empty. Worker task failures use the
same mapper.

Each method retains its own flag checks, sequence/acknowledgment correlation,
classification, receive-loop deadline behaviour, and observation wording.
SYN-only reset cleanup stays in SYN. No generic scanner framework, new trait
hierarchy, or external dependency is introduced. Existing method-specific
packet fixtures and error-path tests protect these boundaries.

## FIN response processing

`--fin` works alone or with `--tcp`, excluding UDP and other raw techniques.
The dispatcher performs a raw-socket preflight, then schedules `fin::scan_port`
with the same bounded worker and two-descriptor budget as SYN/ACK. The FIN
header carries no payload or ACK flag; its random sequence number and reversed
endpoints correlate a received RST/ACK using wrapping sequence-plus-one
arithmetic. Shared parsers validate IPv4/TCP length and checksums first.

The receive loop ignores malformed/unrelated traffic, yields between discarded
packets, and preserves a single deadline. A matching reset is Closed; receive
timeout is OpenOrFiltered; local failures are Unknown. Results retain FIN as
the method and TCP as transport, timing, and separate observation/error text.
No application banner or cleanup exchange runs. Range reports show uncertain
candidates with summary counts, and optional AI instructions retain the same
uncertainty. Offline fixtures cover this flow; live interoperability, ICMP
interpretation, and retransmission policies remain outside this work.

## ACK response processing

`--ack` works alone or with `--tcp`; it cannot be combined with `--syn`, `--fin`, or `--udp`.
`ScanMode::Ack` identifies the method, while `ScanResult.transport` remains TCP.
The scanner checks raw-socket availability before scheduling and budgets two
descriptors per probe, like SYN. The ACK entry point retains a TCP source-port
reservation and a registered raw socket for the whole exchange.

The header carries independent random sequence and acknowledgment values. Sending
and receiving share one deadline after setup. Shared `raw_tcp` helpers handle
socket readiness, byte encoding, checksum validation and parsing. ACK matching
requires reversed addresses and ports, RST, and a response sequence equal to the
sent acknowledgment value. It does not use SYN's sequence-plus-one rule or require
an ACK-bearing reset. Invalid/unrelated packets do not extend the deadline, and
the receive loop yields to other tasks.

A matching reset is `Unfiltered`, not `Open` or `Closed`. Receive timeouts are
tentatively `Filtered`, with uncertainty stated; setup/send failures and other
receive errors stay `Unknown`. No application banner, service probe, cleanup
packet, or AI call is part of ACK scanning. No ICMP decoding or retries are added.
The report receives the scan method separately: full/range scans retain unfiltered
rows and count hidden timeouts/local failures. Optional AI instructions preserve
these limits without changing measurements. Raw headers/correlation numbers still
require external captures for reproducible experiments; full evidence export is deferred.

See the [Alpine qualification guide](experiments/alpine-first-run.md) and
[SYN-versus-ACK plan](experiments/syn-vs-ack.md). Offline tests are not live findings.

## SYN response processing

CLI parsing treats `--syn` as a TCP technique modifier: it works alone or with
`--tcp`; combining it with `--udp` is invalid. The common entry point checks
raw-socket availability before scheduling probes. This preflight creates and
closes a local raw socket without sending packets. Local failures during later
probes remain visible through an undetermined count and sample error even when
individual non-open rows are hidden.

`scan_port` retains the TCP source-port reservation, sequence number, and endpoints
in a `SynProbe`, and registers a nonblocking raw TCP socket with Tokio before
sending. `finish_syn_probe` receives packets under the original deadline and
passes each through IPv4 parsing, TCP checksum/length validation, endpoint and
ACK matching, and flag classification. Invalid or unrelated packets are ignored;
the loop yields to other tasks and never extends the deadline.

The flow accepts ACK-bearing SYN/ACK as open and RST/ACK as closed. Silence is
tentatively filtered; local setup, send, and receive failures remain unknown.
Open results invoke reset cleanup with a cap of 100 ms within the remaining
probe budget. A cleanup failure is recorded as an observation and does not
discard the open state. Elapsed time is recorded before cleanup.

`finish_syn_probe` accepts small receive/cleanup callbacks so offline tests can
inject complete packets, silence, and failures without raw privileges. The real
callbacks use the socket readiness helpers. Raw behavior has not been live-tested;
ICMP error interpretation, IPv6 SYN, retransmissions, and application probes in
SYN mode are outside this implementation. Per-probe raw sockets and memory use
still need evaluation before high-concurrency production use.

The parsed peer TCP sequence number is shared with ACK matching, where it is
checked against the sent acknowledgment number. It needs no dead-code allowance.

Host discovery, other raw-packet scan methods, full service fingerprinting, and
exploit execution remain outside the current implementation. See [usage](usage.md),
[AI integration](ai-integration.md), and the [SYN learning guide](syn-learning-guide.md).

## Tests

Unit tests for private helpers live in `tests/cli/`, `tests/scan/`, `tests/report/`, and `tests/ai/`. The source modules include those files during test builds. Tests use fixtures for request construction, response parsing, status classification, banner matching, prompt context, formatting, and concurrent scheduling. Worker tests use fake probes to verify overlap, concurrency limits, completion notifications, and ordered results. No live scan, search request, or AI request is needed for these checks.

Resource tests distinguish soft from hard descriptor limits, cover exhausted
budgets without unsigned underflow, and simulate a full 65,535-port schedule with
a reduced budget. They verify that ports throughout the range are retained and
that the worker respects the effective concurrency, without opening sockets.

SSH identification parsing follows the line format documented in [RFC 4253, section 4.2](https://www.rfc-editor.org/rfc/rfc4253#section-4.2). The current parser requires a complete CRLF-terminated line and limits identification lines to 255 bytes. Protocol version (`2.0` or compatibility identifier `1.99`) is kept distinct from an OpenSSH software version such as `10.0p2`.

## Broader service coverage

Offline `utils/services.rs` lookup supplies separate PORT HINT labels using a
bundled registry/default catalog. Hints are derived presentation context, not
measured identity or additional scan scope. Their dated source and refresh tool
are documented in `data/README.md`. TCP/UDP distinctions are preserved.

TCP connect dispatch now includes MQTT CONNECT/CONNACK on 1883, Kafka ApiVersions
on 9092, and HTTP on 9080. All candidate protocols prefer supported passive
greetings; active probes close the measured stream first. MQTT/Kafka reuse
`scan/probe.rs` for bounded I/O and partial-byte retention while keeping their
wire validators separate. `model/service_probe.rs` stores request/reply evidence,
errors, and identification timing independently of inferred software fields.
See [coverage and limitations](mqtt-kafka-identification.md).
