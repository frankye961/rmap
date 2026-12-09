# Running rmap

The current source automatically probes HTTP on confirmed-open TCP ports 80, 8000,
8080, and 8888, and HTTPS on ports 443 and 8443. Product, version, and a simple parenthesized comment from the
`Server` header are stored separately. No extra identification flag is required.

Confirmed-open TCP port 111 automatically receives a portmapper v2 NULL probe.
A validated successful reply supplies the `rpcbind` label and protocol details;
software product and version remain unknown. Successful identification is followed
by a portmapper DUMP request and a separate advertised-registration table.
No extra flag is required. Each NULL/DUMP exchange has its own `--timeout-ms`
budget shared across connect/write/read and a 4096-byte reply limit. DUMP also
limits the list to 128 entries. The two RPC exchanges run sequentially after
the initial TCP measurement, so total identification may use two timeout budgets.
Enumeration failure preserves `rpcbind` and the initial open-port result. Listed
endpoints are not automatically probed or counted as measured open ports.
UDP, SYN, ACK, and FIN modes do not perform these probes.
See [RPC learning notes](rpc-identification.md).

Confirmed-open TCP port 2049 automatically receives an NFSv3 NULL probe, even
when port 111 is not selected. A validated reply supplies `nfs` and the detail
`RPC program 100003; NFS protocol version 3; NULL procedure succeeded`.
The probe has its own `--timeout-ms` identification budget and a 4096-byte reply
limit. Failures preserve the open state. This first NFS implementation supports
NFSv3 over TCP port 2049; it does not probe UDP, SYN/ACK results, or additional ports
listed in RPC registrations. See [NFS learning notes](nfs-identification.md).

Confirmed-open TCP port 445 automatically receives an SMB2 NEGOTIATE probe offering
2.0.2 and 2.1. A validated response supplies `smb` and the negotiated dialect;
software version and OS remain unknown. It has one `--timeout-ms` identification
budget across connect/write/read and a 4096-byte reply limit. Failures preserve
the measured open state and append a diagnostic. It does not authenticate,
enumerate shares, or probe port 139, UDP, or SYN/ACK results. Live interoperability
has not been validated; automated tests use fixtures and in-memory streams.
See [SMB identification and learning notes](smb-identification.md).

Example command for a lab host you are authorized to assess:

```bash
rmap --tcp --target 192.0.2.10 --ports 111,2049 --timeout-ms 1000
```

This command has not been run as part of offline validation; it is not an
example of a measured finding.

Build with the Rust 1.100.1 toolchain pinned in `rust-toolchain.toml` (edition 2024):

```bash
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
cargo build --release --locked
./target/release/rmap --help
```

To install the command:

```bash
cargo install --path . --locked
rmap --help
```

Cargo's installation directory, usually `~/.cargo/bin`, must be on `PATH`. Reinstall after source changes when invoking the installed `rmap`; building the project alone does not update that executable.

After installation, `rmap --help` prints the startup banner with version
`v2.1.0` without starting a scan. The same check can be made directly with
`./target/release/rmap --help`.

## CLI options

For explicitly enabled model-selected follow-ups, see [active assessment](active-assessment.md).
The current model adapter is described under [provider boundaries](ai-integration.md#provider-boundary).

| Option | Meaning |
| --- | --- |
| `--tcp` | Select TCP; normal connect scanning unless `--syn`, `--ack`, or `--fin` is also supplied (TCP is the default) |
| `--udp` | Send an empty UDP probe to each selected port and wait for a response |
| `--syn` | Run IPv4 TCP SYN discovery using Linux raw sockets; requires `CAP_NET_RAW`, no banner grabbing |
| `--ack` | Run IPv4 TCP ACK reachability probes; matching resets are `unfiltered`, not evidence of a listening service; requires `CAP_NET_RAW`, no banner grabbing |
| `--fin` | Run IPv4 TCP FIN probes; matching RST/ACK is `closed`, silence is `open\|filtered`; requires `CAP_NET_RAW`, no banner grabbing |
| `--target TARGET[,TARGET...]` | IPv4 addresses and CIDR subnets; at most 4,096 unique targets, deduplicated in first-occurrence order; hostnames and IPv6 are not accepted |
| `--ports LIST` | Comma-separated ports and inclusive ranges, such as `22,80-82,443`; omitting it selects all ports from 1 through 65535 |
| `--exclude-ports LIST` | Ports and inclusive ranges to remove from an earlier explicit `--ports` list; may be given once and must leave at least one selected port |
| `--timeout-ms MILLISECONDS` | Optional positive timeout for network operations; defaults to `1000` ms |
| `--concurrency N` | Maximum simultaneous probes; defaults to `256`, accepts `1` through `1024` |
| `--report-dir DIRECTORY` | Save a Markdown report per successfully completed target to an existing directory; never overwrite existing files |
| `--ai` | Request AI interpretation after the scan report |
| `--help`, `-h` | Show command syntax without scanning |

Only `--target` is required. Without a transport flag, rmap uses TCP. Without `--ports`, it selects ports 1–65535. Without `--timeout-ms`, it uses 1000 ms. `--tcp` and `--udp` cannot be combined or repeated. Each of `--syn`, `--ack`, and `--fin` works alone or with `--tcp` in either order; techniques cannot be combined, repeated, or used with `--udp`. Explicit `--ports` and `--timeout-ms` flags still require valid, nonempty values; invalid input stops the run before any connection attempt.


## Save Markdown assessment reports

```bash
mkdir -p reports
rmap --tcp --target 192.0.2.10,192.0.2.11 --ports 22-24 --report-dir reports
```

This is a usage example, not a measured experiment. The optional directory flag
works with every scan method; it does not change scan scope or trigger extra
probes. Quote paths containing spaces. The directory must exist before scanning.
Without the flag, rmap writes no report files.

Each completed target's measured section is saved immediately as
`<run-id>_<target-ip>.md`, before AI interpretation or scanning the next target.
A completed scan may contain
closed ports, timeouts, or undetermined probes: these are observations, not a
target-level failure. The table shows only confirmed-open ports, including
services that remain unidentified; summary counts include every probe. Console
filtering and Markdown filtering never remove the underlying observations.
The report includes run ID, version, method, timeout,
requested/effective concurrency, summary counts, and port/transport/state/service
columns. It currently excludes full raw scan evidence and timestamps.

With `--ai`, the AI result is appended to the saved report, including actual
retrieved source titles/URLs, research notes, and optional local advisory
candidates. Interpretation is visibly separate from observations and is generated
once for both console and Markdown. AI timeouts or missing configuration produce
an availability message without invalidating measurements. Without `--ai`, no
provider request is made and the report says interpretation was not requested.
The measured section remains saved if AI fails or the process is interrupted.
Appending errors retain the measured section, are reported, and stop later targets;
an interrupted or failed append can leave incomplete AI text.

Existing files are never overwritten. Invalid option syntax exits 2. A missing
or invalid directory is rejected before scanning with exit 1. Saving errors also
exit 1 and stop later targets, while the completed target's measured results are
still displayed. Failed target scans and unattempted targets produce no report;
earlier saved reports remain. Detected write failures trigger partial-file
cleanup; a cleanup failure is included in the error. This is a human-readable
report, not a lossless export or an import/comparison format. See the
[assessment guide](assessment-record.md#markdown-reports).

## Select TCP connect, TCP SYN, TCP ACK, TCP FIN, or UDP

Only `--target` is required; it accepts a comma-separated list of numeric IPv4 addresses and CIDR subnets. Omit the mode flags to use TCP connect, or select `--udp`, `--syn`, `--ack`, or `--fin` explicitly. `--tcp` and `--udp` cannot be combined or repeated. Each of `--syn`, `--ack`, and `--fin` works alone or with `--tcp` in either order; techniques cannot be combined, repeated, or used with `--udp`. Omit `--timeout-ms` to use 1000 milliseconds, or supply a positive integer to override it. Optionally select comma-separated ports and inclusive ranges from 1 through 65535 with `--ports`, for example `22,80-82,443`. Omitting `--ports` selects all 65535 ports in ascending order. An explicitly empty value or a `--ports` flag without a value is rejected. Hostnames and IPv6 are not accepted. Probes run concurrently, with up to 256 active tasks by default. The final report preserves the supplied port order, regardless of completion order.

### FIN mode

`--fin` (or `--tcp --fin`) sends a TCP header with only FIN set. Linux raw
sockets require `CAP_NET_RAW`, checked before scheduling. Each probe retains a
reserved source-port socket and a raw socket. Sending and reception use one
absolute deadline beginning after setup; elapsed time includes setup.

A validated RST/ACK with reversed endpoints and acknowledgment equal to the
sent sequence plus one is `closed`. Silence is `open|filtered`, not proof of
an open port or filtering. Local setup/send failures and non-timeout receive
errors remain `undetermined`. FIN does not collect banners or send cleanup
packets. ICMP interpretation and retries are not implemented; TCP-stack
compatibility still requires controlled-lab validation.

Full/range reports show `open|filtered` candidates and count all closed,
uncertain, and undetermined results. Individual-port lists show every outcome.
The existing exit-status conventions below also apply to FIN.

```bash
sudo ./target/release/rmap --fin --target 192.0.2.10 --ports 22,80,443 --timeout-ms 1000 --concurrency 1
```

This is a usage example, not a recorded live experiment.

### ACK mode

`--ack` (or `--tcp --ack`) sends a bare TCP ACK using Linux raw sockets.
Like SYN it checks raw-socket availability before scheduling and reserves two
sockets per probe for descriptor budgeting. A matching reset is `unfiltered`;
it does not establish whether an application is listening or whether a new TCP
connection is allowed. No banner grabbing or application probes run.

There is one deadline for sending and reception, beginning after setup. A receive
timeout is tentative `filtered`; setup/send failures and other receive errors are
`undetermined`. Errors remain separate from response observations. Full/range
scans display `unfiltered` rows, with counts for all timeouts and local failures.
Individual-port lists display every outcome. See [result semantics](results.md).

Exit conventions are unchanged: invalid CLI input exits 2, scan-level failures
(including unavailable raw sockets) exit 1, and a completed run exits 0. A
completed run may contain per-port `undetermined` failures; inspect the report
and stderr. AI errors do not replace measured outcomes or change these rules.

```bash
sudo ./target/release/rmap --ack --target 192.0.2.10 --ports 18080 --timeout-ms 1000 --concurrency 1
```

Replace the address with your authorized target. Start with the
[Alpine first-run guide](experiments/alpine-first-run.md) and
[SYN-versus-ACK experiment plan](experiments/syn-vs-ack.md). Raw behavior has not
been live-validated by the assistant; do not treat expected outcomes as findings.

### SYN mode

`--syn` (or `--tcp --syn`) uses Linux raw TCP sockets and needs `CAP_NET_RAW`.
Raw-socket availability is checked before ports are scheduled; missing privileges
produce an actionable error. Open-only reports show a count and example error
for undetermined probes instead of silently hiding local failures. It does not run the
TCP connect banner reader or HTTP probe. Validated matching SYN/ACK and RST/ACK
responses become open and closed TCP results. No matching response before the
shared send/receive deadline is tentatively filtered; local I/O failures are
undetermined. Cleanup diagnostics do not erase an open result.

Reset cleanup has at most 100 ms of the remaining probe deadline. Setup time is
included in elapsed measurements but precedes the timeout budget. No ICMP error
interpretation, unanswered-probe retries, or live performance validation is
included. Use a small explicit port list and low concurrency for initial
authorized validation. See [SYN learning guide](syn-learning-guide.md).

```bash
rmap --target 192.0.2.10,192.0.2.11,192.0.2.10 --ports 22,80-82
```

Targets are deduplicated in first-occurrence order: this scans `192.0.2.10` once and `192.0.2.11` once. Every entry is validated before scanning; empty entries, malformed addresses, and invalid CIDR prefixes are rejected. Hosts are processed sequentially, with concurrent ports and separate progress and reports per host. CIDR expansion selects addresses without first checking whether they are online. Optional AI research runs after each host’s measured report, using only that host’s results and a separate session budget. An AI failure does not stop later hosts; a scan-level failure terminates the run.

CIDR entries use an IPv4 address and a prefix from 0 through 32:

```bash
rmap --target 192.0.2.3/30,192.0.2.10 --ports 22,80,443
```

The subnet is normalized to `192.0.2.0/30`, yielding `192.0.2.1` and `192.0.2.2`, followed by the individual target `192.0.2.10`. Expansion is ascending within each subnet, with duplicates removed across all entries. `/0` through `/30` exclude network and broadcast addresses; `/31` includes both endpoints and `/32` includes one address. The combined list is limited to **4,096 unique targets**, including individual addresses. Subnets exceeding that count are rejected before expansion; combined selections exceeding it are rejected before scanning. `/0` parses successfully but exceeds the limit. All selected addresses are scanned without a separate discovery phase.

To remove selected ports, supply `--exclude-ports` after an explicit `--ports` list:

```bash
rmap --tcp --target 192.0.2.21 --ports 22,80,443 --exclude-ports 22
```

The selected list becomes 80,443; the same exclusion behavior applies to UDP. Remaining ports keep their original order. Without the flag, no ports are excluded. Excluding a port not in the selected list has no effect. The flag may appear only once, requires a valid comma-separated list of ports or inclusive ranges from 1 through 65535, and must leave at least one selected port. A missing value or a following option instead of a value is rejected. Exclusions before `--ports` or without it are rejected, including for default full scans. Both flags accept ranges such as `1-1024`. Range endpoints must be nonzero and fit in `u16`, with start no greater than end. A range with equal endpoints selects one port. Missing endpoints, extra separators, and invalid numbers are rejected. Expansions preserve input order and duplicates.

```bash
rmap --target 192.0.2.21 --ports 22,80-84,443 --exclude-ports 81-83
```

This scans 22,80,84,443. Any `--ports` list containing a range displays only confirmed open ports, unfiltered responses in ACK mode, or open|filtered candidates in FIN mode, including this mixed list and `--ports 1-65535`. All selected ports are still probed.

The minimal command uses TCP, ports 1–65535, and a 1000 ms timeout:

```bash
rmap --target 192.0.2.21
```

Defaults apply when options are omitted. An explicit empty, zero, or missing timeout value is rejected, as is a literal `null` value.

The following examples use a documentation address. Replace it with a target you are authorized to scan.

```bash
rmap --tcp --target 192.0.2.21 --ports 80,22,21,8080,443,111,139,445,2409,8000 --timeout-ms 1000
rmap --udp --target 192.0.2.21 --ports 53,123,161 --timeout-ms 1000
```

To select the entire port range for either transport, leave out `--ports`:

```bash
rmap --tcp --target 192.0.2.21 --timeout-ms 1000
rmap --udp --target 192.0.2.21 --timeout-ms 1000
```

Full-range scans use the same bounded Tokio task scheduler as explicit port lists. Startup output confirms the selected count, timeout, and concurrency limit. Progress is shown on stderr, refreshed about once per second in a terminal or every five seconds when redirected, and again at completion. The final measured table follows the scan. Adding `--ai` runs research after the whole scan; it does not increase the eight-observation limit for AI context.

Use `--concurrency N` to set the maximum active probes from 1 through 1024; the default is 256. Setting it to 1 runs sequentially. The limit covers connection attempts and banner/probe waits. Tasks share a single-thread Tokio runtime with asynchronous sockets, so waiting probes do not need individual OS threads. Only the configured number of tasks is scheduled at once. Missing, repeated, zero, and out-of-range values are rejected before scanning.

```bash
rmap --target 192.0.2.21 --concurrency 256
```

More concurrent probes do not guarantee better performance. Network latency, banner waits, socket limits, and target rate limiting affect speed and observed timeouts. Reduce concurrency when resource errors or excessive timeouts appear.

On Linux, rmap lowers concurrency when necessary to fit the current process's
soft descriptor limit. It counts open descriptors after Tokio starts, leaves 32
for other work, and allows one per TCP/UDP probe or two per SYN probe. A notice
reports the reduced limit; all selected ports are still scheduled. An exhausted
budget stops the scan with an error. If `/proc` cannot be read, the requested
limit is used. This check does not add retries or adapt to network congestion.

If most ports stay silent, estimate full-scan time as
`port count / effective concurrency × timeout`. At 1000 ms, 65,535 ports take
roughly 256 seconds at concurrency 256, or 67 seconds at concurrency 984,
excluding extra overhead and banner waits. This is an estimate, not a deadline;
immediate refusals can be much faster. A one-second full scan is not the expected
baseline when most probes must wait for their timeout.

For a full scan that misses ports observed in a small scan:

1. Check the report's undetermined-probe count and sample error. A local failure
   is not evidence of a closed or filtered port.
2. Run `ulimit -Sn` in the shell used to start rmap to inspect its soft open-file
   limit. Watch for a concurrency-reduction notice.
3. Compare the same explicit ports using lower concurrency, for example:

   ```bash
   rmap --tcp --target 192.0.2.21 --ports 21,22,80,111,139,445,2049,2121,8000 --concurrency 32 --timeout-ms 1000
   ```

4. If timeouts remain, investigate network loss and target rate limiting, then
   consider a longer timeout. Match port selection and scan mode when comparing
   tools. These single-attempt probes do not provide Nmap's adaptive scheduling.

After rebuilding changes, use `./target/release/rmap` directly or reinstall with
`cargo install --path . --locked`; an existing installed binary is not replaced
by `cargo build --release`.

When `--ports` is omitted or its value contains a range, only confirmed `open` ports are printed in the measured table, or `unfiltered` results in ACK mode. UDP `open|filtered` rows are hidden. TCP connect, SYN and UDP reports give the number of open ports shown and total scanned, or say no open ports were found. ACK reports instead count unfiltered responses, timeouts and local failures without making an open-port claim. This filters presentation only: all outcomes remain available for progress and bounded AI context. With an explicit list of individual ports, every selected outcome is displayed. A range in exclusions alone does not change this mode.

TCP connects and then collects a passive banner, or automatically sends a `HEAD` probe using HTTP on confirmed-open ports 80, 8000, 8080, 8888, and 9080, or HTTPS on ports 443 and 8443. The port only selects a probe; a successful response supplies the `http` or `https` service label. UDP sends an empty datagram; protocol-specific UDP requests and service identification are not implemented. A UDP timeout is reported as `open|filtered` because a listening service may ignore that datagram.

HTTP identification parses a single product or product/version and an optional
parenthesized comment from the original `Server` header. For example,
`Apache/2.4.68 (Debian)` becomes product `Apache`, version `2.4.68`, and comment
`Debian`; `Caddy` supplies a product without a version. These fields are stored
in the scan result and available to optional AI context. The console keeps its
escaped `Server:` preview. A valid response without a usable header still
identifies HTTP or HTTPS according to the executed request. Unsupported or malformed header formats leave software fields
unknown; probe failure preserves the measured open state. Comments are advertised
information, not confirmed OS identification.

HTTPS keeps certificate trust and name verification enabled. Since targets are
numeric IP addresses, a certificate issued only for a hostname can cause a probe
failure. Self-signed or expired certificates can also prevent identification.
These failures do not change an established TCP `open` result or create an HTTPS
service label. The scanner does not retry using plaintext HTTP or bypass TLS
validation. TLS certificate metadata is not collected.

For an authorized host, an explicit web-service scan can be run with:

```bash
rmap --tcp --target 192.0.2.21 --ports 80,443,8000,8080,8443,8888 --timeout-ms 1000
```

Replace the documentation address with your own authorized target. This command
performs real probes; it was not run during offline validation. See
[HTTPS identification](https-identification.md) for the tested scope and learning notes.

Passive banner recognition supports SSH, HTTP, selected FTP greetings, and SMTP greetings. For SMTP, a complete CRLF-terminated `220 ` or `220-` greeting must contain an exact uppercase `SMTP` or `ESMTP` token. The service label becomes `smtp`, even without a known product. Separate `Postfix` and `Exim` tokens supply a product; an immediately following supported version token supplies the version. Unknown fields stay unset. Port numbers do not determine the service label.

For example, `220 mail.example.test ESMTP Exim 4.98` identifies SMTP, Exim, and version 4.98. `220 mail.example.test ESMTP Postfix` identifies SMTP and Postfix without guessing a version. No SMTP commands, TLS negotiation, slash-style version parsing, or complete multiline greeting collection are implemented.

`--timeout-ms` governs individual network operations, not the whole scan. TCP connection time excludes later banner collection. UDP elapsed time includes socket setup and the send/receive attempt. OS scheduling can make measured waits slightly longer than the requested timeout.

## Enable public CVE and exploit research

Create `.env` in the directory from which you run rmap using [`.env.example`](../.env.example) as a template. Configure the selected adapter's key, model and optional endpoint, then add the separate Brave Search key:

```dotenv
RMAP_AI_API_KEY=your_provider_api_key
RMAP_AI_MODEL=your_chosen_model_identifier
RMAP_SEARCH_API_KEY=your_brave_search_api_key
RMAP_AI_TIMEOUT_MS=60000
```

The values above are placeholders. Keys are separate credentials for separate HTTP services. The prompt describes the research task; the search tool supplies internet access. Never put credentials in the prompt, source code, reports, or commits.

```bash
rmap --tcp --target 192.0.2.21 --ports 80,22,21,8080,443,111,139,445,2409,8000 --timeout-ms 1000 --ai
```

AI settings are validated before scanning so configuration errors are visible early. Such errors disable only the AI phase. The measured report prints before any model or web research requests; a separate status message announces the start of the AI phase and its session timeout. The model can identify product/version text in observations, search for CVEs and affected versions, and look for public Exploit-DB references. The report displays its interpretation, actual retrieved source links, and research notices separately. Search snippets and model judgments are not confirmation of vulnerability or exploit applicability. The program does not download or execute exploit code.

Research is bounded to eight observed outcomes, six search calls, four results per search, and eight model calls. Open ports receive priority in the observation limit. A scan of more ports can therefore display measurements that do not reach the AI prompt. The total AI timeout includes tool and model calls; increase an existing 15000 ms setting when needed for research.

See the [recorded TCP run](examples.md). Its full console output is under the expandable “Recorded console output” section. The example is recorded model output and may contain incorrect or incomplete conclusions.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| `rmap: command not found` | Install with Cargo and add its binary directory to `PATH` |
| Target limit exceeded | Choose a smaller subnet or fewer unique addresses; the limit is 4,096 across the combined selection, after deduplication |
| Scan appears stuck after the banner | Check the startup port count and progress; omitted `--ports` means all 65535 ports. Use a smaller explicit list for a quick scan |
| Waiting after measured results appear | With `--ai`, the separate research phase can run until `RMAP_AI_TIMEOUT_MS` expires |
| Old behavior after rebuilding | Reinstall, or run `./target/release/rmap` directly |
| Search key reported missing | Use the exact name `RMAP_SEARCH_API_KEY`, save the file as `.env`, and launch from the directory containing it |
| Only a model-provider key is configured | Add the separate Brave Search key for public web research |
| Key exists in `.env.example` only | Copy the template to `.env`; the application does not read `.env.example` |
| Shell-style `export KEY=value` inside `.env` | Use plain `KEY=value`; the current file parser does not recognize `export` prefixes |
| Unexpected settings | Nonempty exported environment variables take precedence over file settings; legacy aliases are also accepted |
| Web search HTTP failure | Check the search key, provider plan, connectivity and rate limits; the model-provider key cannot authenticate Brave requests |
| AI research timeout | Increase `RMAP_AI_TIMEOUT_MS`; measured scan results remain available |
| No CVEs or exploit references returned | Check research notes and source coverage; missing evidence does not prove a service is unaffected |

Use the application's `WEB RESEARCH` notes to check tool activity and configuration independently of the generated interpretation. Do not share keys when reporting configuration problems.

## Local validation

```bash
cargo fmt --check
cargo check --locked --offline
cargo test --locked --offline
cargo clippy --locked --offline -- -D warnings
```

Offline checks require dependencies to be available in the local Cargo cache. These checks do not need a running target or provider credentials.
