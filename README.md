# rmap

Current version: **2.1.0**.

rmap is my research project in networking and cybersecurity. It began as a way
to learn Rust and network programming and has grown into a network scanner
inspired by Nmap, with optional AI-assisted interpretation. I use it to explore
how connectivity and service observations are collected, validated, and explained,
including where the evidence is incomplete or uncertain.

Measured results stay separate from AI conclusions. An open port, a self-reported
banner, or a possible CVE match supports a specific observation; each has limits
that matter when drawing security conclusions. Reproducible lab experiments and
explicit uncertainty are central to the project's research direction.

The longer-term assessment direction includes observations from different source
positions, explicit segmentation policies, and comparisons before and after
remediation. Assessment capture and optional per-target Markdown reports are
implemented; policy evaluation, machine-readable export, and comparison remain planned. See
[research goals and experiment guidance](docs/research.md).

## Contents

- [Capabilities](#capabilities)
- [Build and install](#build-and-install)
- [Quick usage](#quick-usage)
- [Optional AI research](#optional-ai-research)
- [Documentation](#documentation)
- [Development](#development)

## Capabilities

| Area | Current behavior |
| --- | --- |
| Scanning | TCP connect, UDP empty-datagram probes, Linux raw-socket TCP SYN, ACK, and FIN |
| Target selection | IPv4 lists and CIDR, first-occurrence deduplication, up to 4,096 unique hosts |
| Scheduling | Bounded Tokio concurrency with descriptor budgeting; hosts run sequentially |
| Passive identification | SSH, supported FTP/SMTP greetings, and validated HTTP/1.x status lines |
| Active identification | HTTP/HTTPS HEAD, MQTT CONNECT/CONNACK, Kafka ApiVersions, portmapper NULL/DUMP, NFSv3 NULL, SMB2 NEGOTIATE |
| Port hints | Separate offline TCP/UDP registered/default associations, explicitly unconfirmed |
| Evidence | Measured states, timings, raw passive banners, bounded HTTP metadata and MQTT/Kafka request/reply evidence, diagnostics, structured service information |
| Assessment capture | In-memory run identity and settings, target timestamps and worker limits, complete and partial scan results |
| Markdown reports | Opt-in report per completed target, with full scan counts, confirmed-open ports (including unidentified services), and optional AI interpretation |
| AI research | Optional AI interpretation with Brave web evidence and optional local advisories |

Release **2.1.0** unifies model-selectable service probes behind a shared Rust
trait and registry, exposing all nine existing native operations to AI follow-up.
It separates active coordination into smaller modules and isolates provider-only
request options from general orchestration. Scope, evidence, budget, and deadline
guards remain native Rust decisions. Other service families and multi-provider or
multi-model routing remain future work. See the
[probe architecture guide](docs/probe-architecture.md) and [release notes](docs/releases/2.1.0.md).

`--ai --active` exposes registered native tools through a shared `ServiceProbe` trait:
HTTP/HTTPS HEAD, TCP greeting collection, MQTT CONNECT, Kafka ApiVersions,
portmapper NULL/DUMP, NFSv3 NULL, and SMB2 NEGOTIATE. It sees measured service evidence,
chooses appropriate tools, receives their actual results, and can request a different
supported check. Every observed-open TCP port appears in coverage, including gaps
when the model stops or limits are reached. Reports retain model tool-call IDs and
execution outcomes separately from scan results, explaining each attempt, response,
processing result, possible attack-surface review area, and untested properties.
Coverage is shown as evidence counts; percentage scoring is deferred. No HTTP request is synthesized
to fill an omission. Coverage never establishes that a service is safe. See
[active assessment and limits](docs/active-assessment.md).

Port hints retain their separate `PORT HINT` column; only validated replies
populate `SERVICE`. Supported identification remains finite. See the
[service coverage guide](docs/mqtt-kafka-identification.md) and
[catalog provenance/update instructions](data/README.md).

Open ports and advertised banners do not prove vulnerability. UDP silence and
TCP timeouts retain uncertainty. RPC registrations are advertised endpoints,
not additional measured open ports. See [result semantics](docs/results.md).

Host discovery, OS fingerprinting, broader protocol identification, and the
planned multi-position policy assessments remain future work. Offline tests
cover protocol handling; live interoperability and performance still need
controlled-lab validation.

## Build and install

The repository pins Rust **1.100.1** in `rust-toolchain.toml`, using edition 2024.
Install the toolchain on a new laptop, then build from the repository root:

```bash
rustup toolchain install 1.100.1 --profile minimal --component rustfmt --component clippy
cargo build --release --locked
./target/release/rmap --help
cargo install --path . --locked
rmap --help
```

Cargo's binary directory, normally `~/.cargo/bin`, must be on `PATH` to invoke
`rmap`. Reinstall after source changes; building alone does not replace the
installed executable. If Cargo itself is missing from your shell, open a new
terminal or run `. "$HOME/.cargo/env"`.

## Quick usage

For a target you are authorized to test:

```bash
rmap --tcp --target 127.0.0.1 --ports 22,80,8080 --timeout-ms 1000
rmap --udp --target 127.0.0.1 --ports 53 --timeout-ms 1000
rmap --target 192.0.2.10,192.0.2.0/30 --ports 22,80-82,443
```

To save one Markdown report per successfully completed target:

```bash
mkdir -p reports
rmap --tcp --target 127.0.0.1 --ports 22,80,8080 --report-dir reports
```

Reports use `<run-id>_<target-ip>.md` filenames and never overwrite existing
files. Tables show all confirmed-open ports, including unidentified services;
summary counts include every probe and the full evidence stays in memory.
To include the separate AI interpretation and retrieved research sources, add
`--ai --report-dir reports`. The measured section is saved first; AI failure is
recorded as unavailable without losing that section. Without `--ai`, the report
explicitly states that interpretation was not requested.
Failed target scans and unattempted targets produce no report; earlier reports
remain saved. See [report contents and failure behavior](docs/assessment-record.md#markdown-reports).

For development, use `cargo run --` followed by the same options. Documentation
addresses such as `192.0.2.10` stand in for your own authorized lab targets.

Only `--target` is required. Defaults are TCP connect, ports **1–65535**, a
**1000 ms** timeout, and up to **256** concurrent probes (maximum **1024**,
subject to descriptor budgeting). Full scans and port lists containing ranges
show confirmed-open rows, `unfiltered` rows in ACK mode, or `open|filtered`
candidates in FIN mode. Individual-port lists show all outcomes. ACK and FIN
summaries count hidden outcomes and local failures.

`--syn` selects TCP SYN discovery and can be combined with `--tcp`, but not
`--udp`. It requires Linux raw-socket privileges (`CAP_NET_RAW`) and does not
collect application banners. See the [usage guide](docs/usage.md) for all flags,
port exclusions, timing, permissions, and troubleshooting.

`--ack` selects TCP reachability probing, alone or with `--tcp`. It cannot be
combined with `--syn`, `--fin`, or `--udp` and also requires `CAP_NET_RAW`. A matching reset
is `unfiltered`: it identifies neither an open nor a closed service and does not
prove a new TCP connection is allowed. ACK sends no application probes.

```bash
sudo ./target/release/rmap --ack --target 192.0.2.10 --ports 18080 --timeout-ms 1000 --concurrency 1
```

`--fin` works alone or with `--tcp`. It cannot be
combined with `--udp`, `--syn`, or `--ack` and requires `CAP_NET_RAW`. Matching
RST/ACK replies are `closed`; no matching TCP response before the deadline is
`open|filtered`, not confirmed open. FIN collects no application banners and
performs no reset cleanup. TCP-stack differences can affect these results;
live interoperability remains unverified.

```bash
sudo ./target/release/rmap --fin --target 192.0.2.10 --ports 22,80,443 --timeout-ms 1000 --concurrency 1
```

Replace the documentation address with your authorized target. Begin with the
[guided Alpine lab qualification](docs/experiments/alpine-first-run.md), then use
the [SYN-versus-ACK experiment plan](docs/experiments/syn-vs-ack.md). Expected
outcomes in those guides are predictions, not recorded findings.

## Optional AI research

The architecture separates model decisions, provider adapters, and native probe
execution. The current build ships a DeepSeek adapter; other provider adapters and
multi-model routing are future work. Changing a model identifier or base URL alone
does not guarantee compatibility with another provider. See
[provider boundaries](docs/ai-integration.md#provider-boundary).

Add `--ai` to request interpretation after measured results. Configure a local
`.env` using [`.env.example`](.env.example), or export the same variables.
`RMAP_AI_API_KEY` and `RMAP_AI_MODEL` configure the selected model connection;
`RMAP_SEARCH_API_KEY` separately enables Brave web research.

For authorized active follow-ups, add `--active` explicitly:

```bash
rmap --tcp --target 192.0.2.10 --ports 22,80,1883,9000 --timeout-ms 1000 \
  --ai --active --active-max-probes 64 --active-timeout-ms 60000 --report-dir reports
```

Create the report directory first, or omit `--report-dir`. TCP connect and SYN
are supported. The action and total-session limits apply per target, and
`--timeout-ms` also caps each follow-up. Every open TCP port appears in coverage,
including any port left unattempted when a limit is reached. `--ai` alone remains
interpretation-only; active follow-ups are sequential. Rebuild/reinstall after
source changes to update an existing `rmap` command.

The scanner and measured report work independently of AI. Model conclusions and
search snippets are candidates for verification. Credentials must stay out of
source control, reports, and logs. See [AI configuration and data flow](docs/ai-integration.md)
and the [recorded console example](docs/examples.md).

## Documentation

| Guide | Contents |
| --- | --- |
| [Usage](docs/usage.md) | Commands, CLI reference, defaults, permissions, performance, troubleshooting |
| [Results](docs/results.md) | State semantics, banners, service evidence, and uncertainty |
| [Service identification](docs/service-identification.md) | Automatic HTTP/HTTPS, RPC, NFS, and SMB probe behavior |
| [Recorded example](docs/examples.md) | Anonymized scan and historical AI output, preserved with limitations |
| [Architecture](docs/architecture.md) | Scan flow, separation of measurements and interpretation |
| [Assessment capture](docs/assessment-record.md) | Run identity, target execution, failure retention, and Markdown reports |
| [2.1.0 release notes](docs/releases/2.1.0.md) | Shared native probe contract, nine model-selectable operations, smaller coordination modules, and provider boundaries |
| [2.0.0 release notes](docs/releases/2.0.0.md) | Bounded AI-directed native probes, measured feedback, explanatory reports, and remaining limitations |
| [1.1.0 release notes](docs/releases/1.1.0.md) | Open-port Markdown reports, saved AI interpretation, pinned Rust, and portable Codex workflows |
| [1.0.0 release notes](docs/releases/1.0.0.md) | Markdown assessment reports, CLI behavior, validation, and limits |
| [0.8.2 release notes](docs/releases/0.8.2.md) | Broader service coverage, supervised AI-development experiment, validation, and limits |
| [Project layout](docs/project-layout.md) | Source responsibilities, constants, and test organization |
| [Probe contract and coverage](docs/probe-architecture.md) | Shared native interface, registration, implemented protocols, and coverage roadmap |
| [AI integration](docs/ai-integration.md) | Settings, prompts, search bounds, and optional local advisories |
| [Research](docs/research.md) | Research direction and reproducible experiment guidance |
| [Learning guides](docs/README.md#protocol-learning-guides) | SYN, HTTPS, RPC, NFS, and SMB explanations and primary sources |

## Development

Dependencies are recorded in `Cargo.lock`; Rig is pinned to 0.42.0. With the
required dependencies cached, the following checks run offline:

```bash
cargo fmt --all --check
cargo check --offline --locked
cargo test --offline --locked
cargo clippy --offline --locked --all-targets -- -D warnings
cargo build --release --offline --locked
```

Tests use fixtures, fake probes, and in-memory streams. They do not establish
live scan accuracy, and validation does not require network scans or AI calls.

For Codex on another laptop, start with [AGENTS.md](AGENTS.md). It records project
context and routes to the portable skills under `skills/`: scaffolding a task,
reviewing/committing/opening a PR, and merging/publishing minor or major releases.
The skill files are repository sources, not a global installation; AGENTS.md links
them explicitly so a new session can read them. Standard host skill directories
can be populated separately where writable.
