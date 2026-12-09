# Documentation

Start with [the project overview](../README.md) for purpose, building and quick
commands. rmap is a networking and cybersecurity research project; observations,
uncertainty and model interpretation remain distinct.

## User guides

- [Usage and CLI reference](usage.md): targets, ports, modes, defaults and troubleshooting.
- [Reading results](results.md): state semantics, banner previews and uncertainty.
- [Service identification](service-identification.md): candidate probes and their limits.
- [Service coverage, MQTT, and Kafka](mqtt-kafka-identification.md): port hints, validated probes, evidence, and sources.
- [Recorded console example](examples.md): anonymized scan and historical AI output.
- [AI integration](ai-integration.md): environment settings, prompts and bounded research.

## Development and research

- [Architecture](architecture.md): control flow, models and evidence boundaries.
- [Project layout](project-layout.md): module map, constants and offline tests.
- [Assessment record](assessment-record.md): run/target capture, worker metadata, failure semantics, and per-target Markdown reports.
- [Probe contract and coverage](probe-architecture.md): shared native trait, adapters, metadata, and staged protocol coverage.
- [Bounded active assessment](active-assessment.md): `--ai --active`, protocol-specific AI tool calls, measured feedback, and native execution, every-open-TCP-port coverage, stored outcomes, failure semantics, and reporting limits.
- [2.1.0 release notes](releases/2.1.0.md): shared probe contract, expanded existing-operation coverage, smaller modules, and provider boundaries.
- [2.0.0 release notes](releases/2.0.0.md): bounded AI-directed native probes, measured feedback, explanatory reports, and known limitations.
- [1.1.0 release notes](releases/1.1.0.md): open-port tables, saved AI interpretation, pinned Rust, and portable Codex workflows.
- [1.0.0 release notes](releases/1.0.0.md): Markdown reports, CLI wiring, validation, and remaining evidence-export work.
- [0.8.2 release notes](releases/0.8.2.md): port hints, MQTT/Kafka probes, development experiment, and limits.
- [0.8.1 release notes](releases/0.8.1.md): banner completion and HTTP evidence fixes.
- [0.8.0 release notes](releases/0.8.0.md): assessment capture foundation and deferred persistence.
- [Research direction](research.md): reproducibility and later assessment work.
- [SYN versus ACK experiment](experiments/syn-vs-ack.md): question, hypothesis,
  controlled conditions and a results log awaiting measurements.
- [First Alpine lab run](experiments/alpine-first-run.md): record the setup,
  qualify listening/non-listening controls, and retain packet evidence.
- [Original learning checklist](milestone-1.md): historical introductory tasks.

## Protocol learning guides

These guides explain the implementation and link to protocol specifications:

- [TCP SYN and low-level Rust networking](syn-learning-guide.md)
- [HTTPS identification](https-identification.md)
- [RPC portmapper NULL and DUMP](rpc-identification.md)
- [NFSv3 NULL identification](nfs-identification.md)
- [SMB2 NEGOTIATE identification](smb-identification.md)
