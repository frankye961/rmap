# In-memory assessment capture

The first harness building block is a record of what rmap was asked to scan,
what actually ran, and what it observed. The data structures are defined in
`src/model/assessment.rs`. Normal scanning initializes one in-memory run record
before the target loop. Each attempted target receives a record, and returned
measurements move into it before reporting. Export, import, policy evaluation,
a check runner, and additional AI workflows are not implemented.

`mapper::assessment::map_assessment_settings` captures resolved CLI settings.
`assessment::start_assessment` creates a UUID v4 run identifier, compiled package
version, start timestamp, and settings. The Git revision remains unknown unless
reliably supplied. `capture_targets` then runs each selected host in order,
retains its scan outcome, and lends the stored observations to the existing
measured report and optional AI interpretation.

The caller owns the record throughout capture. A returned scan error does not
consume it: earlier targets, the failed target, and any supplied partial results
remain available to that caller. The CLI currently keeps this record only inside
`run`; it is discarded when that function exits. Nothing is written to a file.
Capture accepts a newly initialized record only. Reusing an already started
or completed record is rejected before scanning, preserving its old evidence.
Resuming a partial run is not implemented.

## Record boundaries

`AssessmentRecord` represents one CLI invocation, which can select several
targets. It contains a run identifier, tool version, optional code revision,
start/finish wall-clock timestamps, resolved scan settings, and per-target
assessments. Revision is optional because the current build does not embed it.
A version string alone cannot distinguish local edits or different commits.

`AssessmentSettings` holds the selected scan method, expanded target scope,
resolved port list, timeout, and requested concurrency. Capture it after CLI
validation, target deduplication, defaults, range expansion, and exclusions.
Preserve the resulting order and any port repetitions accepted by the CLI.
Do not expand scope in response to evidence or AI recommendations.

`TargetAssessment` associates observations with one IPv4 target and records
its own timing and effective concurrency. Resource budgeting runs separately
for each host, so an effective limit belongs to that target rather than being
assumed constant across the whole run. Preserve the original requested limit
even when the selected-port count or descriptor budget lowers the effective
limit. The effective value is the maximum passed to the scheduler, not a measured
peak of active tasks. `None` means setup failed before a limit was selected; never
substitute the requested limit and present it as effective execution metadata.
The scanner returns this value from the actual budget calculation, including
when scheduling subsequently fails. It is not recalculated after the scan.

Existing `ScanResult` values remain the observations. Do not invent another
port-state enum or copy only the console table. Keep every collected result,
including closed ports, uncertain states, local failures, raw banner bytes,
service information, bounded active HTTP response metadata, MQTT/Kafka probe evidence, diagnostics, and timings. Console filtering affects
presentation only. SYN, ACK, and FIN remain methods over TCP; the existing
model preserves that distinction.

## Completion, errors, and timestamps

A target start timestamp precedes its scan attempt. Its finish timestamp is
recorded as soon as the scanner returns, before reporting or AI. It means the
attempt ended, including setup or scheduler failures; it does not prove that
all requested ports were probed.

A successful scan returns every port result, including Unknown outcomes. Those
per-port failures stay inside ScanResult and do not become target-level errors.
A scan-level error is retained on the target and propagated unchanged. Existing
fail-fast behaviour is preserved: later hosts are not scanned, and the CLI
still exits 1. Earlier results and partial measurements supplied with a failed
batch remain in the record. Targets never attempted remain visible only in the
requested scope, rather than receiving invented observations.

The run finish timestamp is set only when all selected hosts and their
presentation callbacks complete. It remains absent on early scan error. A
completed run can contain closed, uncertain, or failed individual probes;
completion is not a claim of vulnerability, reachability, or policy compliance.
Optional AI failures keep their existing separate reporting and do not alter
measured results or cause later scans to stop.

Use SystemTime for wall-clock context. Preserve the scanner's existing monotonic
elapsed measurements rather than subtracting wall-clock timestamps, since wall
clocks can change during a run. No signal handler or recovery from process
termination is added; interruption does not create a durable record.

## Ownership and implementation

- `model/scan_outcome.rs`: ScanOutcome carries the selected worker limit beside
  the scan Result. ScanFailure carries the original error and any collected
  results, so a failed batch does not erase prior measurements.
- `scan/mod.rs`: capture the concurrency limit after the real port-count and
  descriptor-budget caps, then pass that same value to the worker.
- `scan/worker.rs`: preserve collected measurements if a batch cannot finish.
  Per-probe task failures still produce Unknown results as before.
- `assessment/mod.rs`: initialize records, store target results before propagating
  a scan-level error, and mark completion at the boundaries above.
- `main.rs`: provide the existing scanner, progress, reporting, and optional AI
  callbacks. The assessment settings drive method, target scope, ports, timeout,
  and requested concurrency; display filtering remains a presentation choice.

Results and banners move into target records without cloning. Reporting and AI
borrow those stored results. Only the error message is copied when it must both
remain in the record and propagate to the caller. The metadata has no provider
credentials or environment configuration. Raw responses may themselves contain
sensitive data, which persistence and sharing will need to handle appropriately.

## Validation and remaining work

Offline tests cover multiple targets, distinct per-host budgets, hidden console
rows, raw banner bytes, diagnostic preservation, result ownership, target-level
and per-port failures, partial batches, fail-fast ordering, and completion before
presentation. Invalid-input scanner tests stop before socket setup; an empty TCP
batch exercises metadata capture without sending any probe. No live scan or AI
request was made for this work.

In-memory capture is implemented in 0.8.0. Run identifiers, revision/version
metadata, and start timestamps are retained but not yet displayed or persisted.
These five fields have individual `expect(dead_code)` annotations in non-test
builds, each explaining its pending export consumer. This keeps strict checks
useful without pretending the fields already have production consumers. Rust
flags an unfulfilled expectation when a field becomes used; remove its annotation
when adding that consumer. Tests read the fields without lint exceptions.
Normal measured rows and exit conventions remain intact.

Next, choose a versioned export format and add explicit file persistence. This
will provide a consumer for metadata that currently exists only in memory.
Tests for export should check uncertainty, partial runs, full banner bytes, and
schema compatibility. Multi-position comparison and structured checks remain
later milestones.

No new CLI options, serialization format, or file persistence are introduced
in this step. Define a versioned export format when persistence is implemented.
Structured checks, findings, and attack-surface analysis follow once capture
works. Multi-position comparisons, segmentation policies, OS fingerprinting,
and vulnerability research remain separate later tasks.
