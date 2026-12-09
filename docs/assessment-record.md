# Assessment capture and Markdown reports

The first harness building block is a record of what rmap was asked to scan,
what actually ran, and what it observed. The data structures are defined in
`src/model/assessment.rs`. Normal scanning initializes one in-memory run record
before the target loop. Each attempted target receives a record, and returned
measurements move into it before reporting. Optional Markdown reports save a
human-readable view of each successfully completed target. Lossless structured
export, import, policy evaluation, a check runner, and additional AI workflows
are not implemented.

`mapper::assessment::map_assessment_settings` captures resolved CLI settings.
`assessment::start_assessment` creates a UUID v4 run identifier, compiled package
version, start timestamp, and settings. The Git revision remains unknown unless
reliably supplied. `capture_targets` then runs each selected host in order,
retains its scan outcome, and lends the stored record and target observations
to a fallible callback for Markdown saving, measured reporting, and optional AI
interpretation. Borrowing the record avoids cloning settings or result vectors.

The caller owns the record throughout capture. A returned scan error does not
consume it: earlier targets, the failed target, and any supplied partial results
remain available to that caller. The CLI keeps the full record inside `run`;
it is discarded when that function exits. With `--report-dir`, successfully
completed targets are saved before the next target is attempted. Failed target
assessments, including their partial results, are not exported.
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

Follow-up actions use a separate `TargetAssessment.probe_outcomes` list, initialized
empty for every target. The execution coordinator appends completed rejections,
HTTP/protocol responses, and attempt errors in order without replacing `ScanResult` data.
Console and Markdown presentation show these in a separate section when populated.
`--ai --active` explicitly enables bounded AI tool calls and native protocol
execution. `active_coverage` records effective limits and accounts for every
observed-open TCP endpoint, including incomplete or unattempted ones. The original
measured report is saved before planning; active sections are appended before the
final interpretation. See [bounded active assessment](active-assessment.md).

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
presentation callbacks complete. It remains absent on early scan or saving error. A
completed run can contain closed, uncertain, or failed individual probes;
completion is not a claim of vulnerability, reachability, or policy compliance.
Optional AI failures keep their existing separate reporting and do not alter
measured results or cause later scans to stop.

Use SystemTime for wall-clock context. Preserve the scanner's existing monotonic
elapsed measurements rather than subtracting wall-clock timestamps, since wall
clocks can change during a run. No signal handler or recovery from process
termination is added. Previously saved reports remain after interruption, but an
interrupted write can leave incomplete output; crash recovery is not implemented.

## Ownership and implementation

- `model/scan_outcome.rs`: ScanOutcome carries the selected worker limit beside
  the scan Result. ScanFailure carries the original error and any collected
  results, so a failed batch does not erase prior measurements.
- `scan/mod.rs`: capture the concurrency limit after the real port-count and
  descriptor-budget caps, then pass that same value to the worker.
- `scan/worker.rs`: preserve collected measurements if a batch cannot finish.
  Per-probe task failures still produce Unknown results as before.
- `assessment/mod.rs`: initialize records, store target results before propagating
  a scan-level error, propagate callback errors, and mark completion at the boundaries above.
- `assessment/export.rs`: create new files, write Markdown, and clean up detected partial writes.
- `report/assessment.rs`: summarize all observations and render confirmed-open port rows.
- `report/assessment_ai.rs`: render separate AI interpretation, sources, and availability state.
- `report/probes.rs`: summarize and safely render separate follow-up outcomes in console and Markdown.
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
request was made for this work. Filesystem tests cover exact Markdown bytes,
unique target/run filenames, overwrite refusal, invalid destinations, detected
partial-write cleanup, and cleanup errors. CLI integration uses injected scan
fixtures to verify immediate saving, hidden rows, failure ordering, and the
absence of file writes when the option is omitted.

In-memory capture was introduced in 0.8.0. Run ID and version now have real
Markdown consumers. Three remaining metadata fields (code revision, run start,
and target start) retain narrowly scoped non-test dead-code expectations until
they are consumed by reporting or structured export. Revision is currently unknown.

Markdown is a presentation format, not a lossless evidence record. Versioned
machine-readable export/import, full evidence persistence, comparisons, checks,
and additional AI assessment workflows remain later work.

## Markdown reports

```bash
mkdir -p reports
rmap --tcp --target 192.0.2.10,192.0.2.11 --ports 22-24 --report-dir reports
```

This command is a usage example, not a live experiment. `--report-dir` is
optional and requires an existing directory. Without it, scanning and console
reporting retain their prior behavior and no files are saved. The directory is
checked before scanning; write access is established when the file is created.

Each successfully completed target produces `<run-id>_<target-ip>.md` before
AI interpretation and before the next target starts. A target that completes
with only closed ports, timeouts, or undetermined probes still produces a report.
A target-level scan error produces no report, including when it contains partial
measurements. Later targets are skipped after that error. Earlier reports remain
saved. Failed and unattempted targets are not exported as fabricated results.

Contents currently include run ID, tool version, target, method, timeout in
milliseconds, requested/effective worker limits, summary counts, and a table
of port, transport, observed state, and identified service. Only confirmed-open
ports appear in the table, including those with no identified service; counts
use every observation. Filtering does not remove evidence from memory. Port hints never become observed
service identities. ACK `unfiltered` is not counted as open, and UDP/FIN silence
retains `open|filtered` uncertainty. Unknown identities are clearly labeled.
An open port alone does not establish a vulnerability.

The report currently excludes timestamps, full target scope, raw banners,
request/reply bytes, structured HTTP/RPC evidence, per-port error details and
timings. These remain in memory where available; the Markdown file cannot
recreate the complete assessment. With `--ai`, a separate interpretation section
is appended after the measured report is saved and before the next target starts.
The same AI result supplies both console and Markdown without duplicate provider
requests. Actual retrieved sources, research notes, and local advisory candidates
are included. AI failure produces an unavailable status and leaves measurements
intact; when disabled, the report states that AI was not requested. An interrupted
or failed append can leave incomplete interpretation text, while the initial
measured section remains. AI conclusions remain separate from observations;
no new AI probing or attack execution is added.

Existing files are never overwritten. Detected write failures close the file and
attempt to remove incomplete output; cleanup failure is included in the error.
Syntax errors exit 2. Invalid directories and saving errors exit 1. On a saving
error, measured results are still printed, later targets are not attempted, and
earlier reports remain intact. The successful scan result stays in memory as a
completed target; a report-writing failure does not change its measured states.
