# Assessment record: first implementation step

The first harness building block is a record of what rmap was asked to scan,
what actually ran, and what it observed. The data structures are defined in
`src/model/assessment.rs`. Normal scanning initializes one in-memory run record
before the target loop. Target execution capture, export, import, policy
evaluation, a check runner, and additional AI workflows are not implemented.

`mapper::assessment::map_assessment_settings` now converts validated CLI settings
into the typed snapshot, with offline tests for resolved scope, ordering,
methods, defaults, and conversion errors. `assessment::start_assessment` now
returns an in-memory record with a UUID v4 run identifier, compiled package
version, start timestamp, and settings. Revision and finish time are absent,
and target execution records start empty. The scan path calls it once per run
and propagates initialization errors before scanning. The record stays local
to the run and is not saved or displayed; per-target capture and lifecycle
completion remain future steps.

Before each target scan, `start_target_assessment` creates a local record with
its address and start time. Results start empty, and finish time, effective
worker limit, and error are absent. Results are not yet moved into this record,
and the record is not yet retained in the parent assessment.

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
limit. `None` means the effective limit was not recorded; never substitute the
requested limit and present it as measured execution metadata.

Existing `ScanResult` values remain the observations. Do not invent another
port-state enum or copy only the console table. Keep every collected result,
including closed ports, uncertain states, local failures, raw banner bytes,
service information, diagnostics, and timings. Console filtering affects
presentation only. SYN, ACK, and FIN remain methods over TCP; the existing
model preserves that distinction.

## Completion, errors, and timestamps

A missing finish timestamp means completion has not been recorded. It does
not establish success. A target-level error records failures that prevent or
abort that target's scan; individual probe failures stay in their ScanResult.
A target in the requested scope with no recorded target assessment has no
recorded execution evidence. It must not be interpreted as scanned, closed,
or compliant with any policy.

Use `SystemTime` for wall-clock context. Preserve the scanner's existing
monotonic elapsed measurements instead of calculating port durations by
subtracting wall-clock timestamps. Wall clocks can change during a run.
Initialization captures run and target start timestamps. Target finish times
and record lifecycle completion are not implemented yet.

The model intentionally owns its existing results. Later wiring should move
them into the record and borrow them for reporting and AI, avoiding an extra
copy of every banner. AI interpretation and derived findings remain separate
from measured evidence. The record has no provider credentials or environment
configuration; raw target responses may themselves contain sensitive data and
need appropriate handling when persistence or sharing is added.

## Small next tasks

1. Define how run completion and interruptions are retained; keep revision
   unknown unless supplied reliably.
2. Record each target's start, completion, and target-level failures without
   replacing or filtering its existing observations.
3. Expose the actual effective concurrency from the scheduler without
   recomputing it afterward, and attach all results to the correct target.
4. Pass borrowed recorded results into existing reporting and optional AI.
5. Test hidden outcomes, target-level failures, concurrency reductions,
   multiple targets, incomplete records, and preserved banner bytes.

No new CLI options, serialization format, or file persistence are introduced
in this step. Define a versioned export format when persistence is implemented.
Structured checks, findings, and attack-surface analysis follow once capture
works. Multi-position comparisons, segmentation policies, OS fingerprinting,
and vulnerability research remain separate later tasks.
