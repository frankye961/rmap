---
name: rmap-release-major
description: "Prepare a major rmap release, merge the intended reviewed PR, and publish the version from the merged main commit when explicitly requested. Default to (X+1).0.0 unless the user supplies a version."
---

# Merge and publish an rmap major release

Read `AGENTS.md`, inspect Git/PR/release state, and verify current merge/release
authorization. Creating this skill is not authorization to execute it. If the user
already requested the complete workflow, proceed without repeated confirmation.

1. Establish the current version from Cargo and published tags/releases. Honor
   an explicit version; otherwise major increments X.Y.Z to (X+1).0.0. A major
   milestone does not justify claiming unimplemented features or production readiness.
2. Review the intended feature diff and remaining work before declaring it complete.
   Document changed behavior and compatibility/migration implications where relevant.
   Prepare Cargo version/lockfile, README/current-version examples, and release
   notes on the task branch. Retain historical release notes and known limits.
   Do not add unrelated features or read credentials.
3. Run repository formatting, tests, Cargo check, strict Clippy, registry-converter
   tests, release build, and the built `--help` check. Do not run live scans or AI.
   Record toolchain/validation accurately, including blocked checks.
4. Commit/push explicit task files and create/update the intended PR against main.
   Check its exact head, mergeability, required checks, and reviews. Never bypass
   branch protection or release while blocking required checks remain unresolved.
5. Merge the reviewed head, using a head-SHA guard when supported. Fetch main,
   fast-forward the local main or inspect an isolated checkout, and verify its
   merged tree matches the tested change. Never discard local edits or reports.
6. Only now create the tag/release, targeting the **full merged-main commit SHA**.
   Follow existing tag naming (currently bare versions) and release-title conventions.
   Check for existing tags/releases first: do not overwrite or recreate them blindly.
7. Verify PR merged status and that the tag, release target, and main commit agree.
   Report version, PR/release links, checks, and uncommitted artifacts left intact.

Never release from an unmerged feature branch, force-push, replace remotes, or
delete tags/releases without explicit authorization. On transient failures, read
remote state before retrying; stop if external state or authorization blocks
progress, preserving completed local work. No unrelated release should be modified.
