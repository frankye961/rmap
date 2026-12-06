---
name: rmap-review-pr
description: "Review an rmap change, validate it, commit its files, push its branch, and create or update a PR when the user requests publication. Do not merge or release as part of this workflow."
---

# Review, commit, push, and open an rmap PR

Read root `AGENTS.md` and verify current authorization. A review-only request
authorizes review, not Git publication. An explicit commit/push/PR request already
provides permission; do not ask for it again. Do not read `.env` or credentials.

1. Inspect status, branch, remote, and complete task diff including untracked
   source files. Preserve unrelated edits and generated `reports/`. If on main,
   create an appropriate task branch. Do not force-push or rewrite published history.
2. Review correctness, uncertainty labels, ownership, error propagation, result
   preservation, and separation of measured/AI data. Fix small authorized issues;
   do not replace the owner's learning logic with an unsolicited implementation.
3. Add meaningful regression tests when behavior needs coverage. Run formatting,
   relevant tests, Cargo check, and strict all-target Clippy; use the repository's
   documented checks and a release build when appropriate. No live scans or AI requests.
   State the actual toolchain and any unavailable checks. Do not claim passing
   validation if blocked or failed.
4. Stage explicit task paths and inspect the staged diff. Never stage credentials,
   report artifacts, build output, or unrelated changes. Commit with a concrete
   message and push the task branch without replacing remotes.
5. Inspect existing PRs before creating another. Create/update the intended PR
   against main with final behavior, limits, and actual validation. For multiline
   bodies use structured arguments or `gh ... --body-file`. If editing through
   `gh pr edit` fails, GitHub's PR PATCH endpoint is a suitable fallback.
6. Verify remote head/PR URL and report the commit, branch, PR, checks, and any
   remaining findings. A new task supersedes stale descriptions; rewrite the title
   and body around the final diff, not conversational history.

Do not merge or release. If authentication/network/approval is unavailable, stop
the affected publication step, retain local work, and accurately report what did
and did not succeed. Before retrying, read remote state to avoid duplicate PRs.
