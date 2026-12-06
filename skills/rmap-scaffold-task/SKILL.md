---
name: rmap-scaffold-task
description: "Start an rmap feature branch and define Rust function signatures, modules, and necessary imports for a learning task. Use for requested scaffolding; leave core scan, parsing, and AI logic to the owner unless explicitly delegated."
---

# Start and scaffold an rmap task

Read root `AGENTS.md`, the working tree, and relevant callers/models before edits.
Infer the repository root from Git, not an absolute laptop path. Never inspect `.env`
or credentials. Creation of this skill alone does not request a branch or code change.

For an invoked task:

1. Inspect status, current branch, remotes, and existing skeletons. Fetch `main`
   when available. Start an appropriately named feature branch from current main
   if clean; preserve an existing task branch rather than branching needlessly.
   With unrelated edits, use an isolated worktree or preserve them explicitly;
   never reset, silently stash, or discard work to obtain a clean branch.
2. Explain the next small learning step and identify its existing extension point.
   Define only the requested functions/types. Borrow existing settings and results
   where practical; reuse mappers/helpers and keep protocol-specific decisions separate.
3. Add compiling signatures, module declarations, and only required imports. A
   definition-only request is not permission to implement core logic. If Rust needs
   a body, use an explicit unfinished error for fallible operations, never false
   success, `todo!()`, or `unimplemented!()`. Explain that it is not implemented.
4. Keep each function responsible for one coherent operation. Avoid frameworks,
   speculative abstractions/dependencies, unused future imports, and broad lint suppression.
   Remove temporary dead-code expectations when wiring consumers.
5. Run formatting and relevant checks with the pinned toolchain. Do not scan a
   target or call AI. Report changed files, validation, and the next step for the owner.

Stop at scaffolding. Do not commit, push, open/merge PRs, or release unless the
current user request also authorizes those actions. If tools or Git access fail,
keep the completed local work and report the exact remaining operation.
