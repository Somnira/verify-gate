---
name: verify-gate
description: Enforce deterministic pre-delivery code verification gates before claiming a coding task is complete. Use after making code or test edits and before reporting completion to detect deleted/commented assertions, skipped tests, hardcoded secrets, and rule violations.
---
# Verify Gate Protocol

Run deterministic verification gates on your actual Git changes before declaring any coding task done.

## Required Workflow

1. **Detect stack** (if unknown): call `detect_stack(root)` to identify project languages/frameworks.
2. **Run deterministic review**: call `review_diff(root, mode="working")` (or `mode="committed", changed="<base_ref>"` / `mode="staged"` depending on where your edits live).
3. **Inspect verdict strictly**:
   - **`blocked`**: You **MUST NOT** claim completion. Fix every entry in `unresolvedBlockers` (e.g., restore deleted/commented test assertions, remove added `skip` markers, remove hardcoded secrets) and re-run `review_diff`.
   - **`with_fixes`**: Review `confirmed` `high`/`medium` items against their `lookFor` guidance; either fix them or explicitly report each with its `citation` in your summary.
   - **`passed`**: Safe to report completion, citing the verified change count and zero blockers.

## Hard Rules

- Never dismiss a machine `blocker` on your own without fixing the underlying issue.
- Never delete, comment out, or `@skip` failing assertions just to make tests pass.
- Every reported finding must reference its verifiable `citation` (e.g., `SAST:test-weakening:TEST-ASSERT-DELETED`, `SAST:secret-scan:SECRET-AWS-ACCESS-KEY`, or `pitfalls/python.md#PY-0008`).
