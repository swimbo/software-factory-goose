# Phase 11A protected-gateway claim repair, attempt 12 — 2026-11-05

**Claim:** `software-factory-goose:phase-11a-protected-gateway-integration:repair-software-factory-goose-phase-11a-protected-gatew-auto-12`

## Root cause

The cooldown-causing blocker was another transient execution-host checkout bootstrap mismatch, not a protected-gateway source regression. This Envision host has neither `/home/bo/code/software-factory-goose` nor `/home/bo/code/.dev-projects-worktrees`. The `/workspace` reflog shows that bootstrap cloned source branch `codex/late-phase9-verification` at divergent commit `4014cca0ada2db1769feacbe06f0aae25a820e65`, detached to fixed commit `fb7f6f48ef5cf8be3db4b522489575a37ccae428`, and only then created the dedicated `dev-projects/*` branch. That initial clone state did not satisfy the dedicated fixed-base checkout contract.

## Cleared condition

The host override is now honored: `/workspace` is the sole Git worktree and is checked out to `dev-projects/envision-dev-projects-implementing-72b3a81f2637` at fixed base `fb7f6f48ef5cf8be3db4b522489575a37ccae428`. `git fsck --no-dangling` passed, and the worktree was clean before this repair note. No alternate clone, linked worktree, branch elsewhere, merge, push, scheduler/Hermes state access, credential access, deployment, worker activation, or candidate promotion occurred.

This note is the only bounded change. Protected-gateway implementation and qualification evidence remain exactly as fixed at the base; no new gateway behavior, test, live-admission, or performance result is claimed. The original protected-gateway slice can retry from this committed clean checkout.

## Envision implementation retry — 2026-11-06

The paragraphs above record the earlier attempt. This retry started at observed
HEAD `c716e3444601abce3aadf9d27c188fb615a44fed` on
`dev-projects/envision-dev-projects-implementing-77dd8f70add5` in `/workspace`.
`git worktree list --porcelain` confirmed this is the sole registered worktree;
`git status --short --branch` showed no file changes, and
`git fsck --no-dangling` exited 0. The execution-host override uses this existing
checkout, so the historical checkout-bootstrap mismatch is currently cleared.
This establishes local checkout readiness for another attempt, not NUC receipt
acceptance or clearance of the review gate.

The prior standards-review blocker was reproduced: from `clean-room/`,
`cargo fmt --all -- --check` exited 1. It requires import ordering and multiline
formatting in `crates/control-plane/examples/sdk5_discovery_fixture.rs`, and
module ordering in `crates/control-plane/src/lib.rs`. Both files are unchanged
from fixed base `fb7f6f48ef5cf8be3db4b522489575a37ccae428`. This is a source
formatting failure, distinct from the historical checkout-bootstrap mismatch.

The retry instruction requires the full base-to-head changed-file list to contain
only this repair note. Correcting the two Rust files would violate that explicit
constraint. They were left unchanged; the formatting blocker remains open and
this implementation retry is blocked. A subsequent authorized slice must permit
the two formatting changes before the standards gate can pass. The remaining
README verification commands were not run after this failure; no passing result
is claimed for them. The declared Git status check and repository integrity
check establish that the checkout itself can be retried.
