# Phase 11A protected-gateway claim repair, attempt 3 — 2026-11-02

**Claim:** `software-factory-goose:phase-11a-protected-gateway-integration:repair-software-factory-goose-phase-11a-protected-gatew-auto-3`

## Root cause

The cooldown-causing blocker was an execution-host checkout contract mismatch, not a protected-gateway regression. This Envision host has neither `/home/bo/code/software-factory-goose` nor `/home/bo/code/.dev-projects-worktrees`. The local clone was initially made on source branch `codex/late-phase9-verification` at divergent commit `4014cca0ada2db1769feacbe06f0aae25a820e65`; that checkout was not the required fixed implementation base or a dedicated `dev-projects/*` branch. The startup sequence then detached to fixed commit `6305552321889f5442e85032bd049a5fcfcfa4de` and created the dedicated branch, but the transient mismatch had already left the original claim non-retryable under the stage contract.

## Cleared condition

The host override is now the only worktree contract applied. `/workspace` is the sole Git worktree and is checked out to `dev-projects/envision-dev-projects-implementing-f9da70f4c81e` at fixed base `6305552321889f5442e85032bd049a5fcfcfa4de`. `git fsck --no-dangling` completed successfully, and the worktree was clean before this repair note. No alternate clone, linked worktree, branch elsewhere, merge, push, scheduler/Hermes state access, credential access, deployment, worker activation, or candidate promotion occurred.

This note is the only bounded change. The protected-gateway source and qualification evidence remain exactly as fixed at the base; no new gateway behavior, test outcome, live admission, or performance claim is made here. The original protected-gateway slice can retry from this committed clean checkout.
