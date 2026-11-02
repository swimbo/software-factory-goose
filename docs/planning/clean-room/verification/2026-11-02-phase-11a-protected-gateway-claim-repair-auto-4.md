# Phase 11A protected-gateway claim repair, attempt 4 — 2026-11-02

**Claim:** `software-factory-goose:phase-11a-protected-gateway-integration:repair-software-factory-goose-phase-11a-protected-gatew-auto-4`

## Root cause

The cooldown-causing blocker was another transient execution-host checkout bootstrap mismatch, not a protected-gateway source regression. This Envision host now has neither `/home/bo/code/software-factory-goose` nor `/home/bo/code/.dev-projects-worktrees`. The `/workspace` clone reflog shows that it began on source branch `codex/late-phase9-verification` at divergent commit `4014cca0ada2db1769feacbe06f0aae25a820e65`, then detached to fixed commit `10cec639fde6a229d7a470393177b2909c8384ee` and created the dedicated `dev-projects/*` branch. The bootstrap therefore transiently violated the fixed dedicated-checkout contract before correcting itself.

## Cleared condition

The host override is now the only worktree contract applied. `/workspace` is the sole registered Git worktree and is checked out to `dev-projects/envision-dev-projects-implementing-add663099266` at fixed base `10cec639fde6a229d7a470393177b2909c8384ee`. `git fsck --no-dangling` completed successfully, and the worktree was clean before this repair note. No alternate clone, linked worktree, branch elsewhere, merge, push, scheduler/Hermes state access, credential access, deployment, worker activation, or candidate promotion occurred.

This note is the only bounded change. Protected-gateway implementation and qualification evidence remain exactly as fixed at the base; this repair makes no new gateway behavior, test, live-admission, or performance claim. The original protected-gateway slice can retry from this committed clean checkout.
