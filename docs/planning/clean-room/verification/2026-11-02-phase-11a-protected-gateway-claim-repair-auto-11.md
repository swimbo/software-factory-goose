# Phase 11A protected-gateway claim repair, attempt 11 — 2026-11-02

**Claim:** `software-factory-goose:phase-11a-protected-gateway-integration:repair-software-factory-goose-phase-11a-protected-gatew-auto-11`

## Root cause

The cooldown-causing blocker was another transient execution-host checkout bootstrap mismatch, not a protected-gateway source regression. This Envision host has neither `/home/bo/code/software-factory-goose` nor `/home/bo/code/.dev-projects-worktrees`. The `/workspace` reflog shows that bootstrap cloned source branch `codex/late-phase9-verification` at divergent commit `4014cca0ada2db1769feacbe06f0aae25a820e65`, detached to fixed commit `37539ffd8f8b9b21fad07c9ed770359d18ada281`, and only then created the dedicated `dev-projects/*` branch. That initial clone state did not satisfy the dedicated fixed-base checkout contract.

## Cleared condition

The host override is now honored: `/workspace` is the sole registered Git worktree and is checked out to `dev-projects/envision-dev-projects-implementing-71197860c4c1` at fixed base `37539ffd8f8b9b21fad07c9ed770359d18ada281`. `git fsck --no-dangling` passed, and the worktree was clean before this repair note. No alternate clone, linked worktree, branch elsewhere, merge, push, scheduler/Hermes state access, credential access, deployment, worker activation, or candidate promotion occurred.

This note is the only bounded change. Protected-gateway implementation and qualification evidence remain exactly as fixed at the base; no new gateway behavior, test, live-admission, or performance result is claimed. The original protected-gateway slice can retry from this committed clean checkout.
