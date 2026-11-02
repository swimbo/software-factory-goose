# Phase 11A protected-gateway claim repair — 2026-11-02

**Claim:** `software-factory-goose:phase-11a-protected-gateway-integration:repair-software-factory-goose-phase-11a-protected-gatew-auto-2`

## Root cause

The cooldown-causing condition was an execution-host/worktree contract mismatch, not a protected-gateway source failure. This Envision host has neither `/home/bo/code/software-factory-goose` nor `/home/bo/code/.dev-projects-worktrees`. The isolated clone in `/workspace` was initially checked out from the source branch and then moved to detached fixed commit `c9709681bff9e52f1b134713f21ec9ec38436660`, leaving the stage without the required dedicated `dev-projects/*` checkout at that moment.

## Cleared condition and retry state

The host override is now honored exactly: `/workspace` is the sole Git worktree, and its checked-out branch is `dev-projects/envision-dev-projects-implementing-314ce249ae65`. The branch was clean at fixed base `c9709681bff9e52f1b134713f21ec9ec38436660`; this repair advances that base only with this note. No alternate clone, linked worktree, branch elsewhere, merge, push, scheduler/Hermes state access, credential access, deployment, worker activation, or candidate promotion occurred.

The original protected-gateway slice can retry from this committed, clean checkout. Gateway implementation and qualification state remain exactly as recorded at the fixed base; this note does not claim any new gateway behavior or test result.
