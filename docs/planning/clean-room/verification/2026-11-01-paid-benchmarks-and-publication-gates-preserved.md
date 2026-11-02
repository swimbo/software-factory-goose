# Paid benchmark and publication gate preservation verification

**Success metric:** `paid_benchmarks_and_publication_gates_preserved`

**Reviewed base:** `8b7e075d20992a8e27895a4c65a16189afa71c37`

**Result: satisfied as a preservation metric.** The recorded evidence shows
that the paid benchmark remains intentionally blocked at 0/120 attempts, the
candidate remains disabled, the monetary and admission prerequisites remain
binding, and source publication remains a preservation/audit action rather
than deployment, activation, promotion, or benchmark qualification.

This is not a claim that the 120-attempt benchmark, paired performance gate,
production launch, or candidate promotion has passed. Those gates deliberately
remain incomplete.

## Evidence mapping

All paths below are relative to the repository root. This report was produced
by reviewing those committed records; it did not run a workflow, contact a
provider, mutate production state, or create a benchmark attempt.

| Required preservation | Concrete recorded evidence | Finding |
|---|---|---|
| Paid execution remains unauthorized and unexecuted | `docs/planning/clean-room/verification/2026-11-01-phase-11a-qualification-matrix.md` records the paid-benchmark row as **Intentionally blocked — 0/120 paid attempts**, with the candidate disabled and unregistered. It further states that the existing $5 UTC-day/$0.75 permanent-task approval does not authorize execution and that paid work needs a distinct explicit operator spend approval plus launch, custody, complete-usage, charge-bound, evaluator, and permanent-cap gates. | Preserved |
| Spend caps and live counts remain exact | `docs/planning/clean-room/verification/2026-10-30-harness-runtime-runner.json` records `candidate_enabled: false`, `required_live_runs: 120`, `completed_live_runs: 0`, and approved caps of 5,000,000 micro-USD per UTC day and 750,000 micro-USD per permanent task. `docs/planning/clean-room/verification/2026-10-31-harness-charge-preflight.json` repeats the caps and records zero paid inference calls. | Preserved |
| Charge-bound admission still denies paid dispatch | `docs/planning/clean-room/verification/2026-11-01-provider-envelope-recheck.json` records `status: no_supported_predispatch_envelope_established`, `paid_calls: 0`, `candidate_enabled: false`, and the retained route unchanged. `docs/planning/clean-room/verification/2026-10-31-harness-charge-preflight.json` records `admission: denied`, zero paid calls, no refunded charge reservation, and no production configuration change. | Preserved |
| Benchmark completion cannot be inferred from synthetic work | `docs/planning/clean-room/verification/2026-10-30-harness-runtime-runner.json` records status `incomplete`, zero of 120 live attempts, and the live paired performance gate as remaining. Its recorded synthetic rehearsal explicitly has `candidate_enabled: false` and a non-passing performance gate because the evidence is synthetic. Under the later accepted cost amendment in `docs/planning/clean-room/phase-11a-plan.md`, provider-confirmed debits remain a separate contract rather than a substitute for complete authenticated usage. | Preserved |
| Independent acceptance, baseline, and delivery gates remain closed | `docs/planning/clean-room/phase-11a-plan.md` requires all safety checks, independent paired acceptance, at least a 10% accepted-task cost improvement, no more than a 10% accepted-task elapsed-time increase, and retention of the active baseline until complete evidence passes. It also keeps Phase 11A incomplete and Phase 12 blocked while live admission is incomplete. `docs/planning/current-status.md` records the candidate as disabled and Phase 11A as a delivery prerequisite. | Preserved |
| Publication does not become runtime authority | `docs/planning/clean-room/verification/2026-10-31-source-publication-audit.md` and `docs/planning/clean-room/verification/2026-10-31-source-publication-audit.json` limit the publication scope to source publication only and explicitly state that it does not qualify or execute production transition, service activation, real inference, or candidate promotion. The JSON records both audited publication heads as remotely verified, including a non-force-push resolution after the gateway remote rejected a non-fast-forward update. | Preserved |
| Synthetic component qualification does not weaken the boundary | The Phase 11A qualification matrix distinguishes its passing synthetic capture, request-custody, and service-guard rows from the intentionally blocked paid row. It says those passing rows do not execute a real provider or establish production custody/charge bounds, and that no activation, route change, benchmark attempt, or production mutation occurred. | Preserved |

## Decision and limits

The metric is **currently satisfied**: every available record preserves the
paid-benchmark prohibition, caps, charge/admission prerequisites, independent
evaluation/performance gates, disabled-candidate state, and the
publication-without-promotion boundary.

The metric would be **unsatisfied** if any future change enabled the candidate,
started paid inference without the required approvals and bounds, relaxed the
caps, treated synthetic or incomplete observations as the 120-attempt result,
promoted publication into runtime authority, or unblocked Phase 12 before the
complete independent gate passed. No such change is present in the reviewed
evidence.
