# Phase 11A protected-gateway qualification matrix

This matrix consolidates the bounded synthetic qualification available in this
checkout. It is not production admission, provider qualification, or a paired
performance result.

| Boundary | Synthetic invariant under test | Qualification result |
|---|---|---|
| Protected capture admission | Exact capture roles are enforced across broker, gateway, collector, Root and worker identities; an open root is required before closure; acquisition is single-use; malformed/tampered requests and unknown acknowledgements cannot rearm or retry. | **Pass** — gateway custody/transport fixtures |
| Gateway request custody | Reserved calls bind the exact owner, attempt, sequence, request hash/size, route, tariff, mode and lease before the one-use root is armed; forged or expired inputs leave no root. | **Pass** — protected gateway transport fixtures |
| Service guard | Readiness binds every saved intent field plus PID, invocation and cgroup identity; the guard is outside owner/worker subtrees; policy has no restart or owner-lifetime dependency; unknown PID1 acknowledgement and missing readiness prevent dispatch/mutations. | **Pass** — synthetic service-guard fixtures |
| Paid benchmark execution | The only monetary approval on file is the explicit $5 UTC-day/$0.75 permanent-task cap approval. It does not authorize execution: the candidate is disabled and unregistered, all-path charge bounds remain mandatory, and live admission denies before launch or inference while production custody is unverified. | **Intentionally blocked** — 0/120 paid attempts |

Qualification commands run from the repository root:

- `python3 -m unittest discover -s clean-room/crates/execution/harness -p test_gateway_*.py` — **14 tests, 0 failures/errors, OK**.
- `python3 -m unittest discover -s clean-room/crates/execution/harness -p test_*guard*.py` — **14 tests, 0 failures/errors, OK**.

The passing rows establish only the listed in-process/synthetic contracts. They
do not execute a real provider, create production ingress/bootstrap/current-route
custody, qualify cross-UID loss cases or establish provider charge bounds. No
candidate activation, route change, benchmark attempt or production mutation
occurred. Further paid work requires a distinct explicit operator spend approval
plus every existing launch, custody, complete-usage, charge-bound, evaluator and
permanent-cap gate; the candidate remains disabled.
