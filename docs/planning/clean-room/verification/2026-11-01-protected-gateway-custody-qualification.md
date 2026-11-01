# Protected gateway custody qualification checkpoint

The broker-side gateway transport now derives the expected reserved-call identity from the exact attempt ID and sequence before it arms a one-use capture root. A sequence-mismatched but syntactically valid call ID is rejected before acquisition state is created. This closes the direct reserved-dispatch seam to a caller-selected call identity; it does not add production ingress, provider authority, retries or launch authority.

Non-paid qualification on this isolated checkout:

- `python3 -m unittest discover -s clean-room/crates/execution/harness -p test_gateway_*.py` — **14 tests, 0 failures/errors, OK**.
- `python3 -m unittest discover -s clean-room/crates/execution/harness -p test_*guard*.py` — **14 tests, 0 failures/errors, OK**.
- `python3 -m py_compile clean-room/crates/execution/harness/gateway_custody.py clean-room/crates/execution/harness/gateway_transport.py clean-room/crates/execution/harness/linux_service_guard.py clean-room/crates/execution/harness/protected_goose_runtime.py` — **exit 0**.

These are in-process unit/protocol checks. They do not execute Linux cross-UID listeners, mutate production leases or wallets, invoke Bifrost or a model provider, establish production bootstrap/current-route custody, or qualify owner-outage, unknown-Docker, daemon or host loss. Affordable provider-supported pre-dispatch bounds for every rendered input/output/reasoning/retry/fee path remain absent. Paid/live benchmark attempts remain **0/120**; the candidate stays disabled. The $5 UTC-day and $0.75 permanent-task caps, no-refund/unknown-dispatch rules and independent paired acceptance gates remain unchanged.
