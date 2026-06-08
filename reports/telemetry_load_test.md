Telemetry Load & Resilience Test Report

Scope
- Validate batching, retries with jitter, and circuit breaker behavior.
- Ensure inference output continues when telemetry endpoints fail.

Environment
- Python 3.9+
- Local workstation (macOS)

Commands
- Load test (flaky success):
  - `python -m scenarios.s3_telemetry_load_test --seconds 10`
  - Expects a mix of 200/503 responses while client continues attempts.
- Resilience test (forced failure):
  - `python -m scenarios.s3_telemetry_resilience_check`
  - Exits 0 on success; checks both inference output and circuit breaker open logged.

Expected Outputs
- Inference: continues to print `proba` and `label` even when telemetry fails.
- Circuit breaker: `~/.solen/logs.jsonl` contains an error record with `kind="telemetry_circuit_open"` under persistent failure.

Notes
- Telemetry can be tuned via env vars: `SOLEN_TELEMETRY_*` (see README).
- No effect on detection outcomes is expected by design; telemetry is fire-and-forget with backpressure and dropping behavior.

