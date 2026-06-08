Solen: Sprint Plan Checklist

### Sprint 0 — Foundations (0.5 week)
- Goal: Baseline repo, runtime, CLI, default lightweight model
- Scope
  - [x] Repo scaffold
  - [x] Cross-platform collectors
  - [x] Feature assembly
  - [x] CLI entrypoint
  - [x] JSON weights model
  - [x] Logging to `~/.solen/logs.jsonl`
- Deliverables
  - [x] `solen_agent/*`
  - [x] `apps/agent/models/weights.json`
  - [x] `README.md`
  - [x] `STEP_BY_STEP.md`
- Acceptance
  - [x] Runs on macOS/Windows/Linux with `--once`
  - [x] Logs appear in `~/.solen/logs.jsonl`

### Sprint 1 — Auto-update & Config (1 week)
- Goal: Fault-tolerant updater and deterministic config behavior
- Scope
  - [x] Resumable downloads with checksum verification and atomic swap
  - [x] Backoff with jitter, max attempts, and partial file cleanup
  - [x] Config precedence: env > file > defaults; optional hot-reload
  - [x] Version pinning and rollback to previous model
- Deliverables
  - [x] Updater with resume + atomic write
  - [x] Config schema and precedence tests
  - [x] CLI rollback command
- Acceptance
  - [x] Interrupted download resumes and passes checksum
  - [x] Atomic swap prevents partial model loads
  - [x] Config tests cover precedence and edge cases
  

### Sprint 2 — Packaging & Services (1 week)
- Goal: Reliable packaging and service lifecycle
- Scope
  - [x] PyInstaller builds (macOS/Linux/Windows) with health checks
  - [x] Proper signal handling and graceful shutdown
  - [x] Log rotation and secure file permissions
- Deliverables
  - [x] Build scripts and service configs (launchd/systemd/Task Scheduler)
  - [x] Startup/shutdown verification script
  - [x] Packaging instructions
- Acceptance
  - [x] Single-file binaries start/stop cleanly across OSes
  - [x] Service restarts without state corruption; health logged

### Sprint 3 — Telemetry & Integrations (1 week)
- Goal: Robust optional telemetry with safe failure modes
- Scope
  - [x] Pluggable exporters (file/syslog/HTTPS) with batching and backpressure
  - [x] Retries with jitter and circuit breaker
  - [x] Schema versioning and redaction filters
- Deliverables
  - [x] Exporter interfaces and implementations
  - [x] Config toggles and documentation
  - [x] Load test report
- Acceptance
  - [x] Telemetry loss does not affect detection outcomes
  - [x] Backoff and circuit breaker verified under failure

### Sprint 4 — Monitoring & Drift (1 week)
- Goal: Operable runtime with actionable signals
- Scope
  - [x] Metrics for inference latency, throughput, queue size, CPU/mem
  - [x] Feature/population drift jobs with baseline windows
  - [x] Alert thresholds and runbooks
- Deliverables
  - [x] Metrics exporter and dashboards
  - [x] Drift detection job and thresholds
  - [x] Alert wiring (webhook/email/syslog)
- Acceptance
  - [x] Synthetic drift triggers alerts
  - [x] Dashboards expose KPIs and SLOs

### Sprint 5 — Detection Quality v1 (1 week)
- Goal: Deterministic, low-overhead feature extraction
- Scope
  - [x] OS-specific collectors with consistent field names across OSes
  - [x] Unit tests with fixtures for macOS/Windows/Linux
  - [x] Per-feature performance budgets (CPU/memory)
  - [x] Explanation rendering for top contributing signals
- Deliverables
  - [x] Updated `features.py` and collectors
  - [x] Cross-OS fixtures and tests
  - [x] Explanation renderer
- Acceptance
  - [x] p95 feature extraction latency within budget on reference hardware
  - [x] Explanations list top N signals for flagged events

### Sprint 6 — Data & Training Pipeline v1 (1-2 weeks)
- Goal: Reliable, validated data and reproducible training/export
- Scope
  - [ ] Deterministic ingestion with content hashing and deduplication
  - [ ] Schema validation and drift checks in CI
  - [ ] PII scrubbing transformations with test fixtures
  - [ ] Snapshotting datasets for exact reproducibility
  - [ ] Seeded training and pinned dependencies
  - [ ] Dataset hashing and deterministic train/validation split
  - [ ] Metrics JSON schema and export
- Deliverables
  - [ ] Ingestion scripts with hashing and dedupe
  - [ ] Validation jobs and CI wiring
  - [ ] Snapshot manifests and loader utilities
  - [ ] Updated `training/train.py` and Make target
  - [ ] `apps/agent/models/weights.json` and `apps/agent/models/metrics.json`
  - [ ] Repro steps documented
- Acceptance
  - [ ] Invalid rows are rejected; CI fails on schema drift
  - [ ] Snapshots reproduce identical training inputs
  - [ ] Same inputs produce identical weights/metrics hashes
  - [ ] Export is compatible with runtime loader



### Sprint 8 — Enterprise-grade Runtime (1-2 weeks)
- Goal: Production-grade inference performance, reliability, and operability
- Scope
  - [ ] Thread-safe inference with bounded queues and backpressure
  - [ ] Optional micro-batching and result caching on hot paths
  - [ ] Deterministic outputs across OS/CPU; numeric stability checks
  - [ ] SLA-aware timeouts and graceful degradation paths
  - [ ] Configurable concurrency, batch size, and resource limits
- Deliverables
  - [ ] Inference runner with queue/batching and shutdown handling
  - [ ] Profiling report with tuning knobs documented
  - [ ] Golden input corpus and offline/online parity tests
- Acceptance
  - [ ] Meets p95 latency and throughput targets on reference hardware
  - [ ] Parity tests pass across macOS/Windows/Linux under load

### Sprint 9 — Security & Hardening (1 week)
- Goal: Minimize attack surface and enforce invariants
- Scope
  - [ ] Least-privilege runtime and file permissions
  - [ ] Strict input validation and bounds checks
  - [ ] CPU/memory caps with watchdogs
- Deliverables
  - [ ] Automated checks for performance budgets
  - [ ] Security checklist and mitigations
- Acceptance
  - [ ] Exceeding budgets triggers throttling, not crashes
  - [ ] Tampered or invalid model files are rejected

### Sprint 10 — Detection Quality v2: On-device GBDT (1-2 weeks)
- Goal: Upgrade on-device model to a compact GBDT ensemble with dual-loader and explainability
- Scope
  - [ ] Define model v2 JSON schema for trees (feature, threshold, left/right, value)
  - [ ] Implement pure-Python evaluator `solen_agent/core/gbdt.py` with unit tests
  - [ ] Update runtime loader to support v1 logistic and v2 GBDT (dual-load + rollback)
  - [ ] Train small GBDT (e.g., 50 trees, depth 3–4) with seeded CV; calibrate threshold
  - [ ] Optional float16 quantization and size budget checks
  - [ ] Basic explainability (feature gain/usage or tree path summary)
- Deliverables
  - [ ] `gbdt.py` evaluator and tests; updated loader and CLI reporting of model version
  - [ ] Training export for v2 (JSON), metrics JSON, and comparison report vs v1
  - [ ] Rollback/A-B switch instructions and safety checklist
- Acceptance
  - [ ] Meets p95 inference latency budget on reference hardware (target ≤ 5 ms)
  - [ ] Accuracy uplift vs v1 on holdout; thresholds documented
  - [ ] Dual-load and rollback verified end-to-end

### Sprint 11 — Performance & Scale (1 week)
- Goal: Validated performance envelope and tuning guidance
- Scope
  - [ ] Benchmark harness across OSes and workloads
  - [ ] CPU/memory SLOs and endurance testing
  - [ ] Stress tests for long uptimes and high churn
- Deliverables
  - [ ] Bench results and tuning recommendations
  - [ ] Documented SLOs and budgets
- Acceptance
  - [ ] Meets SLOs on representative hardware (throughput ≥ 10 inferences/sec; endurance ≥ 7 days)

### Sprint 12 — Reliability & Rollout (1 week)
- Goal: Safe deployments and recoverability
- Scope
  - [ ] Remote config and kill-switch
  - [ ] Staged/canary model rollout with rollback
  - [ ] Health probes and self-healing restarts
- Deliverables
  - [ ] Remote config store and client
  - [ ] Rollout process and tooling
- Acceptance
  - [ ] Canary rollout validated end-to-end with rollback

### Sprint 13 — Security & Resilience (1-2 weeks)
- Goal: Hardened runtime and build pipeline
- Scope
  - [ ] SBOM generation and dependency scanning in CI
  - [ ] Secrets via environment/OS keychain; no plaintext storage
  - [ ] TLS for remote endpoints and integrity checks
  - [ ] Tamper-evident audit logs
- Deliverables
  - [ ] SBOM generation and CI gate
  - [ ] Secrets integration documentation
  - [ ] Audit log format and storage policy
- Acceptance
  - [ ] CI fails on known vulnerabilities
  - [ ] Secrets never written to disk in plaintext

### Sprint 14 — Enterprise Integrations (1 week)
- Goal: Interoperability with enterprise observability stacks
- Scope
  - [ ] Connectors for Splunk, Elastic, Sentinel (toggleable)
  - [ ] Windows Sysmon event mapping (optional)
  - [ ] OpenTelemetry (OTLP) metrics exporter
- Deliverables
  - [ ] Connectors and configuration
  - [ ] Integration docs and examples
- Acceptance
  - [ ] Data visible in chosen SIEM with correct schema

### Sprint 15 — Behavioral Anomaly Detection v1 (1 week)
- Goal: Add optional unsupervised detector for novelty/drifted behavior
- Scope
  - [ ] Train Isolation Forest (or similar) offline; export compact JSON
  - [ ] Reuse evaluator pattern to score anomaly on-device with config toggle
  - [ ] Combine with main model (score fusion and thresholds); log separate reasons
- Deliverables
  - [ ] Anomaly evaluator and schema; config flags and docs
  - [ ] Report on precision of anomaly alerts and guidance for triage
- Acceptance
  - [ ] No material regression in latency; alerts intelligible with examples

### Sprint 16 — Sequence/Graph Features v1 (1-2 weeks)
- Goal: Capture lightweight short-horizon behavior (process lineage, event n-grams)
- Scope
  - [ ] Add minimal sequence features (e.g., short n-grams of process/command events)
  - [ ] Optional parent-child graph stats (degree, rare parent chains) within tight CPU/mem budgets
  - [ ] Integrate features into GBDT training/export and runtime extraction
- Deliverables
  - [ ] Collector updates with budgets; updated feature list and docs
  - [ ] Evaluation showing incremental lift and resource impact
- Acceptance
  - [ ] Feature budgets respected; measurable accuracy gain on validation

### Sprint 17 — Optional Cloud Assist Hook (1 week)
- Goal: Pluggable path for heavier analysis/reputation without blocking on-device detection
- Scope
  - [ ] Async HTTP hook with durable queue and backoff; off by default
  - [ ] Privacy controls/redaction; sampling limits; clear SLOs/timeouts
  - [ ] Minimal reputation check example and response mapping
- Deliverables
  - [ ] Client module, config, and operational docs
  - [ ] Safety tests to ensure on-device detection remains primary and non-blocking
- Acceptance
  - [ ] Network failures do not impact on-device outcomes; hook passes security review

### Backlog (future)
- [ ] Windows code-signing/SmartScreen, macOS notarization
- [ ] Local rule engine (YARA/IOC) as optional module
- [ ] UI tray app for status and quick actions

### Definition of Done (each sprint)
- [ ] Tests or manual validation steps documented
- [ ] Docs updated (`README.md`/`STEP_BY_STEP.md`)
- [ ] No new lint errors; baseline run passes on macOS, Windows, Linux

