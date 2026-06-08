# Detection Hardening Roadmap

This document turns Solen from an **educational detection-and-visibility
baseline** into something closer to real endpoint protection. It is
organised around the five concrete weaknesses in today's detection path,
each mapped to the file that owns it, with a target design and a rough
effort estimate.

> **Scope.** This is about the *detection* quality of the agent. The
> backend/console side (triage, audit, risk scoring, live inspection) is
> already the strong half of the project and is out of scope here except
> where a new signal needs a new transport.

## Implementation status

All five sections below have landed. What that does and does not mean:

| § | Status | Notes / honest caveats |
| --- | --- | --- |
| 1 — Behavioural signals | **Done** | `exec_from_unusual_path`, `masquerade_count`, `encoded_cmdline_count`; collectors unified on a shared base. Heuristics, tuned for low FP — not exhaustive. |
| 2 — Real unsigned/hidden | **Done** | macOS uses real `codesign`; Linux/Windows use a writable-path/untracked proxy (no universal Linux signing). Hidden-file scan widened + recency/exec-scored. |
| 3 — Model fix | **Done** | Features standardized; `proc_count`/cpu/mem/uptime weights collapse to `|w|<0.1`; retrained over all 22 features; threshold calibrated. **Still trained on *synthetic* data** — it is honest about feature importance now, but real-world precision needs a labelled corpus. |
| 4 — Event-driven collection | **Done (two tiers)** | Unprivileged between-tick sampler PLUS a real Linux kernel source — `KernelProcEventSource` over the netlink process connector (`CN_IDX_PROC`) sees every fork/exec/exit as the kernel emits it (no sampling race). Selected by `SOLEN_EVENTS_SOURCE=auto\|kernel\|sampler`; falls back to the sampler without `CAP_NET_ADMIN`. Windows ETW / macOS ESF remain **scaffolds** (need a native/signed extension). |
| 5 — Auto-response | **Done** | Opt-in, dry-run-by-default, rate-limited, fully audited; reuses the probe actuator. Plus the agent now ships `severity`+drivers so `match_severity`/`match_driver` work end-to-end. |

## EDR-parity additions

A second build wave pushed toward how a real EDR actually works. Status,
honestly:

| Capability | Status | Notes / honest caveats |
| --- | --- | --- |
| Kernel-level eventing (Linux) | **Done, verified live** | netlink process connector; captures real fork/exec/exit. eBPF-LSM would add syscall-level enforcement; this connector is observe-only. |
| Layered detection — IOA rules engine | **Done** | 10 MITRE ATT&CK-mapped Indicator-of-Attack rules (T1059/T1105/T1036.005/T1055/…), emitted as their own alert events. A real EDR ships hundreds; this is a strong, readable starter set. |
| Memory-anomaly scanning | **Done** | `/proc/<pid>/maps` rwx / exec-anon / deleted-backed / temp-backed mappings (T1055/T1620). FP note: JIT runtimes (Node/JVM/browsers) produce executable-anon pages — needs process allowlisting to tune. |
| Threat-intel IOC matching | **Done** | Org-scoped sha256/domain/ip feed distributed to agents via ETag (like policy), matched against process hashes + outbound IPs. |
| Threat-intel **feed import** | **Done (format-driven)** | `POST /v1/admin/iocs/import` ingests **STIX 2.1 bundles or CSV** (any feed that exports those — abuse.ch/OTX/MISP — without a bespoke connector), tagged by `source`, with `replace` for clean re-syncs. **Live pulls from external feeds need egress** (blocked in this sandbox), so the parsers are the tested surface; a scheduled fetcher is a follow-up. Imported intel is **detect-only** (`enforce=False`) and never drives exec-blocking until an operator promotes it via `POST /v1/admin/iocs/{id}/enforce` — so a poisoned/over-broad feed can't block execution fleet-wide. Verified end-to-end: promote a hash → agent feed `enforce` subset → fanotify refuses the exec. |
| Threat-hunting query | **Done** | `/v1/admin/hunt` over the alert store with time/kind/severity/MITRE/text filters + facets. Hunts the alert history, not a full raw-event timeline. |
| Tamper **detection** | **Done (detect only)** | Userspace watchdog flags model-hash/perms/identity changes. **Not** tamper-*proofing* — that needs a protected service (Windows PPL) / signed driver. |
| Synchronous **exec prevention** (Linux) | **Done, verified live** | `FanotifyExecGuard` answers the kernel's `FAN_OPEN_EXEC_PERM` event and **DENYs `execve` of blocklisted paths + IOC-feed sha256 before the binary runs** (refused with `EPERM`). Real userspace-mediated kernel prevention; needs `CAP_SYS_ADMIN`, fails open, opt-in (`SOLEN_PREVENTION_ENABLED`). Not an eBPF-LSM, so it covers exec, not arbitrary syscalls / connection drops. |
| Synchronous prevention — pid-kill / connection / isolation | **Scaffold only** | `PreventionHook` ABC + `NoopPreventionHook` (records `prevention_would_block`). Blocking a specific running pid, dropping a SYN, or packet-isolating the host needs an eBPF-LSM / kernel module / minifilter driver. Response stays the async §5 probe path. |
| Windows ETW / macOS ESF sources | **Scaffold only** | Interface + platform wiring complete; the sources stay unavailable. Need a native consumer / signed system extension. |
| Retraining from production telemetry | **Done (semi-supervised)** | `POST /v1/admin/models/retrain` rebuilds the detector from real telemetry: features come from `inference` alerts (`payload.features`), and **labels are derived by corroboration** with the other engines — an inference tick is malicious if the same agent fired an IOA/IOC/memory hit within a co-occurrence window, benign on a host with zero hits, unlabeled in the ambiguous middle. Self-training folds the unlabeled pool in via high-confidence pseudo-labels. Stays pure-Python (no numpy/sklearn). Refuses to train below a label floor. The result is a **candidate** in a model registry; an operator must `promote` it (audited) before the agent's existing model-updater (`model_url` + `model_sha256`, atomic swap/rollback) pulls it from `GET /v1/agents/{id}/model` — so an automated pipeline never silently changes every agent's detector. Verified end-to-end in tests: corroborated corpus → candidate → promote → agent fetch (sha256 ETag). |
| ML on a real *globally*-labelled corpus | **Partial** | Retraining now runs on per-org corroborated telemetry (above), which removes the synthetic-only limitation for deployed fleets. A cross-customer / threat-actor-labelled corpus (and a scheduled auto-retrain + champion/challenger eval) is still future work. |

**Honest bottom line.** Solen now has multi-engine detection (model + IOA +
memory + IOC), real kernel-level *eventing* on Linux, MITRE-tagged alerts,
a threat-intel feed, an opt-in audited response loop, and threat-hunting —
the *architecture* of an EDR, mostly working. The hard limits that keep it
from being a drop-in commercial EDR are now narrower and explicit. Real
synchronous **exec** prevention has since landed on Linux (fanotify,
verified live). What genuinely remains out of reach in a userspace Python
agent: **a tamper-proof agent (Windows PPL / signed driver), in-kernel
enforcement beyond exec (pid-kill / connection-drop / packet isolation via
eBPF-LSM or a driver), live Windows/macOS kernel eventing (ETW consumer /
signed ESF system extension), and a real labelled-data + global-threat-intel
pipeline.** Those are platform/privilege/data problems — so they're
scaffolded behind clean interfaces, not faked. The README framing —
hackable, explainable, self-hostable — stands.

## Where we are today (honest baseline)

| Capability | Today | Gap |
| --- | --- | --- |
| Collection model | Polling every `interval` (default 600s, min 30s), `loop.py:297` | Misses anything that lands and cleans up between ticks |
| Process detection | Substring match vs a 14-name list, `collect/linux.py:10` | Rename the binary and it's invisible |
| Unsigned binaries | `count_unsigned_binaries()` returns `0` on Linux, `collect/linux.py:41` | Signal is a stub |
| Hidden files | Only scans `/tmp`, `/var/tmp`, `collect/linux.py:44` | Trivial to drop a payload elsewhere |
| Model | 12-feature logistic regression dominated by `proc_count`, `models/weights.json` | Verdicts track host *busyness*, not compromise |
| Prevention | None — detect & report only | No blocking; "protection" is a misnomer today |

The sections below address these in priority order. Priority is
**signal quality first** (so the model stops lying), then **collection
model**, then **prevention**.

---

## 1. Replace the substring matcher with behavioural signals

**Owner:** `apps/agent/solen_agent/collect/*.py`, `core/features.py`

**Problem.** `count_suspicious_process_names()` lower-cases the process
name/cmdline and substring-matches against `SUSPICIOUS_NAMES`
(`mimikatz`, `nc`, `linpeas`, …). Any attacker who renames their tooling
— which is the default for real tooling — evades it entirely. It also
false-positives on anything with `nc` in the path.

**Target design.** Stop trying to detect *names* and start detecting
*behaviour*. The collectors already enumerate processes with
`pid/ppid/user/cmdline`; build features that don't depend on a blocklist:

- **Process lineage anomalies.** `collect/process_tree.py` already counts
  suspicious parent/child pairs (Office → shell, browser → interpreter).
  Promote this from an optional capability to a core feature and widen
  the rule set: `*sh` spawned by a service account, `python`/`powershell`
  spawned by a document handler, LOLBins (`certutil`, `bitsadmin`,
  `regsvr32`, `mshta`) spawned with network-fetch arguments.
- **Execution-from-anomalous-path.** Binary running out of `/tmp`,
  `/dev/shm`, `~/.cache`, a user Downloads dir, or a world-writable
  location. Path is a far stronger signal than name.
- **Masquerade detection.** Process `name` that matches a known system
  binary (`sshd`, `systemd`, `svchost`) but whose `exe` path is *not*
  the canonical location.
- **Command-line entropy / encoding.** Long base64 blobs, `-enc`,
  `IEX`, `curl|sh`, `eval` of fetched content — encoded-command features
  rather than literal-string matches.

Keep `SUSPICIOUS_NAMES` only as a cheap, low-weight corroborating
signal, not the primary one. Each new count flows through
`extract_features()` exactly like the existing capability-detected
features (`hasattr(collector, ...)` guard at `core/features.py:53`), so
older bundled models keep working.

**Effort:** Medium. New collector methods + a model retrain (§5).

---

## 2. Make `unsigned_bins` and `hidden_files` real

**Owner:** `apps/agent/solen_agent/collect/linux.py`, `macos.py`, `windows.py`

**Problem.** `count_unsigned_binaries()` returns `0` on Linux — a dead
feature carrying a real weight (1.91) in the model. `count_hidden_files()`
only looks at `/tmp` and `/var/tmp`.

**Target design.**

- **Code signing / integrity.**
  - *macOS:* shell out to `codesign --verify` / `spctl` for running
    process executables; count unsigned or ad-hoc-signed binaries.
  - *Windows:* `WinVerifyTrust` (via `pywin32`) over the process image
    path; count untrusted Authenticode results.
  - *Linux:* there's no universal signing, so substitute a meaningful
    proxy — executables **not owned by a package manager** (`dpkg -S` /
    `rpm -qf` miss), running from a writable path, or with a recent
    mtime. Rename the feature `untracked_bins` so it's honest about what
    it measures.
- **Hidden / staging files.** Widen the scan to the dirs attackers
  actually use — `/dev/shm`, `$HOME`, `~/.config/autostart`, the
  per-user `Downloads`/`Caches` — and weight by *recency* (created in the
  last N minutes) and *executable bit*, not just the leading dot. Keep a
  per-tick time budget (the `timed()` wrapper in `features.py:30` already
  exists) so a deep scan can't blow the inference budget.

**Effort:** Medium per platform. Ships behind capability detection so a
platform without an implementation contributes `0` instead of breaking.

---

## 3. Fix the model so `proc_count` stops dominating

**Owner:** `apps/agent/models/weights.json`, `training/`, `core/model.py`

**Problem.** With `bias = -46.14` and `proc_count × 0.0389`, a host with
~600 processes contributes **~+23** to the logit no matter what is
happening. In the worked example in the README walkthrough, `proc_count`
was the **#1 "driver" of a malware verdict** — which is meaningless as a
security signal. Verdicts correlate with how *busy* a machine is, not
whether it's compromised.

**Target design.**

- **Normalise / standardise inputs before training.** Z-score or
  log-scale unbounded counts (`proc_count`, `uptime_hours`) so a raw
  magnitude can't dominate the logit. This is the single highest-leverage
  fix. `predict_proba()` stays unchanged; only the feature values and the
  trained weights change.
- **Drop or down-weight non-signals.** `proc_count`, `avg_cpu`,
  `avg_mem`, and `uptime_hours` are environmental, not adversarial. Keep
  them only as weak context features; let the behavioural features from
  §1–§2 carry the verdict.
- **Calibrate the threshold against real data.** Today `threshold = 0.5`
  on a synthetic fit. Hold out a labelled validation set and pick the
  threshold from a precision/recall target (an EDR that cries wolf gets
  muted). Record precision/recall/FPR in `models/metrics.json`.
- **Regression-test the explanation.** Add a test asserting that for a
  clearly-benign-but-busy host (`proc_count` high, all security signals
  0) the label is `0` and no environmental feature appears as a top-3
  driver. This directly pins the bug above.

The model stays a portable JSON logistic regression — that property is
worth keeping for auditability. We're fixing *what it's trained on*, not
replacing the evaluator.

**Effort:** Medium. Mostly `training/` + a retrain; runtime is untouched.

---

## 4. Move from polling to event-driven collection

**Owner:** new `apps/agent/solen_agent/collect/events_*.py`, `runtime/loop.py`

**Problem.** The agent samples state every `interval` seconds (min 30).
An attacker who lands, executes, and cleans up between ticks is never
observed. Real EDR is event-driven, not snapshot-driven.

**Target design.** Add an event source that runs *between* inference
ticks and feeds a short-lived event buffer the next tick consumes:

- *Linux:* eBPF via [BCC](https://github.com/iovisor/bcc) or
  [`bpftrace`](https://bpftrace.org) on `execve`/`connect`/`openat`, or
  the simpler **audit (auditd / `fanotify`)** path if eBPF privileges
  aren't available.
- *Windows:* **ETW** (Microsoft-Windows-Kernel-Process / -Network)
  consumed via `pywintrace` or `krabsetw` bindings.
- *macOS:* the **Endpoint Security framework** (requires a signed system
  extension + entitlement — document this as the privileged install path).

These are privileged and platform-specific, so keep them **optional and
behind capability detection**: if the event source can't start
(permissions, kernel, container), the agent degrades to today's polling
behaviour and logs `event_source_unavailable`. The inference loop then
gains a feature set summarising the event window (e.g.
`exec_from_tmp_count`, `short_lived_proc_count`, `outbound_new_dest_count`)
instead of only an instantaneous snapshot.

**Effort:** Large, and the biggest architectural change. Recommend a
spike on the Linux eBPF path first since it has the best
effort/coverage ratio and unprivileged-fallback story.

---

## 5. Close the loop: prevention, not just detection

**Owner:** `apps/backend/app/api/probes.py`, `apps/agent/solen_agent/runtime/probes.py`

**Problem.** Solen detects and reports; it never *stops* anything
automatically. Calling it "protection" is generous. The mutating-action
plumbing already exists — `action.kill_pid` and `action.quarantine` are
operator-issued, confirmed, and audited (`probes.py`). What's missing is
an *automatic* response path.

**Target design.** Add an opt-in **response policy** evaluated server-side
at ingest, reusing the existing probe queue as the actuator:

- A policy like *"on a `critical` verdict with driver
  `exec_from_tmp` + `outbound_new_dest`, auto-enqueue `action.kill_pid`
  for the offending PID"*.
- **Default off**, org-scoped, and every auto-action writes the same
  `probe.enqueued` / `probe.completed` audit rows operators already see —
  so an automated kill is as traceable as a manual one.
- Hard guardrails carried over from the manual path: never PID 0/1, never
  the agent's own PID, and a rate limit so a misfiring rule can't sweep a
  fleet. Add a **dry-run mode** that logs what it *would* have done for
  tuning before anyone arms it.

This is what upgrades the project from "tells you after the fact" toward
"contains the host" — but it must stay explicit, auditable, and reversible.

**Effort:** Medium. The actuator and audit trail already exist; this is a
policy-evaluation layer plus guardrails.

---

## Suggested sequencing

1. **§3 model fix** — cheapest, and stops the current verdicts from being
   misleading. Do this first; everything else is judged against a model
   that isn't lying.
2. **§1 + §2 signals** — give the fixed model something real to learn
   from. Retrain once after both land.
3. **§5 auto-response** — high operator value, low new infrastructure.
4. **§4 event-driven collection** — the big rock; start with a Linux eBPF
   spike and keep polling as the universal fallback.

## Non-goals

- Replacing the JSON logistic model with a deep-learning model. The
  point of Solen is an *auditable, on-device, explainable* detector;
  a black box would trade away the project's main virtue. Better
  features beat a bigger model here.
- Becoming a commercial EDR. The honest framing — a hackable, self-hosted
  baseline you can read end-to-end — stays. This roadmap raises the floor
  on detection quality without pretending to be CrowdStrike.
