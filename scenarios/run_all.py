import json
import shlex
import subprocess
import sys

SCENARIOS = [
    ("Sprint 1 - Model update acceptance", f"{shlex.quote(sys.executable)} -m scenarios.s1_model_update_acceptance"),
    ("Sprint 2 - Agent startup/shutdown check", f"{shlex.quote(sys.executable)} -m scenarios.s2_agent_startup_shutdown_check"),
    ("Sprint 2 - Agent acceptance validate", f"{shlex.quote(sys.executable)} -m scenarios.s2_agent_acceptance_validate"),
    ("Sprint 4 - Metrics HTTP scrape check", f"{shlex.quote(sys.executable)} -m scenarios.s4_metrics_http_scrape_check"),
    ("Sprint 4 - Drift synthetic alert check", f"{shlex.quote(sys.executable)} -m scenarios.s4_drift_synthetic_alert_check"),
    ("Sprint 3 - Telemetry load test", f"{shlex.quote(sys.executable)} -m scenarios.s3_telemetry_load_test --seconds 5"),
    ("Sprint 3 - Telemetry resilience check", f"{shlex.quote(sys.executable)} -m scenarios.s3_telemetry_resilience_check"),
    ("Sprint 5 - Feature latency benchmark", f"{shlex.quote(sys.executable)} -m scenarios.s5_feature_latency_benchmark --iterations 50 --budget-ms 150"),
]


def run(cmd):
    print("::", cmd)
    return subprocess.run(cmd, shell=True, text=True)


def main():
    results = []
    for label, cmd in SCENARIOS:
        r = run(cmd)
        results.append({'label': label, 'exit_code': r.returncode})
        print(("OK: " if r.returncode == 0 else "FAILED: ") + label)
    summary = {
        'passed': sum(1 for x in results if x['exit_code'] == 0),
        'failed': [x['label'] for x in results if x['exit_code'] != 0],
        'total': len(results),
    }
    print(json.dumps(summary, indent=2))
    sys.exit(0 if summary['passed'] == summary['total'] else 1)


if __name__ == '__main__':
    main()
