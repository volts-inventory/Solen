import argparse
import json
import statistics
import sys
import time

from apps.agent.solen_agent.cli import build_collector
from apps.agent.solen_agent.core import extract_features


def percentile(values, p):
    if not values:
        return 0.0
    values_sorted = sorted(values)
    k = (len(values_sorted) - 1) * (p / 100.0)
    f = int(k)
    c = min(f + 1, len(values_sorted) - 1)
    if f == c:
        return float(values_sorted[int(k)])
    d0 = values_sorted[f] * (c - k)
    d1 = values_sorted[c] * (k - f)
    return float(d0 + d1)


def main():
    ap = argparse.ArgumentParser(description='Benchmark feature extraction latency')
    ap.add_argument('--iterations', type=int, default=100, help='Number of timed iterations')
    ap.add_argument('--warmup', type=int, default=5, help='Warmup iterations (not timed)')
    ap.add_argument('--budget-ms', type=float, default=100.0, help='Target p95 budget in milliseconds')
    args = ap.parse_args()

    collector = build_collector()

    # Warmup
    for _ in range(max(0, int(args.warmup))):
        _ = extract_features(collector)

    times_ms = []
    for _ in range(max(1, int(args.iterations))):
        t0 = time.time()
        _ = extract_features(collector)
        t1 = time.time()
        times_ms.append((t1 - t0) * 1000.0)

    p50 = percentile(times_ms, 50)
    p95 = percentile(times_ms, 95)
    mean = statistics.fmean(times_ms) if times_ms else 0.0
    mx = max(times_ms) if times_ms else 0.0
    within = p95 <= float(args.budget_ms)

    result = {
        'iterations': int(args.iterations),
        'warmup': int(args.warmup),
        'p50_ms': p50,
        'p95_ms': p95,
        'mean_ms': mean,
        'max_ms': mx,
        'budget_ms': float(args.budget_ms),
        'within_budget': within,
    }
    print(json.dumps(result, indent=2))
    sys.exit(0 if within else 1)


if __name__ == '__main__':
    main()
