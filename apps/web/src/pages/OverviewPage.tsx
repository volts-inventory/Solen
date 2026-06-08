import { useEffect, useState } from 'react';
import { Link } from 'react-router-dom';

import { api, isAbortError } from '../api/client';
import type { Stats, StatsTimeseries } from '../api/types';
import { ErrorBanner } from '../components/ErrorBanner';

const SEVERITIES = ['info', 'low', 'medium', 'high', 'critical'] as const;

function MiniTimeseries({ series }: { series: StatsTimeseries }) {
  const max = Math.max(
    1,
    ...series.buckets.map((b) =>
      SEVERITIES.reduce((s, k) => s + (b.counts[k] || 0), 0),
    ),
  );
  return (
    <div className="timeseries" aria-label="Hourly severity stack">
      {series.buckets.map((bucket) => {
        const total = SEVERITIES.reduce((s, k) => s + (bucket.counts[k] || 0), 0);
        const heightPct = (total / max) * 100;
        return (
          <div
            key={bucket.bucket_start}
            className="bar"
            title={`${bucket.bucket_start} · ${total} alerts`}
            style={{ height: `${Math.max(2, heightPct)}%` }}
          >
            {SEVERITIES.map((sev) => {
              const n = bucket.counts[sev] || 0;
              if (!n || total === 0) return null;
              const pct = (n / total) * 100;
              const colorVar = `var(--${sev})`;
              return <span key={sev} style={{ height: `${pct}%`, background: colorVar }} />;
            })}
          </div>
        );
      })}
    </div>
  );
}

export function OverviewPage() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [timeseries, setTimeseries] = useState<StatsTimeseries | null>(null);
  const [error, setError] = useState<unknown>(null);

  useEffect(() => {
    const controller = new AbortController();
    setError(null);
    Promise.all([
      api.stats(controller.signal),
      api.statsTimeseries(24, controller.signal),
    ])
      .then(([s, t]) => {
        if (controller.signal.aborted) return;
        setStats(s);
        setTimeseries(t);
      })
      .catch((e) => {
        if (!isAbortError(e) && !controller.signal.aborted) setError(e);
      });
    return () => {
      controller.abort();
    };
  }, []);

  return (
    <>
      <h1>Overview</h1>
      <ErrorBanner error={error} />
      {stats && (
        <div className="stats">
          <div className="stat">
            <div className="label">Alerts (24h)</div>
            <div className="num">{stats.alerts_24h_total}</div>
            <div className="breakdown">
              {SEVERITIES.map((sev) => {
                const n = stats.alerts_24h_by_severity[sev] || 0;
                if (!n) return null;
                return (
                  <span key={sev}>
                    <span className={`badge sev-${sev}`}>{sev}</span> {n}
                  </span>
                );
              })}
            </div>
          </div>
          <div className="stat">
            <div className="label">Triage</div>
            <div className="num">{stats.alerts_24h_by_state['new'] || 0}</div>
            <div className="breakdown">
              new · acked {stats.alerts_24h_by_state['acked'] || 0} · resolved{' '}
              {stats.alerts_24h_by_state['resolved'] || 0} · suppressed{' '}
              {stats.alerts_24h_by_state['suppressed'] || 0}
            </div>
          </div>
          <div className="stat">
            <div className="label">Agents online</div>
            <div className="num">
              {stats.agents_online} / {stats.agents_total}
            </div>
            <div className="breakdown">{stats.agents_stale} stale (&gt;24h)</div>
          </div>
        </div>
      )}
      {timeseries && (
        <>
          <h2>Severity · last 24h</h2>
          <MiniTimeseries series={timeseries} />
        </>
      )}
      <h2>Jump to</h2>
      <div className="row">
        <Link to="/agents"><button className="secondary">Agents</button></Link>
        <Link to="/alerts"><button className="secondary">Alerts</button></Link>
        <Link to="/settings"><button className="secondary">Settings</button></Link>
      </div>
    </>
  );
}
