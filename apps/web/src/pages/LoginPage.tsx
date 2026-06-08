import { FormEvent, useState } from 'react';
import { Navigate, useLocation, useNavigate } from 'react-router-dom';

import { useAuth } from '../auth';
import { ErrorBanner } from '../components/ErrorBanner';

interface LocationState {
  from?: string;
}

export function LoginPage() {
  const { token, signIn } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const [value, setValue] = useState('');
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<unknown>(null);

  if (token) {
    return <Navigate to="/" replace />;
  }

  const fallback = (location.state as LocationState | null)?.from || '/';

  async function onSubmit(ev: FormEvent<HTMLFormElement>) {
    ev.preventDefault();
    setSubmitting(true);
    setError(null);
    try {
      await signIn(value.trim());
      navigate(fallback, { replace: true });
    } catch (e) {
      setError(e);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="center">
      <div className="card" style={{ width: 'min(420px, 100%)' }}>
        <h1 style={{ marginTop: 0 }}>Solen Console</h1>
        <p className="muted" style={{ marginTop: 0, fontSize: 13 }}>
          Sign in with your org token. The same token the agent uses with
          <code> X-Org-Token </code>.
        </p>
        <form onSubmit={onSubmit}>
          <label className="inline" style={{ marginBottom: 12 }}>
            <span>Org token</span>
            <input
              autoFocus
              type="password"
              autoComplete="current-password"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              required
            />
          </label>
          <ErrorBanner error={error} />
          <div className="row" style={{ marginTop: 16 }}>
            <button type="submit" disabled={submitting || !value.trim()}>
              {submitting ? 'Signing in…' : 'Sign in'}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
