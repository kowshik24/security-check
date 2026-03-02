"use client";

import { FormEvent, useState } from 'react';

type ScanCreateResponse = {
  scanId: string;
  status: string;
};

type ScanSummaryResponse = {
  summary: {
    scanId: string;
    status: string;
    totals: Record<string, number>;
    startedAt?: string;
    finishedAt?: string;
  };
};

type AuthSessionInput = {
  role: string;
  mode: 'none' | 'cookie' | 'token' | 'scripted-login' | 'sso-session';
  token?: string;
  cookie?: string;
};

const defaultRoleSession = (): AuthSessionInput => ({
  role: '',
  mode: 'none',
  token: '',
  cookie: ''
});

const API_BASE = process.env.NEXT_PUBLIC_API_BASE ?? 'http://localhost:4000';

export default function HomePage() {
  const [rootUrl, setRootUrl] = useState('https://example.com');
  const [includeSubdomains, setIncludeSubdomains] = useState(true);
  const [profile, setProfile] = useState<'quick' | 'balanced' | 'aggressive'>('aggressive');
  const [authMode, setAuthMode] = useState<'none' | 'cookie' | 'token' | 'scripted-login' | 'sso-session'>('sso-session');
  const [authToken, setAuthToken] = useState('');
  const [authCookie, setAuthCookie] = useState('');
  const [roleSessions, setRoleSessions] = useState<AuthSessionInput[]>([]);
  const [requestedBy, setRequestedBy] = useState('owner@security-check.local');
  const [scanId, setScanId] = useState<string | null>(null);
  const [status, setStatus] = useState<string>('idle');
  const [error, setError] = useState<string | null>(null);
  const [summary, setSummary] = useState<ScanSummaryResponse['summary'] | null>(null);

  const primaryAuthErrors: string[] = [];
  if (authMode === 'token' && authToken.trim().length === 0) {
    primaryAuthErrors.push('Primary auth mode is token, but token value is empty.');
  }
  if ((authMode === 'cookie' || authMode === 'sso-session') && authCookie.trim().length === 0) {
    primaryAuthErrors.push('Primary auth mode requires cookie value.');
  }

  const roleSessionErrors = roleSessions.flatMap((session, index) => {
    const messages: string[] = [];
    if (session.role.trim().length === 0) {
      messages.push(`Session #${index + 1}: role is required.`);
    }
    if (session.mode === 'token' && (session.token ?? '').trim().length === 0) {
      messages.push(`Session #${index + 1}: token is required for token mode.`);
    }
    if (
      (session.mode === 'cookie' || session.mode === 'sso-session') &&
      (session.cookie ?? '').trim().length === 0
    ) {
      messages.push(`Session #${index + 1}: cookie is required for cookie/SSO mode.`);
    }
    return messages;
  });

  const formValidationErrors = [...primaryAuthErrors, ...roleSessionErrors];
  const isSubmitBlocked = formValidationErrors.length > 0 || status === 'submitting';

  function addRoleSession() {
    setRoleSessions((prev) => [...prev, defaultRoleSession()]);
  }

  function removeRoleSession(index: number) {
    setRoleSessions((prev) => prev.filter((_, idx) => idx !== index));
  }

  function updateRoleSession(index: number, patch: Partial<AuthSessionInput>) {
    setRoleSessions((prev) =>
      prev.map((item, idx) => (idx === index ? { ...item, ...patch } : item))
    );
  }

  async function submitScan(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setError(null);
    setStatus('submitting');

    if (formValidationErrors.length > 0) {
      setError(formValidationErrors[0]);
      setStatus('error');
      return;
    }

    const authSessions = roleSessions
      .map((session) => ({
        role: session.role.trim(),
        mode: session.mode,
        token: session.token?.trim() || undefined,
        cookie: session.cookie?.trim() || undefined
      }))
      .filter((session) => session.role.length > 0);

    try {
      const response = await fetch(`${API_BASE}/scans`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          target: {
            rootUrl,
            includeSubdomains,
            ownershipProof: { method: 'dns_txt', value: 'pending-token' }
          },
          auth: {
            mode: authMode,
            token: authToken || undefined,
            cookie: authCookie || undefined
          },
          authSessions: authSessions.length > 0 ? authSessions : undefined,
          profile,
          requestedBy
        })
      });

      if (!response.ok) {
        const body = (await response.json()) as { error?: string };
        setError(body.error ?? 'Failed to create scan.');
        setStatus('error');
        return;
      }

      const body = (await response.json()) as ScanCreateResponse;
      setScanId(body.scanId);
      setStatus(body.status);
    } catch {
      setError('Unable to reach API. Make sure API server is running and CORS is configured.');
      setStatus('error');
    }
  }

  async function refreshStatus() {
    if (!scanId) return;
    try {
      const response = await fetch(`${API_BASE}/scans/${scanId}`);
      if (!response.ok) {
        setError('Unable to fetch scan status.');
        return;
      }

      const data = (await response.json()) as ScanSummaryResponse;
      setSummary(data.summary);
      setStatus(data.summary.status);
    } catch {
      setError('Unable to reach API while refreshing status.');
    }
  }

  async function requeueScan() {
    if (!scanId) return;
    try {
      const response = await fetch(`${API_BASE}/scans/${scanId}/requeue`, { method: 'POST' });
      if (!response.ok) {
        setError('Unable to requeue scan.');
        return;
      }

      await refreshStatus();
    } catch {
      setError('Unable to reach API while requeuing scan.');
    }
  }

  return (
    <main style={{ maxWidth: 960, margin: '32px auto', padding: 16 }}>
      <h1 style={{ marginBottom: 8 }}>Security-Check</h1>
      <p style={{ marginTop: 0, color: '#4b5563' }}>
        Submit deep scan targets, include subdomain discovery, and generate compliance-aligned reports.
      </p>

      <form onSubmit={submitScan} style={{ display: 'grid', gap: 12, background: 'white', padding: 16, borderRadius: 10 }}>
        <label>
          Target URL
          <input
            value={rootUrl}
            onChange={(e) => setRootUrl(e.currentTarget.value)}
            style={{ width: '100%', padding: 8, marginTop: 6 }}
          />
        </label>

        <label>
          Requested By
          <input
            value={requestedBy}
            onChange={(e) => setRequestedBy(e.currentTarget.value)}
            style={{ width: '100%', padding: 8, marginTop: 6 }}
          />
        </label>

        <label>
          Scan Profile
          <select
            value={profile}
            onChange={(e) => setProfile(e.currentTarget.value as typeof profile)}
            style={{ width: '100%', padding: 8, marginTop: 6 }}
          >
            <option value="quick">Quick</option>
            <option value="balanced">Balanced</option>
            <option value="aggressive">Aggressive</option>
          </select>
        </label>

        <label>
          Auth Mode
          <select
            value={authMode}
            onChange={(e) => setAuthMode(e.currentTarget.value as typeof authMode)}
            style={{ width: '100%', padding: 8, marginTop: 6 }}
          >
            <option value="none">None</option>
            <option value="token">Token</option>
            <option value="cookie">Cookie</option>
            <option value="scripted-login">Scripted Login</option>
            <option value="sso-session">SSO Session</option>
          </select>
        </label>

        <label>
          Auth Token (optional)
          <input
            value={authToken}
            onChange={(e) => setAuthToken(e.currentTarget.value)}
            style={{ width: '100%', padding: 8, marginTop: 6 }}
            placeholder="Bearer token value"
          />
          {authMode === 'token' && authToken.trim().length === 0 ? (
            <div style={{ color: '#b91c1c', marginTop: 6, fontSize: 13 }}>
              Required when Auth Mode is Token.
            </div>
          ) : null}
        </label>

        <label>
          Auth Cookie (optional)
          <input
            value={authCookie}
            onChange={(e) => setAuthCookie(e.currentTarget.value)}
            style={{ width: '100%', padding: 8, marginTop: 6 }}
            placeholder="sessionid=...; other=..."
          />
          {(authMode === 'cookie' || authMode === 'sso-session') && authCookie.trim().length === 0 ? (
            <div style={{ color: '#b91c1c', marginTop: 6, fontSize: 13 }}>
              Required when Auth Mode is Cookie or SSO Session.
            </div>
          ) : null}
        </label>

        <div style={{ border: '1px solid #e5e7eb', borderRadius: 8, padding: 12 }}>
          <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
            <strong>Role Sessions (optional)</strong>
            <button type="button" onClick={addRoleSession} style={{ padding: '6px 10px' }}>
              Add Role Session
            </button>
          </div>
          <p style={{ margin: '6px 0 10px', color: '#6b7280' }}>
            Use this for multi-role access checks (for example admin vs viewer).
          </p>

          {roleSessions.length === 0 ? (
            <div style={{ color: '#6b7280', fontSize: 14 }}>No extra role sessions added.</div>
          ) : null}

          {roleSessions.map((session, index) => (
            <div
              key={index}
              style={{
                display: 'grid',
                gap: 8,
                border: '1px solid #e5e7eb',
                borderRadius: 8,
                padding: 10,
                marginBottom: 10
              }}
            >
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                <strong>Session #{index + 1}</strong>
                <button type="button" onClick={() => removeRoleSession(index)} style={{ padding: '4px 8px' }}>
                  Remove
                </button>
              </div>

              <label>
                Role
                <input
                  value={session.role}
                  onChange={(e) => updateRoleSession(index, { role: e.currentTarget.value })}
                  style={{ width: '100%', padding: 8, marginTop: 6 }}
                  placeholder="admin / viewer / manager"
                />
                {session.role.trim().length === 0 ? (
                  <div style={{ color: '#b91c1c', marginTop: 6, fontSize: 13 }}>Role is required.</div>
                ) : null}
              </label>

              <label>
                Mode
                <select
                  value={session.mode}
                  onChange={(e) =>
                    updateRoleSession(index, {
                      mode: e.currentTarget.value as AuthSessionInput['mode']
                    })
                  }
                  style={{ width: '100%', padding: 8, marginTop: 6 }}
                >
                  <option value="none">None</option>
                  <option value="token">Token</option>
                  <option value="cookie">Cookie</option>
                  <option value="scripted-login">Scripted Login</option>
                  <option value="sso-session">SSO Session</option>
                </select>
              </label>

              <label>
                Token (optional)
                <input
                  value={session.token ?? ''}
                  onChange={(e) => updateRoleSession(index, { token: e.currentTarget.value })}
                  style={{ width: '100%', padding: 8, marginTop: 6 }}
                />
                {session.mode === 'token' && (session.token ?? '').trim().length === 0 ? (
                  <div style={{ color: '#b91c1c', marginTop: 6, fontSize: 13 }}>
                    Token is required for token mode.
                  </div>
                ) : null}
              </label>

              <label>
                Cookie (optional)
                <input
                  value={session.cookie ?? ''}
                  onChange={(e) => updateRoleSession(index, { cookie: e.currentTarget.value })}
                  style={{ width: '100%', padding: 8, marginTop: 6 }}
                />
                {(session.mode === 'cookie' || session.mode === 'sso-session') &&
                (session.cookie ?? '').trim().length === 0 ? (
                  <div style={{ color: '#b91c1c', marginTop: 6, fontSize: 13 }}>
                    Cookie is required for cookie/SSO mode.
                  </div>
                ) : null}
              </label>
            </div>
          ))}
        </div>

        {formValidationErrors.length > 0 ? (
          <div style={{ color: '#b91c1c', fontSize: 13 }}>
            {formValidationErrors[0]}
          </div>
        ) : null}

        <label style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
          <input
            type="checkbox"
            checked={includeSubdomains}
            onChange={(e) => setIncludeSubdomains(e.currentTarget.checked)}
          />
          Include subdomains
        </label>

        <button type="submit" disabled={isSubmitBlocked} style={{ padding: '10px 14px', fontWeight: 600 }}>
          Start Scan
        </button>
      </form>

      <section style={{ marginTop: 16, background: 'white', padding: 16, borderRadius: 10 }}>
        <h2 style={{ marginTop: 0 }}>Scan Status</h2>
        <p>Current Status: <strong>{status}</strong></p>
        {scanId ? <p>Scan ID: {scanId}</p> : null}
        {error ? <p style={{ color: '#b91c1c' }}>{error}</p> : null}

        <div style={{ display: 'flex', gap: 8 }}>
          <button onClick={refreshStatus} disabled={!scanId} style={{ padding: '8px 12px' }}>
            Refresh
          </button>
          <button onClick={requeueScan} disabled={!scanId} style={{ padding: '8px 12px' }}>
            Requeue
          </button>
          {scanId ? (
            <a href={`${API_BASE}/scans/${scanId}/report.html`} target="_blank" rel="noreferrer" style={{ padding: '8px 12px', border: '1px solid #d1d5db', borderRadius: 6, textDecoration: 'none' }}>
              HTML Report
            </a>
          ) : null}
        </div>

        {summary ? (
          <pre style={{ marginTop: 12, background: '#f8fafc', padding: 12, borderRadius: 8 }}>
            {JSON.stringify(summary, null, 2)}
          </pre>
        ) : null}
      </section>
    </main>
  );
}
