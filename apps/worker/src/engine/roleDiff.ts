import type { AuthSessionConfig, ScanJobPayload } from '../../../../packages/shared/src/index.js';
import type { FindingDraft } from './types.js';

const rolePaths = ['/admin', '/dashboard', '/settings', '/api', '/api/v1/users'];

function sessionHeaders(session: AuthSessionConfig): Record<string, string> {
  const headers: Record<string, string> = {
    'User-Agent': 'security-check-role-diff/0.1'
  };

  if (session.mode === 'token' && session.token) {
    headers.Authorization = `Bearer ${session.token}`;
  }

  if ((session.mode === 'cookie' || session.mode === 'sso-session') && session.cookie) {
    headers.Cookie = session.cookie;
  }

  return headers;
}

function effectiveSessions(payload: ScanJobPayload): AuthSessionConfig[] {
  const sessions = payload.authSessions ?? [];
  if (sessions.length > 0) return sessions;

  return [
    {
      role: 'primary',
      mode: payload.authMode,
      token: payload.authToken,
      cookie: payload.authCookie
    }
  ];
}

async function probeStatus(url: string, headers: Record<string, string>): Promise<number> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);

  try {
    const response = await fetch(url, {
      method: 'GET',
      headers,
      redirect: 'follow',
      signal: controller.signal
    });
    return response.status;
  } catch {
    return 0;
  } finally {
    clearTimeout(timeout);
  }
}

export async function runRoleAccessDiff(payload: ScanJobPayload): Promise<FindingDraft | null> {
  const sessions = effectiveSessions(payload).filter((item) => item.role.trim().length > 0);
  if (sessions.length < 2) return null;

  const target = new URL(payload.targetUrl);
  const matrix: Record<string, Record<string, number>> = {};

  for (const session of sessions) {
    const statusByPath: Record<string, number> = {};
    for (const path of rolePaths) {
      const url = new URL(path, target).toString();
      statusByPath[path] = await probeStatus(url, sessionHeaders(session));
    }
    matrix[session.role] = statusByPath;
  }

  const suspiciousDiffs: string[] = [];
  for (const path of rolePaths) {
    const statuses = sessions.map((session) => ({
      role: session.role,
      status: matrix[session.role]?.[path] ?? 0
    }));

    const privilegedLike = statuses.filter((item) => item.status >= 200 && item.status < 300);
    const restrictedLike = statuses.filter((item) => item.status === 401 || item.status === 403 || item.status === 404);

    if (privilegedLike.length > 0 && restrictedLike.length > 0) {
      suspiciousDiffs.push(
        `${path}: ${statuses.map((item) => `${item.role}=${item.status}`).join(',')}`
      );
    }
  }

  if (suspiciousDiffs.length === 0) {
    return {
      title: 'Role-differential access check executed',
      description: 'Multi-role endpoint access matrix was collected without strong differential anomalies.',
      risk: 'info',
      cvss: 0,
      endpoint: payload.targetUrl,
      owasp: 'A01-Broken-Access-Control',
      owaspApi: 'API5-BFLA',
      evidence: {
        requestSnippet: `roles=${sessions.map((item) => item.role).join(',')}, paths=${rolePaths.join(',')}`,
        responseSnippet: 'No suspicious differential status pattern triggered in baseline role matrix.'
      },
      remediation: 'Add endpoint-specific role policies and expand matrix with business-critical routes.'
    };
  }

  return {
    title: 'Role-based access differential detected',
    description: 'Same endpoint paths return materially different access results across supplied roles.',
    risk: 'medium',
    cvss: 6.4,
    endpoint: payload.targetUrl,
    owasp: 'A01-Broken-Access-Control',
    owaspApi: 'API5-BFLA',
    evidence: {
      requestSnippet: `roles=${sessions.map((item) => item.role).join(',')}, paths=${rolePaths.join(',')}`,
      responseSnippet: suspiciousDiffs.slice(0, 8).join(' | ')
    },
    remediation:
      'Validate authorization checks server-side for each privileged route and enforce deny-by-default policy.'
  };
}
