import type { Finding, ScanJobPayload } from '../../../../packages/shared/src/index.js';
import type { EndpointRecord, FindingDraft, ParameterMap } from './types.js';

function getAuthHeaders(payload: ScanJobPayload): Record<string, string> {
  const headers: Record<string, string> = {
    'User-Agent': 'security-check-scanner/0.1'
  };

  if (payload.authMode === 'token' && payload.authToken) {
    headers.Authorization = `Bearer ${payload.authToken}`;
  }

  if ((payload.authMode === 'cookie' || payload.authMode === 'sso-session') && payload.authCookie) {
    headers.Cookie = payload.authCookie;
  }

  return headers;
}

async function fetchWithTimeout(
  url: string,
  init: RequestInit,
  timeoutMs = 8_000
): Promise<Response | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(url, {
      ...init,
      signal: controller.signal,
      redirect: 'follow'
    });
  } catch {
    return null;
  } finally {
    clearTimeout(timeout);
  }
}

function inferCandidateParams(endpoint: EndpointRecord): string[] {
  const params = new Set<string>();

  const parsed = new URL(endpoint.url);
  parsed.searchParams.forEach((_, key) => params.add(key));

  const body = endpoint.bodySnippet.toLowerCase();
  const hints = ['q', 'query', 'search', 'id', 'user', 'email', 'name', 'page'];

  for (const hint of hints) {
    if (body.includes(`name=\"${hint}\"`) || body.includes(`name='${hint}'`) || body.includes(`"${hint}"`)) {
      params.add(hint);
    }
  }

  if (params.size === 0) {
    params.add('q');
  }

  return [...params].slice(0, 3);
}

function paramsFromExtraction(endpoint: EndpointRecord, parameterMap: ParameterMap): string[] {
  const url = new URL(endpoint.url);
  const key = url.origin + url.pathname;
  const extracted = parameterMap[key] ?? [];
  if (extracted.length === 0) return [];
  return extracted.slice(0, 6);
}

function buildProbeUrls(endpointUrl: string, params: string[], payloads: string[]): Array<{ url: string; param: string; payload: string }> {
  const base = new URL(endpointUrl);
  const probes: Array<{ url: string; param: string; payload: string }> = [];

  for (const param of params) {
    for (const payload of payloads) {
      const test = new URL(base.toString());
      test.searchParams.set(param, payload);
      probes.push({ url: test.toString(), param, payload });
    }
  }

  return probes;
}

function normalizeText(input: string): string {
  return input.toLowerCase().replace(/\s+/g, ' ');
}

export async function runActivePayloadProbes(
  payload: ScanJobPayload,
  endpoints: EndpointRecord[],
  parameterMap: ParameterMap
): Promise<FindingDraft[]> {
  const findings: FindingDraft[] = [];
  let sqlProbeAttempts = 0;
  let xssProbeAttempts = 0;

  const injectableCandidates = endpoints
    .filter((endpoint) => endpoint.status >= 200 && endpoint.status < 500)
    .filter((endpoint) => {
      const path = new URL(endpoint.url).pathname.toLowerCase();
      return (
        path.includes('search') ||
        path.includes('query') ||
        path.includes('login') ||
        path.includes('user') ||
        path.includes('api') ||
        path === '/'
      );
    })
    .slice(0, 8);

  if (injectableCandidates.length === 0) {
    return findings;
  }

  const sqlPayloads = ["'", "' OR '1'='1", "\") OR (\"1\"=\"1", "1 OR 1=1"];
  const xssPayloads = ['<script>alert(1)</script>', '"/><svg/onload=alert(1)>', "'><img src=x onerror=alert(1)>"];
  const authHeaders = getAuthHeaders(payload);

  for (const endpoint of injectableCandidates) {
    const params = [
      ...new Set([
        ...paramsFromExtraction(endpoint, parameterMap),
        ...inferCandidateParams(endpoint)
      ])
    ].slice(0, 6);

    const sqlProbes = buildProbeUrls(endpoint.url, params, sqlPayloads).slice(0, 8);
    for (const probe of sqlProbes) {
      sqlProbeAttempts += 1;
      const response = await fetchWithTimeout(probe.url, {
        method: 'GET',
        headers: authHeaders
      });
      if (!response) continue;

      const text = normalizeText(await response.text());
      const sqlErrorSignals = [
        'sql syntax',
        'mysql',
        'psql',
        'postgresql',
        'odbc',
        'sqlite',
        'unclosed quotation mark',
        'sqlstate'
      ];

      const foundSignal = sqlErrorSignals.find((signal) => text.includes(signal));
      if (!foundSignal) continue;

      findings.push({
        title: 'Potential SQL injection error signal detected',
        description: 'Database error patterns were observed after SQL payload probe.',
        risk: 'high',
        cvss: 8.1,
        endpoint: probe.url,
        owasp: 'A03-Injection',
        owaspApi: 'API8-Security-Misconfiguration',
        evidence: {
          requestSnippet: `param=${probe.param}, payload=${probe.payload}`,
          responseSnippet: `signal=${foundSignal}, status=${response.status}`
        },
        remediation: 'Use parameterized queries/ORM safety controls and normalize error responses.'
      });
      break;
    }

    const xssProbes = buildProbeUrls(endpoint.url, params, xssPayloads).slice(0, 8);
    for (const probe of xssProbes) {
      xssProbeAttempts += 1;
      const response = await fetchWithTimeout(probe.url, {
        method: 'GET',
        headers: authHeaders
      });
      if (!response) continue;

      const body = await response.text();
      const reflected = body.includes(probe.payload);
      if (!reflected) continue;

      findings.push({
        title: 'Potential reflected XSS signal detected',
        description: 'Injected script payload appears reflected in server response body.',
        risk: 'high',
        cvss: 8.0,
        endpoint: probe.url,
        owasp: 'A03-Injection',
        owaspApi: 'API8-Security-Misconfiguration',
        evidence: {
          requestSnippet: `param=${probe.param}, payload=${probe.payload}`,
          responseSnippet: `status=${response.status}, reflection=true`
        },
        remediation: 'Apply strict contextual output encoding and server-side input sanitization.'
      });
      break;
    }
  }

  if (payload.authMode !== 'none' && !payload.authCookie && !payload.authToken) {
    findings.push({
      title: 'Authenticated replay requested without usable credentials',
      description: 'Auth mode requires cookie/token values for meaningful authenticated attack simulation.',
      risk: 'medium',
      cvss: 5.4,
      endpoint: payload.targetUrl,
      owasp: 'A07-Identification-Auth-Failures',
      owaspApi: 'API2-Broken-Auth',
      evidence: {
        requestSnippet: `authMode=${payload.authMode}`,
        responseSnippet: 'No authCookie/authToken present in scan job payload.'
      },
      remediation: 'Provide valid session cookie or bearer token when selecting token/cookie/SSO auth modes.'
    });
  }

  if (!findings.some((item) => item.title.includes('SQL injection') || item.title.includes('XSS'))) {
    findings.push({
      title: 'Active SQLi/XSS payload probes executed with no direct signal',
      description: 'Non-destructive payload checks were executed and did not return strong exploit indicators in this run.',
      risk: 'info',
      cvss: 0,
      endpoint: payload.targetUrl,
      owasp: 'A03-Injection',
      owaspApi: 'API8-Security-Misconfiguration',
      evidence: {
        requestSnippet: `sql_probes=${sqlProbeAttempts}, xss_probes=${xssProbeAttempts}`,
        responseSnippet: `auth_mode=${payload.authMode}, auth_token=${payload.authToken ? 'provided' : 'absent'}, auth_cookie=${payload.authCookie ? 'provided' : 'absent'}`
      },
      remediation: 'Expand authenticated endpoint inventory and parameter discovery to increase injection test coverage.'
    });
  }

  return findings;
}
