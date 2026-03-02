import { resolve4 } from 'node:dns/promises';
import type { Finding, ScanJobPayload } from '../../../../packages/shared/src/index.js';
import { runActivePayloadProbes } from './activePayloads.js';
import { runAuthenticatedCrawlExtraction } from './crawlExtractor.js';
import type { EndpointRecord, FindingDraft, ParameterMap } from './types.js';
import { runJsRenderedCrawl } from './jsCrawler.js';

const profileConfig = {
  quick: {
    maxDiscoveryPaths: 14,
    rateLimitBurst: 8
  },
  balanced: {
    maxDiscoveryPaths: 24,
    rateLimitBurst: 16
  },
  aggressive: {
    maxDiscoveryPaths: 40,
    rateLimitBurst: 28
  }
} as const;

const discoveryPaths = [
  '/',
  '/robots.txt',
  '/sitemap.xml',
  '/.well-known/security.txt',
  '/admin',
  '/login',
  '/api',
  '/api/v1',
  '/graphql',
  '/graphiql',
  '/swagger.json',
  '/openapi.json',
  '/swagger-ui',
  '/docs',
  '/.env',
  '/.git/config',
  '/backup.zip',
  '/db.sql',
  '/config.json',
  '/actuator',
  '/actuator/health',
  '/v2/api-docs',
  '/v3/api-docs',
  '/api-docs'
] as const;

async function fetchWithTimeout(
  input: string,
  init: RequestInit = {},
  timeoutMs = 7_000
): Promise<Response | null> {
  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), timeoutMs);

  try {
    return await fetch(input, {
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

function authHeaders(payload: ScanJobPayload): Record<string, string> {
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

function normalizeTarget(rootUrl: string): URL {
  const parsed = new URL(rootUrl);
  parsed.pathname = '';
  parsed.search = '';
  parsed.hash = '';
  return parsed;
}

function makeEndpointUrl(base: URL, path: string): string {
  return new URL(path, base).toString();
}

async function discoverEndpoints(payload: ScanJobPayload): Promise<EndpointRecord[]> {
  const base = normalizeTarget(payload.targetUrl);
  const maxPaths = profileConfig[payload.profile].maxDiscoveryPaths;
  const selected = discoveryPaths.slice(0, maxPaths);
  const endpoints: EndpointRecord[] = [];

  for (const path of selected) {
    const endpoint = makeEndpointUrl(base, path);
    const response = await fetchWithTimeout(endpoint, {
      method: 'GET',
      headers: authHeaders(payload)
    });

    if (!response) continue;

    let bodySnippet = '';
    try {
      const text = await response.text();
      bodySnippet = text.slice(0, 600);
    } catch {
      bodySnippet = '';
    }

    endpoints.push({
      url: endpoint,
      status: response.status,
      headers: response.headers,
      bodySnippet
    });
  }

  return endpoints;
}

function securityHeaderFindings(root: EndpointRecord, payload: ScanJobPayload): FindingDraft[] {
  const findings: FindingDraft[] = [];

  const headerChecks: Array<{
    key: string;
    risk: Finding['risk'];
    title: string;
    cvss: number;
  }> = [
    {
      key: 'content-security-policy',
      risk: 'medium',
      title: 'Missing Content-Security-Policy header',
      cvss: 5.3
    },
    {
      key: 'strict-transport-security',
      risk: 'medium',
      title: 'Missing Strict-Transport-Security header',
      cvss: 5.0
    },
    {
      key: 'x-frame-options',
      risk: 'low',
      title: 'Missing X-Frame-Options header',
      cvss: 3.7
    },
    {
      key: 'x-content-type-options',
      risk: 'low',
      title: 'Missing X-Content-Type-Options header',
      cvss: 3.1
    },
    {
      key: 'referrer-policy',
      risk: 'low',
      title: 'Missing Referrer-Policy header',
      cvss: 2.9
    }
  ];

  for (const check of headerChecks) {
    if (root.headers.get(check.key)) continue;

    findings.push({
      title: check.title,
      description: `${check.key} was not present in the primary response headers.`,
      risk: check.risk,
      cvss: check.cvss,
      endpoint: root.url,
      owasp: 'A05-Security-Misconfiguration',
      owaspApi: 'API8-Security-Misconfiguration',
      evidence: {
        requestSnippet: `GET ${new URL(root.url).pathname || '/'} HTTP/1.1`,
        responseSnippet: `status=${root.status}, missing=${check.key}`
      },
      remediation: `Set ${check.key} with a secure policy for this application.`
    });
  }

  const serverHeader = root.headers.get('server');
  const poweredBy = root.headers.get('x-powered-by');

  if (serverHeader || poweredBy) {
    findings.push({
      title: 'Technology fingerprint disclosed via headers',
      description: 'Server implementation details are exposed in response headers.',
      risk: 'info',
      cvss: 0,
      endpoint: root.url,
      owasp: 'A05-Security-Misconfiguration',
      owaspApi: 'API9-Improper-Inventory-Management',
      evidence: {
        requestSnippet: `GET ${new URL(root.url).pathname || '/'} HTTP/1.1`,
        responseSnippet: `server=${serverHeader ?? 'n/a'}, x-powered-by=${poweredBy ?? 'n/a'}`
      },
      remediation: 'Remove or normalize verbose infrastructure headers in production.'
    });
  }

  if (payload.authMode === 'none') {
    findings.push({
      title: 'Scan executed without authentication context',
      description: 'Unauthenticated scan may miss privileged attack surface and role-based logic issues.',
      risk: 'info',
      cvss: 0,
      endpoint: root.url,
      owasp: 'A01-Broken-Access-Control',
      owaspApi: 'API1-BOLA',
      evidence: {
        requestSnippet: 'authMode=none',
        responseSnippet: 'No session/cookie/token supplied for this scan job.'
      },
      remediation: 'Use cookie/token/scripted-login/SSO mode for deeper authenticated coverage.'
    });
  }

  return findings;
}

async function corsAndMethodFindings(
  root: EndpointRecord,
  payload: ScanJobPayload
): Promise<FindingDraft[]> {
  const findings: FindingDraft[] = [];

  const baseHeaders = authHeaders(payload);

  const corsProbe = await fetchWithTimeout(root.url, {
    method: 'GET',
    headers: {
      ...baseHeaders,
      Origin: 'https://evil.example',
    }
  });

  if (corsProbe) {
    const allowedOrigin = corsProbe.headers.get('access-control-allow-origin');
    const allowCreds = corsProbe.headers.get('access-control-allow-credentials');

    if (allowedOrigin === '*' || allowedOrigin === 'https://evil.example') {
      findings.push({
        title: 'Potentially permissive CORS policy',
        description: 'CORS policy appears to allow wildcard or reflected untrusted origin.',
        risk: 'medium',
        cvss: 6.1,
        endpoint: root.url,
        owasp: 'A05-Security-Misconfiguration',
        owaspApi: 'API8-Security-Misconfiguration',
        evidence: {
          requestSnippet: 'Origin: https://evil.example',
          responseSnippet: `access-control-allow-origin=${allowedOrigin ?? 'absent'}, access-control-allow-credentials=${allowCreds ?? 'absent'}`
        },
        remediation: 'Use strict origin allowlists and avoid wildcard/reflection with sensitive APIs.'
      });
    }
  }

  const optionsProbe = await fetchWithTimeout(root.url, {
    method: 'OPTIONS',
    headers: baseHeaders
  });

  if (optionsProbe) {
    const allow = optionsProbe.headers.get('allow') ?? '';
    const dangerous = ['PUT', 'PATCH', 'DELETE', 'TRACE'].filter((method) =>
      allow.toUpperCase().includes(method)
    );

    if (dangerous.length > 0) {
      findings.push({
        title: 'Potentially dangerous HTTP methods exposed',
        description: 'Server advertises high-risk methods that may widen attack surface.',
        risk: 'medium',
        cvss: 5.9,
        endpoint: root.url,
        owasp: 'A05-Security-Misconfiguration',
        owaspApi: 'API8-Security-Misconfiguration',
        evidence: {
          requestSnippet: `OPTIONS ${new URL(root.url).pathname || '/'} HTTP/1.1`,
          responseSnippet: `allow=${allow || 'absent'}, dangerous=${dangerous.join(',')}`
        },
        remediation: 'Disable unused HTTP verbs at gateway and application layers.'
      });
    }
  }

  return findings;
}

function sensitiveExposureFindings(endpoints: EndpointRecord[]): FindingDraft[] {
  const findings: FindingDraft[] = [];

  const exposureRules: Array<{
    pattern: RegExp;
    title: string;
    risk: Finding['risk'];
    cvss: number;
  }> = [
    {
      pattern: /\/\.env$/,
      title: 'Exposed .env file',
      risk: 'critical',
      cvss: 9.1
    },
    {
      pattern: /\/\.git\/config$/,
      title: 'Exposed Git configuration',
      risk: 'high',
      cvss: 8.3
    },
    {
      pattern: /\/backup\.zip$|\/db\.sql$/,
      title: 'Potential backup artifact exposed',
      risk: 'high',
      cvss: 7.8
    },
    {
      pattern: /\/swagger\.json$|\/openapi\.json$|\/v[23]\/api-docs$|\/api-docs$/,
      title: 'Public API schema endpoint discovered',
      risk: 'medium',
      cvss: 5.3
    },
    {
      pattern: /\/graphql$|\/graphiql$/,
      title: 'GraphQL endpoint exposed',
      risk: 'medium',
      cvss: 5.6
    }
  ];

  for (const endpoint of endpoints) {
    if (endpoint.status >= 400) continue;

    for (const rule of exposureRules) {
      if (!rule.pattern.test(new URL(endpoint.url).pathname)) continue;

      findings.push({
        title: rule.title,
        description: 'Sensitive endpoint appears reachable without authentication enforcement.',
        risk: rule.risk,
        cvss: rule.cvss,
        endpoint: endpoint.url,
        owasp: 'A05-Security-Misconfiguration',
        owaspApi: 'API9-Improper-Inventory-Management',
        evidence: {
          requestSnippet: `GET ${new URL(endpoint.url).pathname} HTTP/1.1`,
          responseSnippet: `status=${endpoint.status}, snippet=${endpoint.bodySnippet.slice(0, 200)}`
        },
        remediation: 'Restrict this endpoint by authentication, network policy, or remove exposure in production.'
      });
    }
  }

  return findings;
}

async function rateLimitFinding(payload: ScanJobPayload, root: EndpointRecord): Promise<FindingDraft | null> {
  const burstCount = profileConfig[payload.profile].rateLimitBurst;
  const baseHeaders = authHeaders(payload);
  const probes = await Promise.all(
    Array.from({ length: burstCount }).map(() =>
      fetchWithTimeout(root.url, {
        method: 'GET',
        headers: baseHeaders
      })
    )
  );

  const statuses = probes.filter(Boolean).map((response) => response!.status);
  const hasThrottle = statuses.some((code) => code === 429);
  const mostlyAllowed = statuses.filter((code) => code >= 200 && code < 500).length >= Math.ceil(burstCount * 0.8);

  if (statuses.length < Math.ceil(burstCount * 0.6) || hasThrottle || !mostlyAllowed) {
    return null;
  }

  return {
    title: 'No clear rate limiting observed during burst check',
    description: 'Burst traffic did not trigger throttling response patterns.',
    risk: 'medium',
    cvss: 5.9,
    endpoint: root.url,
    owasp: 'A04-Insecure-Design',
    owaspApi: 'API4-Unrestricted-Resource-Consumption',
    evidence: {
      requestSnippet: `burst_requests=${burstCount}`,
      responseSnippet: `statuses=${statuses.slice(0, 20).join(',')}`
    },
    remediation: 'Implement per-IP/user rate limits and abuse controls on critical routes.'
  };
}

async function subdomainDiscoveryFinding(payload: ScanJobPayload): Promise<FindingDraft | null> {
  if (!payload.includeSubdomains) return null;

  const hostname = new URL(payload.targetUrl).hostname;
  const rootDomainParts = hostname.split('.');

  if (rootDomainParts.length < 2) return null;

  const rootDomain = rootDomainParts.slice(-2).join('.');
  const candidates = ['www', 'api', 'dev', 'staging', 'test', 'beta', 'admin'];
  const discovered: string[] = [];

  for (const label of candidates) {
    const subdomain = `${label}.${rootDomain}`;
    try {
      const records = await resolve4(subdomain);
      if (records.length > 0) discovered.push(subdomain);
    } catch {
      continue;
    }
  }

  if (discovered.length === 0) return null;

  return {
    title: 'Subdomains discovered during DNS enumeration',
    description: 'Resolvable subdomains were identified and should be included in asset inventory and hardening scope.',
    risk: 'info',
    cvss: 0,
    endpoint: `https://${rootDomain}`,
    owasp: 'A05-Security-Misconfiguration',
    owaspApi: 'API9-Improper-Inventory-Management',
    evidence: {
      requestSnippet: `root_domain=${rootDomain}, wordlist=${candidates.join(',')}`,
      responseSnippet: `discovered=${discovered.join(',')}`
    },
    remediation: 'Include discovered subdomains in continuous security monitoring and endpoint policy controls.'
  };
}

export async function runDeepScan(payload: ScanJobPayload): Promise<FindingDraft[]> {
  const discovered = await discoverEndpoints(payload);
  const [crawlExtraction, jsExtraction] = await Promise.all([
    runAuthenticatedCrawlExtraction(payload, discovered),
    runJsRenderedCrawl(payload)
  ]);

  const endpointMap = new Map<string, EndpointRecord>();
  for (const item of [
    ...discovered,
    ...crawlExtraction.discoveredEndpoints,
    ...jsExtraction.discoveredEndpoints
  ]) {
    if (!endpointMap.has(item.url)) {
      endpointMap.set(item.url, item);
    }
  }
  const endpoints = [...endpointMap.values()];

  const mergedParameterMap: ParameterMap = { ...crawlExtraction.parameterMap };
  for (const [key, values] of Object.entries(jsExtraction.parameterMap)) {
    const merged = new Set(mergedParameterMap[key] ?? []);
    values.forEach((value) => merged.add(value));
    mergedParameterMap[key] = [...merged];
  }

  const root = endpoints.find((item) => new URL(item.url).pathname === '/' && item.status > 0) ?? endpoints[0];

  if (!root) {
    return [
      {
        title: 'Target unreachable during scan',
        description: 'Scanner could not establish HTTP connectivity to the target URL.',
        risk: 'medium',
        cvss: 5.0,
        endpoint: payload.targetUrl,
        owasp: 'A05-Security-Misconfiguration',
        owaspApi: 'API8-Security-Misconfiguration',
        evidence: {
          requestSnippet: `target=${payload.targetUrl}`,
          responseSnippet: 'No HTTP response received across discovery probes.'
        },
        remediation: 'Verify target availability, DNS/TLS, and network accessibility from scanner runtime.'
      }
    ];
  }

  const findings: FindingDraft[] = [];
  findings.push(...securityHeaderFindings(root, payload));
  findings.push(...(await corsAndMethodFindings(root, payload)));
  findings.push(...sensitiveExposureFindings(endpoints));
  findings.push(...(await runActivePayloadProbes(payload, endpoints, mergedParameterMap)));
  findings.push(crawlExtraction.finding);
  findings.push(jsExtraction.finding);

  const rateLimit = await rateLimitFinding(payload, root);
  if (rateLimit) findings.push(rateLimit);

  const subdomainFinding = await subdomainDiscoveryFinding(payload);
  if (subdomainFinding) findings.push(subdomainFinding);

  if (findings.length === 0) {
    findings.push({
      title: 'No immediate misconfiguration findings from baseline deep scan',
      description: 'Current probe set did not identify obvious issues; deeper authenticated and business-logic testing is still recommended.',
      risk: 'info',
      cvss: 0,
      endpoint: payload.targetUrl,
      owasp: 'A04-Insecure-Design',
      owaspApi: 'API6-Unrestricted-Access-Sensitive-Business-Flows',
      evidence: {
        requestSnippet: `profile=${payload.profile}`,
        responseSnippet: `probed_endpoints=${endpoints.length}`
      },
      remediation: 'Run authenticated profile with broader payload modules and manual verification for business logic.'
    });
  }

  return findings;
}
