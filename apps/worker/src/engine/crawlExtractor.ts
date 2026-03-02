import type { ScanJobPayload } from '../../../../packages/shared/src/index.js';
import type { CrawlExtractionResult, EndpointRecord, ParameterMap } from './types.js';

function buildAuthHeaders(payload: ScanJobPayload): Record<string, string> {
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
  timeoutMs = 9_000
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

function resolvePath(baseUrl: string, candidate: string): string | null {
  try {
    const resolved = new URL(candidate, baseUrl);
    if (!['http:', 'https:'].includes(resolved.protocol)) return null;
    return resolved.toString();
  } catch {
    return null;
  }
}

function sameHost(a: string, b: string): boolean {
  try {
    return new URL(a).hostname === new URL(b).hostname;
  } catch {
    return false;
  }
}

function extractLinksAndForms(html: string, pageUrl: string): { links: string[]; params: string[] } {
  const links = new Set<string>();
  const params = new Set<string>();

  const hrefRegex = /href\s*=\s*["']([^"'#]+)["']/gi;
  const srcRegex = /src\s*=\s*["']([^"'#]+)["']/gi;
  const formActionRegex = /<form[^>]*action\s*=\s*["']([^"']+)["'][^>]*>/gi;
  const inputNameRegex = /<(input|select|textarea)[^>]*name\s*=\s*["']([^"']+)["'][^>]*>/gi;

  let match: RegExpExecArray | null;

  while ((match = hrefRegex.exec(html)) !== null) {
    const resolved = resolvePath(pageUrl, match[1]);
    if (resolved) links.add(resolved);
  }

  while ((match = srcRegex.exec(html)) !== null) {
    const resolved = resolvePath(pageUrl, match[1]);
    if (resolved) links.add(resolved);
  }

  while ((match = formActionRegex.exec(html)) !== null) {
    const resolved = resolvePath(pageUrl, match[1]);
    if (resolved) links.add(resolved);
  }

  while ((match = inputNameRegex.exec(html)) !== null) {
    const value = match[2].trim();
    if (value) params.add(value);
  }

  return {
    links: [...links],
    params: [...params]
  };
}

function mergeParameterMap(target: ParameterMap, source: ParameterMap): void {
  for (const [key, values] of Object.entries(source)) {
    const existing = new Set(target[key] ?? []);
    values.forEach((value) => existing.add(value));
    target[key] = [...existing];
  }
}

export async function runAuthenticatedCrawlExtraction(
  payload: ScanJobPayload,
  seedEndpoints: EndpointRecord[]
): Promise<CrawlExtractionResult> {
  const profileLimits = {
    quick: { maxPages: 8, maxDepth: 1 },
    balanced: { maxPages: 16, maxDepth: 2 },
    aggressive: { maxPages: 30, maxDepth: 3 }
  } as const;

  const limits = profileLimits[payload.profile];
  const baseHost = new URL(payload.targetUrl).hostname;
  const authHeaders = buildAuthHeaders(payload);

  const queue: Array<{ url: string; depth: number }> = [];
  const visited = new Set<string>();
  const discoveredEndpoints: EndpointRecord[] = [];
  const parameterMap: ParameterMap = {};

  const seed = [payload.targetUrl, ...seedEndpoints.map((item) => item.url)];
  for (const url of seed) {
    if (sameHost(payload.targetUrl, url)) queue.push({ url, depth: 0 });
  }

  while (queue.length > 0 && visited.size < limits.maxPages) {
    const current = queue.shift();
    if (!current) break;
    if (visited.has(current.url)) continue;

    visited.add(current.url);
    const response = await fetchWithTimeout(current.url, {
      method: 'GET',
      headers: authHeaders
    });
    if (!response) continue;

    let html = '';
    try {
      html = await response.text();
    } catch {
      html = '';
    }

    const endpointRecord: EndpointRecord = {
      url: current.url,
      status: response.status,
      headers: response.headers,
      bodySnippet: html.slice(0, 700)
    };
    discoveredEndpoints.push(endpointRecord);

    const currentUrl = new URL(current.url);
    const pathKey = currentUrl.origin + currentUrl.pathname;
    const currentParams = new Set<string>();
    currentUrl.searchParams.forEach((_, key) => currentParams.add(key));

    const { links, params } = extractLinksAndForms(html, current.url);
    params.forEach((name) => currentParams.add(name));

    parameterMap[pathKey] = [...new Set([...(parameterMap[pathKey] ?? []), ...currentParams])];

    if (current.depth >= limits.maxDepth) continue;

    for (const link of links) {
      try {
        const parsed = new URL(link);
        if (parsed.hostname !== baseHost) continue;
        if (visited.has(link)) continue;
        if (queue.some((item) => item.url === link)) continue;
        queue.push({ url: link, depth: current.depth + 1 });
      } catch {
        continue;
      }
    }
  }

  mergeParameterMap(parameterMap, {});

  const finding = {
    title: 'Authenticated crawl and parameter extraction summary',
    description:
      'Crawler traversed same-host pages, extracted form/query parameters, and enriched payload probe targets.',
    risk: 'info' as const,
    cvss: 0,
    endpoint: payload.targetUrl,
    owasp: 'A04-Insecure-Design' as const,
    owaspApi: 'API9-Improper-Inventory-Management' as const,
    evidence: {
      requestSnippet: `pages_visited=${visited.size}, max_depth=${limits.maxDepth}, auth_mode=${payload.authMode}`,
      responseSnippet: `discovered_endpoints=${discoveredEndpoints.length}, parameterized_paths=${Object.keys(parameterMap).length}`
    },
    remediation:
      'Expand authenticated role contexts and add JavaScript-rendered crawling for SPA endpoint extraction.'
  };

  return {
    discoveredEndpoints,
    parameterMap,
    finding
  };
}
