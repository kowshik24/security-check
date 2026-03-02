import { chromium } from 'playwright';
import type { ScanJobPayload } from '../../../../packages/shared/src/index.js';
import type { CrawlExtractionResult, EndpointRecord, ParameterMap } from './types.js';

function buildAuthHeaders(payload: ScanJobPayload): Record<string, string> {
  const headers: Record<string, string> = {
    'User-Agent': 'security-check-scanner-js-crawler/0.1'
  };

  if (payload.authMode === 'token' && payload.authToken) {
    headers.Authorization = `Bearer ${payload.authToken}`;
  }

  if ((payload.authMode === 'cookie' || payload.authMode === 'sso-session') && payload.authCookie) {
    headers.Cookie = payload.authCookie;
  }

  return headers;
}

function profilePageLimit(profile: ScanJobPayload['profile']): number {
  if (profile === 'quick') return 4;
  if (profile === 'balanced') return 8;
  return 14;
}

function mergeParameterMap(target: ParameterMap, source: ParameterMap): void {
  for (const [path, params] of Object.entries(source)) {
    const merged = new Set(target[path] ?? []);
    params.forEach((item) => merged.add(item));
    target[path] = [...merged];
  }
}

function paramsFromUrl(urlValue: string): string[] {
  try {
    const parsed = new URL(urlValue);
    const params = new Set<string>();
    parsed.searchParams.forEach((_, key) => params.add(key));
    return [...params];
  } catch {
    return [];
  }
}

export async function runJsRenderedCrawl(payload: ScanJobPayload): Promise<CrawlExtractionResult> {
  const discoveredEndpoints: EndpointRecord[] = [];
  const parameterMap: ParameterMap = {};

  let browser;
  try {
    browser = await chromium.launch({ headless: true });
    const context = await browser.newContext({
      extraHTTPHeaders: buildAuthHeaders(payload),
      ignoreHTTPSErrors: true
    });

    const page = await context.newPage();
    const targetHost = new URL(payload.targetUrl).hostname;
    const endpointMeta = new Map<string, { status: number; snippet: string }>();
    const networkUrls = new Set<string>();
    const queue = [payload.targetUrl];
    const visited = new Set<string>();

    page.on('response', async (response) => {
      const url = response.url();
      try {
        const parsed = new URL(url);
        if (parsed.hostname !== targetHost) return;
      } catch {
        return;
      }

      networkUrls.add(url);

      if (!endpointMeta.has(url)) {
        let bodySnippet = '';
        try {
          const text = await response.text();
          bodySnippet = text.slice(0, 700);
        } catch {
          bodySnippet = '';
        }

        endpointMeta.set(url, {
          status: response.status(),
          snippet: bodySnippet
        });
      }
    });

    const maxPages = profilePageLimit(payload.profile);

    while (queue.length > 0 && visited.size < maxPages) {
      const current = queue.shift();
      if (!current || visited.has(current)) continue;
      visited.add(current);

      try {
        await page.goto(current, {
          waitUntil: 'networkidle',
          timeout: 20_000
        });
      } catch {
        continue;
      }

      const domExtraction = await page.evaluate(() => {
        const links = Array.from(document.querySelectorAll('a[href]'))
          .map((item) => item.getAttribute('href') || '')
          .filter(Boolean);

        const scriptSrc = Array.from(document.querySelectorAll('script[src]'))
          .map((item) => item.getAttribute('src') || '')
          .filter(Boolean);

        const formActions = Array.from(document.querySelectorAll('form[action]'))
          .map((item) => item.getAttribute('action') || '')
          .filter(Boolean);

        const formNames = Array.from(
          document.querySelectorAll('input[name], select[name], textarea[name]')
        )
          .map((item) => item.getAttribute('name') || '')
          .filter(Boolean);

        return {
          links,
          scriptSrc,
          formActions,
          formNames
        };
      });

      const currentUrl = new URL(current);
      const currentPathKey = currentUrl.origin + currentUrl.pathname;
      parameterMap[currentPathKey] = [
        ...new Set([...(parameterMap[currentPathKey] ?? []), ...domExtraction.formNames])
      ];

      const candidateUrls = [
        ...domExtraction.links,
        ...domExtraction.scriptSrc,
        ...domExtraction.formActions
      ];

      for (const candidate of candidateUrls) {
        try {
          const resolved = new URL(candidate, current).toString();
          const parsed = new URL(resolved);
          if (parsed.hostname !== targetHost) continue;

          networkUrls.add(resolved);

          const pathKey = parsed.origin + parsed.pathname;
          const extractedParams = paramsFromUrl(resolved);
          if (extractedParams.length > 0) {
            const existing = new Set(parameterMap[pathKey] ?? []);
            extractedParams.forEach((item) => existing.add(item));
            parameterMap[pathKey] = [...existing];
          }

          if (!visited.has(resolved) && queue.length < maxPages * 3) {
            queue.push(resolved);
          }
        } catch {
          continue;
        }
      }
    }

    for (const url of networkUrls) {
      const meta = endpointMeta.get(url) ?? { status: 0, snippet: '' };
      discoveredEndpoints.push({
        url,
        status: meta.status,
        headers: new Headers(),
        bodySnippet: meta.snippet
      });
    }

    await context.close();
    await browser.close();

    return {
      discoveredEndpoints,
      parameterMap,
      finding: {
        title: 'JavaScript-rendered crawl summary',
        description:
          'Headless browser crawl captured SPA/network endpoints and extracted client-side parameter targets.',
        risk: 'info',
        cvss: 0,
        endpoint: payload.targetUrl,
        owasp: 'A04-Insecure-Design',
        owaspApi: 'API9-Improper-Inventory-Management',
        evidence: {
          requestSnippet: `engine=playwright, max_pages=${profilePageLimit(payload.profile)}, auth_mode=${payload.authMode}`,
          responseSnippet: `js_endpoints=${discoveredEndpoints.length}, parameterized_paths=${Object.keys(parameterMap).length}`
        },
        remediation:
          'Retain JS crawling for SPA coverage and add route-specific authenticated user journeys for deeper endpoint discovery.'
      }
    };
  } catch (error) {
    if (browser) {
      await browser.close().catch(() => undefined);
    }

    return {
      discoveredEndpoints: [],
      parameterMap: {},
      finding: {
        title: 'JavaScript-rendered crawl unavailable',
        description:
          'Playwright crawler could not run in this environment; scan continued with server-side crawling only.',
        risk: 'info',
        cvss: 0,
        endpoint: payload.targetUrl,
        owasp: 'A04-Insecure-Design',
        owaspApi: 'API9-Improper-Inventory-Management',
        evidence: {
          requestSnippet: `engine=playwright, auth_mode=${payload.authMode}`,
          responseSnippet: error instanceof Error ? error.message : String(error)
        },
        remediation:
          'Install Playwright browser binaries in worker runtime (`npx playwright install chromium`) and retry.'
      }
    };
  }
}
