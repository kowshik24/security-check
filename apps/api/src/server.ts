import 'dotenv/config';
import Fastify from 'fastify';
import cors from '@fastify/cors';
import { randomUUID } from 'node:crypto';
import { z } from 'zod';
import { toHtmlReport, toJsonReport } from '../../../packages/reporting/src/index.js';
import type {
  AuthSessionConfig,
  Finding,
  RiskLevel,
  ScanRequest,
  ScanStatus
} from '../../../packages/shared/src/index.js';
import { prisma } from './db.js';
import { cancelQueuedScan, disconnectQueue, enqueueScanJob } from './queue.js';

const app = Fastify({ logger: true });

await app.register(cors, {
  origin: (origin, callback) => {
    if (!origin) {
      callback(null, true);
      return;
    }

    const allowed =
      origin.includes('localhost:3000') ||
      origin.includes('127.0.0.1:3000') ||
      origin.includes('onrender.com');

    callback(null, allowed);
  },
  methods: ['GET', 'POST', 'OPTIONS'],
  allowedHeaders: ['Content-Type', 'Authorization']
});

const zeroTotals: Record<RiskLevel, number> = {
  critical: 0,
  high: 0,
  medium: 0,
  low: 0,
  info: 0
};

function buildEffectiveSessions(payload: ScanRequest): AuthSessionConfig[] {
  const normalized = (payload.authSessions ?? [])
    .map((session) => ({
      role: session.role.trim(),
      mode: session.mode,
      token: session.token?.trim() || undefined,
      cookie: session.cookie?.trim() || undefined
    }))
    .filter((session) => session.role.length > 0);

  if (normalized.length > 0) {
    return normalized;
  }

  return [
    {
      role: 'primary',
      mode: payload.auth.mode,
      token: payload.auth.token,
      cookie: payload.auth.cookie
    }
  ];
}

function toFinding(record: {
  id: string;
  title: string;
  description: string;
  risk: string;
  cvss: number;
  endpoint: string;
  owasp: string | null;
  owaspApi: string | null;
  requestSnippet: string;
  responseSnippet: string;
  remediation: string;
}): Finding {
  return {
    id: record.id,
    title: record.title,
    description: record.description,
    risk: record.risk as RiskLevel,
    cvss: record.cvss,
    endpoint: record.endpoint,
    owasp: record.owasp as Finding['owasp'],
    owaspApi: record.owaspApi as Finding['owaspApi'],
    evidence: {
      requestSnippet: record.requestSnippet,
      responseSnippet: record.responseSnippet
    },
    remediation: record.remediation
  };
}

function summarizeScan(scan: {
  id: string;
  status: string;
  startedAt: Date | null;
  finishedAt: Date | null;
  findings: Array<{ risk: string }>;
}) {
  const totals = scan.findings.reduce(
    (acc, finding) => {
      const risk = finding.risk as RiskLevel;
      if (risk in acc) {
        acc[risk] += 1;
      }
      return acc;
    },
    { ...zeroTotals }
  );

  return {
    scanId: scan.id,
    status: scan.status as ScanStatus,
    startedAt: scan.startedAt?.toISOString(),
    finishedAt: scan.finishedAt?.toISOString(),
    totals
  };
}

const scanRequestSchema = z.object({
  target: z.object({
    rootUrl: z.string().url(),
    includeSubdomains: z.boolean(),
    ownershipProof: z
      .object({
        method: z.enum(['dns_txt', 'http_file', 'none']),
        value: z.string().optional()
      })
      .optional()
  }),
  auth: z.object({
    mode: z.enum(['none', 'cookie', 'token', 'scripted-login', 'sso-session']),
    token: z.string().optional(),
    cookie: z.string().optional(),
    loginScriptId: z.string().optional()
  }),
  authSessions: z
    .array(
      z.object({
        role: z.string().min(1),
        mode: z.enum(['none', 'cookie', 'token', 'scripted-login', 'sso-session']),
        token: z.string().optional(),
        cookie: z.string().optional()
      })
    )
    .max(8)
    .optional(),
  profile: z.enum(['quick', 'balanced', 'aggressive']),
  requestedBy: z.string().min(1)
});

app.get('/health', async () => ({ ok: true }));

app.post('/scans', async (request, reply) => {
  const parsed = scanRequestSchema.safeParse(request.body);
  if (!parsed.success) {
    return reply.status(400).send({ error: parsed.error.flatten() });
  }

  const payload: ScanRequest = parsed.data;
  const sessions = buildEffectiveSessions(payload);
  const proofMethod = payload.target.ownershipProof?.method ?? 'none';
  const isDeepProfile = payload.profile === 'aggressive' || payload.profile === 'balanced';
  const hasOwnershipProof = proofMethod === 'dns_txt' || proofMethod === 'http_file';

  if (isDeepProfile && !hasOwnershipProof) {
    return reply.status(403).send({
      error:
        'Deep scans require ownership proof. Provide ownershipProof.method as dns_txt or http_file.'
    });
  }

  const scanId = randomUUID();

  await prisma.scan.create({
    data: {
      id: scanId,
      rootUrl: payload.target.rootUrl,
      includeSubs: payload.target.includeSubdomains,
      proofMethod: proofMethod,
      profile: payload.profile,
      authMode: payload.auth.mode,
      authToken: payload.auth.token,
      authCookie: payload.auth.cookie,
      requestedBy: payload.requestedBy,
      status: 'queued',
      sessions: {
        create: sessions.map((session) => ({
          role: session.role,
          mode: session.mode,
          token: session.token,
          cookie: session.cookie
        }))
      }
    }
  });

  await enqueueScanJob({
    scanId,
    targetUrl: payload.target.rootUrl,
    includeSubdomains: payload.target.includeSubdomains,
    profile: payload.profile,
    authMode: payload.auth.mode,
    authToken: payload.auth.token,
    authCookie: payload.auth.cookie,
    authSessions: sessions
  });

  return reply.status(202).send({ scanId, status: 'queued' });
});

app.get('/scans', async () => {
  const scans = await prisma.scan.findMany({
    orderBy: { createdAt: 'desc' },
    take: 100
  });

  return scans.map((scan) => ({
    id: scan.id,
    status: scan.status,
    createdAt: scan.createdAt.toISOString(),
    target: scan.rootUrl
  }));
});

app.get('/scans/:scanId', async (request, reply) => {
  const params = z.object({ scanId: z.string() }).safeParse(request.params);
  if (!params.success) return reply.status(400).send({ error: 'Invalid scanId' });

  const scan = await prisma.scan.findUnique({
    where: { id: params.data.scanId },
    include: {
      findings: {
        select: { risk: true }
      }
    }
  });

  if (!scan) return reply.status(404).send({ error: 'Scan not found' });

  return {
    summary: summarizeScan(scan),
    target: {
      rootUrl: scan.rootUrl,
      includeSubdomains: scan.includeSubs,
      ownershipProof: {
        method: scan.proofMethod
      }
    },
    authMode: scan.authMode,
    profile: scan.profile
  };
});

app.post('/scans/:scanId/requeue', async (request, reply) => {
  const params = z.object({ scanId: z.string() }).safeParse(request.params);
  if (!params.success) return reply.status(400).send({ error: 'Invalid scanId' });

  const scan = await prisma.scan.findUnique({ where: { id: params.data.scanId } });
  if (!scan) return reply.status(404).send({ error: 'Scan not found' });

  const scanSessions = await prisma.scanSession.findMany({
    where: { scanId: scan.id },
    orderBy: { createdAt: 'asc' }
  });

  await prisma.scan.update({
    where: { id: scan.id },
    data: {
      status: 'queued',
      errorMessage: null,
      startedAt: null,
      finishedAt: null
    }
  });

  await enqueueScanJob({
    scanId: scan.id,
    targetUrl: scan.rootUrl,
    includeSubdomains: scan.includeSubs,
    profile: scan.profile as 'quick' | 'balanced' | 'aggressive',
    authMode: scan.authMode as
      | 'none'
      | 'cookie'
      | 'token'
      | 'scripted-login'
      | 'sso-session',
    authToken: scan.authToken ?? undefined,
    authCookie: scan.authCookie ?? undefined,
    authSessions: scanSessions.map((session) => ({
      role: session.role,
      mode: session.mode as AuthSessionConfig['mode'],
      token: session.token ?? undefined,
      cookie: session.cookie ?? undefined
    }))
  });

  return { scanId: scan.id, status: 'queued' };
});

app.get('/scans/:scanId/report.html', async (request, reply) => {
  const params = z.object({ scanId: z.string() }).safeParse(request.params);
  if (!params.success) return reply.status(400).send({ error: 'Invalid scanId' });
  const scan = await prisma.scan.findUnique({
    where: { id: params.data.scanId },
    include: {
      findings: true
    }
  });
  if (!scan) return reply.status(404).send({ error: 'Scan not found' });

  const summary = summarizeScan(scan);
  const findings = scan.findings.map(toFinding);
  const html = toHtmlReport(summary, findings);
  reply.header('Content-Type', 'text/html; charset=utf-8');
  return html;
});

app.get('/scans/:scanId/report.json', async (request, reply) => {
  const params = z.object({ scanId: z.string() }).safeParse(request.params);
  if (!params.success) return reply.status(400).send({ error: 'Invalid scanId' });
  const scan = await prisma.scan.findUnique({
    where: { id: params.data.scanId },
    include: {
      findings: true
    }
  });
  if (!scan) return reply.status(404).send({ error: 'Scan not found' });

  const summary = summarizeScan(scan);
  const findings = scan.findings.map(toFinding);
  reply.header('Content-Type', 'application/json; charset=utf-8');
  return toJsonReport(summary, findings);
});

app.post('/scans/:scanId/cancel', async (request, reply) => {
  const params = z.object({ scanId: z.string() }).safeParse(request.params);
  if (!params.success) return reply.status(400).send({ error: 'Invalid scanId' });

  const existing = await prisma.scan.findUnique({ where: { id: params.data.scanId } });
  if (!existing) return reply.status(404).send({ error: 'Scan not found' });

  await cancelQueuedScan(existing.id);
  const updated = await prisma.scan.update({
    where: { id: existing.id },
    data: {
      status: 'canceled',
      finishedAt: new Date()
    }
  });

  return {
    scanId: updated.id,
    status: updated.status
  };
});

const port = Number(process.env.PORT ?? 4000);

app.listen({ port, host: '0.0.0.0' }).catch((error) => {
  app.log.error(error);
  process.exit(1);
});

const shutdown = async (): Promise<void> => {
  await disconnectQueue();
  await prisma.$disconnect();
  process.exit(0);
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);
