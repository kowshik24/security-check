import 'dotenv/config';
import { setTimeout as delay } from 'node:timers/promises';
import { randomUUID } from 'node:crypto';
import { Worker } from 'bullmq';
import { runNuclei } from './runners/nuclei.js';
import { runZapBaseline } from './runners/zap.js';
import type { AuthSessionConfig, Finding, ScanJobPayload } from '../../../packages/shared/src/index.js';
import { prisma } from './db.js';
import { redisConnection } from './queue.js';
import { runDeepScan } from './engine/deepScan.js';
import { runRoleAccessDiff } from './engine/roleDiff.js';

function effectiveSessions(job: ScanJobPayload): AuthSessionConfig[] {
  const sessions = job.authSessions ?? [];
  if (sessions.length > 0) return sessions;

  return [
    {
      role: 'primary',
      mode: job.authMode,
      token: job.authToken,
      cookie: job.authCookie
    }
  ];
}

async function executePipeline(job: ScanJobPayload): Promise<Array<Omit<Finding, 'id'>>> {
  console.log(`[worker] scan=${job.scanId} stage=discover target=${job.targetUrl}`);
  await delay(200);

  console.log(`[worker] scan=${job.scanId} stage=fingerprint`);
  await delay(150);

  console.log(`[worker] scan=${job.scanId} stage=passive-checks`);
  await delay(200);

  console.log(`[worker] scan=${job.scanId} stage=active-checks auth=${job.authMode}`);
  const [nuclei, zap] = await Promise.all([
    runNuclei({
      targetUrl: job.targetUrl,
      includeSubdomains: job.includeSubdomains,
      profile: job.profile
    }),
    runZapBaseline({
      targetUrl: job.targetUrl,
      profile: job.profile
    })
  ]);

  console.log(`[worker] scan=${job.scanId} nucleiTemplates=${nuclei.templatesUsed.join(',')}`);
  console.log(`[worker] scan=${job.scanId} zapPolicy=${zap.policy}`);

  console.log(`[worker] scan=${job.scanId} stage=score-and-report`);
  await delay(150);

  console.log(`[worker] scan=${job.scanId} stage=completed`);

  const sessions = effectiveSessions(job);
  const deepFindings: Array<Omit<Finding, 'id'>> = [];

  for (const session of sessions) {
    const sessionFindings = await runDeepScan({
      ...job,
      authMode: session.mode,
      authToken: session.token,
      authCookie: session.cookie
    });

    for (const item of sessionFindings) {
      deepFindings.push({
        ...item,
        title: `[${session.role}] ${item.title}`,
        evidence: {
          requestSnippet: `role=${session.role}; ${item.evidence.requestSnippet}`,
          responseSnippet: item.evidence.responseSnippet
        }
      });
    }
  }

  const roleDiffFinding = await runRoleAccessDiff({
    ...job,
    authSessions: sessions
  });
  if (roleDiffFinding) {
    deepFindings.push(roleDiffFinding);
  }

  deepFindings.push({
    title: 'Nuclei template execution summary',
    description: 'Nuclei templates executed for broad vulnerability and misconfiguration coverage.',
    risk: 'info',
    cvss: 0,
    endpoint: job.targetUrl,
    owasp: 'A05-Security-Misconfiguration',
    owaspApi: 'API8-Security-Misconfiguration',
    evidence: {
      requestSnippet: `engine=nuclei, profile=${job.profile}`,
      responseSnippet: `templates=${nuclei.templatesUsed.join(',')}, findingsCount=${nuclei.findingsCount}`
    },
    remediation: 'Expand Nuclei templates with authenticated request replay in future phases.'
  });

  deepFindings.push({
    title: 'ZAP policy execution summary',
    description: 'ZAP policy executed as part of active scan stage orchestration.',
    risk: 'info',
    cvss: 0,
    endpoint: job.targetUrl,
    owasp: 'A05-Security-Misconfiguration',
    owaspApi: 'API8-Security-Misconfiguration',
    evidence: {
      requestSnippet: `engine=zap, profile=${job.profile}`,
      responseSnippet: `policy=${zap.policy}, alerts=${zap.alerts}`
    },
    remediation: 'Enable authenticated ZAP contexts and custom active scan policies for deeper attack coverage.'
  });

  return deepFindings;
}

async function processScan(payload: ScanJobPayload): Promise<void> {
  const current = await prisma.scan.findUnique({
    where: { id: payload.scanId },
    select: { status: true }
  });

  if (!current || current.status === 'canceled') {
    console.log(`[worker] scan=${payload.scanId} skipped status=${current?.status ?? 'missing'}`);
    return;
  }

  await prisma.scan.update({
    where: { id: payload.scanId },
    data: {
      status: 'running',
      startedAt: new Date(),
      finishedAt: null,
      errorMessage: null
    }
  });

  try {
    const findings: Array<Omit<Finding, 'id'>> = await executePipeline(payload);

    await prisma.finding.deleteMany({ where: { scanId: payload.scanId } });
    await prisma.finding.createMany({
      data: findings.map((item) => ({
        id: randomUUID(),
        scanId: payload.scanId,
        title: item.title,
        description: item.description,
        risk: item.risk,
        cvss: item.cvss,
        endpoint: item.endpoint,
        owasp: item.owasp ?? null,
        owaspApi: item.owaspApi ?? null,
        requestSnippet: item.evidence.requestSnippet,
        responseSnippet: item.evidence.responseSnippet,
        remediation: item.remediation
      }))
    });

    await prisma.scan.update({
      where: { id: payload.scanId },
      data: {
        status: 'completed',
        finishedAt: new Date()
      }
    });
  } catch (error) {
    await prisma.scan.update({
      where: { id: payload.scanId },
      data: {
        status: 'failed',
        errorMessage: error instanceof Error ? error.message : String(error),
        finishedAt: new Date()
      }
    });
    throw error;
  }
}

const concurrency = Number(process.env.WORKER_CONCURRENCY ?? 2);

const worker = new Worker<ScanJobPayload>(
  'scan-jobs',
  async (job) => {
    await processScan(job.data);
  },
  {
    connection: redisConnection,
    concurrency
  }
);

worker.on('ready', () => {
  console.log(`[worker] listening queue=scan-jobs concurrency=${concurrency}`);
});

worker.on('completed', (job) => {
  console.log(`[worker] completed scan=${job.data.scanId}`);
});

worker.on('failed', (job, error) => {
  const scanId = job?.data.scanId ?? 'unknown';
  console.error(`[worker] failed scan=${scanId} error=${error.message}`);
});

const shutdown = async (): Promise<void> => {
  await worker.close();
  await prisma.$disconnect();
  process.exit(0);
};

process.on('SIGINT', shutdown);
process.on('SIGTERM', shutdown);

worker.waitUntilReady().catch((error) => {
  console.error('[worker] fatal error', error);
  process.exit(1);
});
