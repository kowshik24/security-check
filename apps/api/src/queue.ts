import { Queue } from 'bullmq';
import type { ScanJobPayload } from '../../../packages/shared/src/index.js';

const redisUrl = new URL(process.env.REDIS_URL ?? 'redis://localhost:6379');

const connection = {
  host: redisUrl.hostname,
  port: Number(redisUrl.port || 6379),
  password: redisUrl.password || undefined
};

export const scanQueue = new Queue<ScanJobPayload, void, 'scan-execution'>('scan-jobs', {
  connection,
  defaultJobOptions: {
    removeOnComplete: 100,
    removeOnFail: 200,
    attempts: 2,
    backoff: {
      type: 'fixed',
      delay: 10_000
    }
  }
});

export async function enqueueScanJob(payload: ScanJobPayload): Promise<void> {
  await scanQueue.add('scan-execution', payload, { jobId: payload.scanId });
}

export async function cancelQueuedScan(scanId: string): Promise<void> {
  const job = await scanQueue.getJob(scanId);
  if (job) {
    await job.remove();
  }
}

export async function disconnectQueue(): Promise<void> {
  await scanQueue.close();
}
