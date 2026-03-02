import type {
  Finding,
  ScanRequest,
  ScanStatus,
  ScanSummary
} from '../../../packages/shared/src/index.js';

export interface ScanRecord {
  id: string;
  request: ScanRequest;
  status: ScanStatus;
  createdAt: string;
  startedAt?: string;
  finishedAt?: string;
  findings: Finding[];
}

const scans = new Map<string, ScanRecord>();

export function createScanRecord(id: string, request: ScanRequest): ScanRecord {
  const record: ScanRecord = {
    id,
    request,
    status: 'queued',
    createdAt: new Date().toISOString(),
    findings: []
  };
  scans.set(id, record);
  return record;
}

export function getScanRecord(id: string): ScanRecord | undefined {
  return scans.get(id);
}

export function listScanRecords(): ScanRecord[] {
  return [...scans.values()];
}

export function updateScanStatus(id: string, status: ScanStatus): ScanRecord | undefined {
  const record = scans.get(id);
  if (!record) return undefined;
  record.status = status;
  if (status === 'running' && !record.startedAt) {
    record.startedAt = new Date().toISOString();
  }
  if (status === 'completed' || status === 'failed' || status === 'canceled') {
    record.finishedAt = new Date().toISOString();
  }
  return record;
}

export function setFindings(id: string, findings: Finding[]): ScanRecord | undefined {
  const record = scans.get(id);
  if (!record) return undefined;
  record.findings = findings;
  return record;
}

export function toSummary(record: ScanRecord): ScanSummary {
  const totals = record.findings.reduce(
    (acc, finding) => {
      acc[finding.risk] += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  );

  return {
    scanId: record.id,
    status: record.status,
    startedAt: record.startedAt,
    finishedAt: record.finishedAt,
    totals
  };
}
