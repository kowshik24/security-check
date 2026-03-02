import type { Finding, RiskLevel } from '../../shared/src/index.js';

export function cvssToRiskLevel(score: number): RiskLevel {
  if (score >= 9.0) return 'critical';
  if (score >= 7.0) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0) return 'low';
  return 'info';
}

export function normalizeFindingRisk(finding: Omit<Finding, 'risk'>): Finding {
  return {
    ...finding,
    risk: cvssToRiskLevel(finding.cvss)
  };
}

export function scoreSummary(findings: Finding[]): Record<RiskLevel, number> {
  return findings.reduce<Record<RiskLevel, number>>(
    (acc, item) => {
      acc[item.risk] += 1;
      return acc;
    },
    { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
  );
}
