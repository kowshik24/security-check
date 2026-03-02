export type ScanStatus =
  | 'created'
  | 'queued'
  | 'running'
  | 'completed'
  | 'failed'
  | 'canceled';

export type RiskLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type OwaspCategory =
  | 'A01-Broken-Access-Control'
  | 'A02-Cryptographic-Failures'
  | 'A03-Injection'
  | 'A04-Insecure-Design'
  | 'A05-Security-Misconfiguration'
  | 'A06-Vulnerable-Components'
  | 'A07-Identification-Auth-Failures'
  | 'A08-Software-Data-Integrity-Failures'
  | 'A09-Security-Logging-Failures'
  | 'A10-SSRF';

export type OwaspApiCategory =
  | 'API1-BOLA'
  | 'API2-Broken-Auth'
  | 'API3-BOPLA'
  | 'API4-Unrestricted-Resource-Consumption'
  | 'API5-BFLA'
  | 'API6-Unrestricted-Access-Sensitive-Business-Flows'
  | 'API7-SSRF'
  | 'API8-Security-Misconfiguration'
  | 'API9-Improper-Inventory-Management'
  | 'API10-Unsafe-Consumption-APIs';

export interface ScanTarget {
  rootUrl: string;
  includeSubdomains: boolean;
  ownershipProof?: {
    method: 'dns_txt' | 'http_file' | 'none';
    value?: string;
  };
}

export interface ScanAuthConfig {
  mode: 'none' | 'cookie' | 'token' | 'scripted-login' | 'sso-session';
  token?: string;
  cookie?: string;
  loginScriptId?: string;
}

export interface AuthSessionConfig {
  role: string;
  mode: ScanAuthConfig['mode'];
  token?: string;
  cookie?: string;
}

export interface ScanRequest {
  target: ScanTarget;
  auth: ScanAuthConfig;
  authSessions?: AuthSessionConfig[];
  profile: 'quick' | 'balanced' | 'aggressive';
  requestedBy: string;
}

export interface ScanJobPayload {
  scanId: string;
  targetUrl: string;
  includeSubdomains: boolean;
  profile: 'quick' | 'balanced' | 'aggressive';
  authMode: ScanAuthConfig['mode'];
  authToken?: string;
  authCookie?: string;
  authSessions?: AuthSessionConfig[];
}

export interface Finding {
  id: string;
  title: string;
  description: string;
  risk: RiskLevel;
  cvss: number;
  endpoint: string;
  owasp?: OwaspCategory;
  owaspApi?: OwaspApiCategory;
  evidence: {
    requestSnippet: string;
    responseSnippet: string;
  };
  remediation: string;
}

export interface ScanSummary {
  scanId: string;
  status: ScanStatus;
  startedAt?: string;
  finishedAt?: string;
  totals: Record<RiskLevel, number>;
}
