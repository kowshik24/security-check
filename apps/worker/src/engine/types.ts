import type { Finding } from '../../../../packages/shared/src/index.js';

export type FindingDraft = Omit<Finding, 'id'>;

export type EndpointRecord = {
  url: string;
  status: number;
  headers: Headers;
  bodySnippet: string;
};

export type ParameterMap = Record<string, string[]>;

export interface CrawlExtractionResult {
  discoveredEndpoints: EndpointRecord[];
  parameterMap: ParameterMap;
  finding: FindingDraft;
}
