export interface NucleiExecutionInput {
  targetUrl: string;
  includeSubdomains: boolean;
  profile: 'quick' | 'balanced' | 'aggressive';
}

export interface NucleiResult {
  engine: 'nuclei';
  findingsCount: number;
  templatesUsed: string[];
}

export async function runNuclei(input: NucleiExecutionInput): Promise<NucleiResult> {
  const templatesByProfile: Record<NucleiExecutionInput['profile'], string[]> = {
    quick: ['http/misconfiguration'],
    balanced: ['http/misconfiguration', 'http/cves'],
    aggressive: ['http/misconfiguration', 'http/cves', 'http/exposures', 'network/default-logins']
  };

  return {
    engine: 'nuclei',
    findingsCount: 0,
    templatesUsed: templatesByProfile[input.profile]
  };
}
