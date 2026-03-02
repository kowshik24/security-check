export interface ZapExecutionInput {
  targetUrl: string;
  profile: 'quick' | 'balanced' | 'aggressive';
}

export interface ZapResult {
  engine: 'zap';
  alerts: number;
  policy: string;
}

export async function runZapBaseline(input: ZapExecutionInput): Promise<ZapResult> {
  const policy = input.profile === 'aggressive' ? 'deep-active' : 'baseline';
  return {
    engine: 'zap',
    alerts: 0,
    policy
  };
}
