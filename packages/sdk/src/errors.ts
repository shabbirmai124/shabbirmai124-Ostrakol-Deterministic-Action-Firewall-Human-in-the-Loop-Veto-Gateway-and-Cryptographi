export class OstrakonVetoError extends Error {
  readonly callId: string;
  readonly shardId?: string;
  readonly tool: string;
  readonly ruleId: string | null;
  readonly reason: string;
  readonly reviewer?: string;

  constructor(params: {
    callId: string;
    shardId?: string;
    tool: string;
    ruleId: string | null;
    reason: string;
    reviewer?: string;
    message?: string;
  }) {
    super(params.message ?? `Ostrakon VETO on tool "${params.tool}": ${params.reason}`);
    this.name = 'OstrakonVetoError';
    this.callId = params.callId;
    this.shardId = params.shardId;
    this.tool = params.tool;
    this.ruleId = params.ruleId;
    this.reason = params.reason;
    this.reviewer = params.reviewer;
  }
}

export class OstrakonTimeoutError extends OstrakonVetoError {
  readonly timeoutMs: number;

  constructor(params: {
    callId: string;
    shardId?: string;
    tool: string;
    ruleId: string | null;
    reason: string;
    timeoutMs: number;
  }) {
    super({
      ...params,
      reviewer: 'ostrakon-timeout-guard',
      message: `Ostrakon TIMEOUT (${params.timeoutMs}ms fail-closed veto) on tool "${params.tool}": ${params.reason}`,
    });
    this.name = 'OstrakonTimeoutError';
    this.timeoutMs = params.timeoutMs;
  }
}
