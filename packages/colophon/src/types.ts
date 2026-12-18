import type { HumanVerdict, PolicyAction } from '@ostrakol/policy-engine';

export type ColophonEventType =
  | 'colophon.genesis'
  | 'run.started'
  | 'tool.proposed'
  | 'policy.evaluated'
  | 'ostrakon.paused'
  | 'ostrakon.verdict'
  | 'tool.executed'
  | 'tool.blocked'
  | 'run.finished'
  | 'colophon.sealed'
  | 'killswitch.triggered';

export interface ColophonActor {
  agentId: string;
  framework?: string;
  model?: string;
  environment?: string;
  sessionId?: string;
}

export interface UnsignedColophonEntry {
  version: '1';
  seq: number;
  id: string;
  timestamp: string;
  timestampMs: number;
  runId: string;
  eventType: ColophonEventType;
  actor: ColophonActor;
  payload: Record<string, unknown>;
  prevHash: string;
}

export interface ColophonEntry extends UnsignedColophonEntry {
  entryHash: string;
  keyId?: string;
  signature?: string;
}

export interface ColophonSeal {
  version: '1';
  sealedAt: string;
  sealedAtMs: number;
  runId: string;
  fromSeq: number;
  toSeq: number;
  entryCount: number;
  headHash: string;
  tailHash: string;
  merkleRoot: string;
  policyHash?: string;
  keyId?: string;
  signature?: string;
}

export interface WormAnchorCheckpoint {
  schema: 'ostrakol.worm.anchor.v1';
  anchoredAtMs: number;
  anchoredAt: string;
  ledgerTailSeq: number;
  ledgerTailHash: string;
  merkleRoot: string;
  entryCount: number;
  keyId?: string;
  signature?: string;
  retentionHint: 'WORM_OBJECT_LOCK_COMPLIANCE';
}

export interface ColophonKeyPair {
  keyId: string;
  publicKeyPem: string;
  privateKeyPem: string;
}

export type VerificationIssueCode =
  | 'PARSE_ERROR'
  | 'SEQUENCE_GAP'
  | 'PREV_HASH_BROKEN'
  | 'HASH_MISMATCH'
  | 'SIGNATURE_INVALID'
  | 'MERKLE_MISMATCH';

export interface VerificationIssue {
  seq: number;
  id: string;
  code: VerificationIssueCode;
  message: string;
  expected?: string;
  actual?: string;
}

export interface VerificationReport {
  valid: boolean;
  totalEntries: number;
  verifiedSignatures: number;
  sealsVerified: number;
  headHash: string | null;
  tailHash: string | null;
  issues: VerificationIssue[];
  checkedAt: string;
}

export interface LedgerQueryOptions {
  runId?: string;
  eventType?: ColophonEventType;
  tool?: string;
  decision?: PolicyAction;
  limit?: number;
  offset?: number;
}

export interface ProposedToolCorrelation {
  callId: string;
  seq: number;
  runId: string;
  timestamp: string;
  agentId: string;
  environment?: string;
  tool: string;
  args: Record<string, unknown>;
  decision: PolicyAction;
  matchedRuleId?: string | null;
  humanVerdict?: HumanVerdict | null;
}
