export type OstrakolDecision = 'ALLOW' | 'DENY' | 'REQUIRE_APPROVAL';

export type ActionStatus =
  | 'PENDING'
  | 'APPROVED'
  | 'MODIFIED'
  | 'REJECTED'
  | 'TIMED_OUT'
  | 'EXECUTED'
  | 'FAILED';

export type SessionStatus = 'active' | 'halted' | 'completed';

export type ApprovalResolution =
  | { action: 'approve'; note?: string }
  | { action: 'reject'; note?: string }
  | { action: 'modify'; args: Record<string, unknown>; note: string };

export type AuditVerification = {
  valid: boolean;
  checkedCount: number;
  brokenAtId: number | null;
  reason: string | null;
};

export type InterceptRequest = {
  sessionId: string;
  toolName: string;
  args: Record<string, unknown>;
};
