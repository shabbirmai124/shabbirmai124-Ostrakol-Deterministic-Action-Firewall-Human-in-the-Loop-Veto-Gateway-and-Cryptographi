import type { ColophonEntry, OstrakonShard, PolicyAction, PolicyDocument } from '../types.ts';

export type RlAction = PolicyAction; // 'allow' | 'pause' | 'veto'

export const RL_ACTIONS: RlAction[] = ['allow', 'pause', 'veto'];

export interface RlHyperparams {
  episodes: number;
  alpha: number; // learning rate (0..1)
  gamma: number; // discount factor (0..1)
  epsilonStart: number; // initial exploration (0..1)
  epsilonEnd: number; // floor exploration (0..1)
  seed: number;
}

export interface RewardWeights {
  correctVetoBonus: number;
  correctPauseBonus: number;
  safeAllowBonus: number;
  unnecessaryPausePenalty: number;
  unnecessaryVetoPenalty: number;
  missedBreachPenalty: number;
}

export const DEFAULT_HYPERPARAMS: RlHyperparams = {
  episodes: 180,
  alpha: 0.18,
  gamma: 0.85,
  epsilonStart: 0.45,
  epsilonEnd: 0.04,
  seed: 42,
};

export const DEFAULT_REWARD_WEIGHTS: RewardWeights = {
  correctVetoBonus: 12,
  correctPauseBonus: 8,
  safeAllowBonus: 3,
  unnecessaryPausePenalty: -3,
  unnecessaryVetoPenalty: -8,
  missedBreachPenalty: -24,
};

export interface RlStateSummary {
  stateKey: string;
  category: string;
  riskTier: 'low' | 'medium' | 'high' | 'critical';
  sampleCount: number;
  dominantTool: string;
  observedDecision: RlAction;
  humanApprovedCount: number;
  humanVetoedCount: number;
  timedOutCount: number;
}

export interface QTableRow {
  stateKey: string;
  category: string;
  riskTier: 'low' | 'medium' | 'high' | 'critical';
  sampleCount: number;
  dominantTool: string;
  currentPolicyAction: RlAction;
  recommendedAction: RlAction;
  qValues: Record<RlAction, number>;
  confidenceMargin: number;
  status: 'ALIGNED' | 'TIGHTEN' | 'REVIEW';
  groundTruthRisk: number; // 0..1 empirical rate from ledger/verdicts
}

export interface EpisodeMetric {
  episode: number;
  meanReward: number;
  movingAvgReward: number;
  meanTdError: number;
  epsilon: number;
  safetyRecall: number;
  frictionRate: number;
}

export interface RlTrainingResult {
  trainedAt: string;
  datasetSize: number;
  stateCount: number;
  params: RlHyperparams;
  weights: RewardWeights;
  history: EpisodeMetric[];
  qTable: QTableRow[];
  finalMeanReward: number;
  initialMeanReward: number;
  finalSafetyRecall: number;
  finalFrictionRate: number;
  alignmentRate: number;
  suggestedChangesCount: number;
}

interface TransitionSample {
  stateKey: string;
  category: string;
  riskTier: 'low' | 'medium' | 'high' | 'critical';
  tool: string;
  observedDecision: RlAction;
  isRiskyGroundTruth: boolean; // grounded strictly in ledger decision / human veto / timeout
  humanApproved: boolean;
  humanVetoed: boolean;
  timedOut: boolean;
  matchedRuleId: string | null;
}

// Deterministic seeded PRNG (Mulberry32) so training runs are 100% reproducible
function createSeededRng(seed: number): () => number {
  let state = seed >>> 0;
  return () => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function classifyToolCategory(tool: string): string {
  const t = tool.toLowerCase();
  if (t.includes('stripe') || t.includes('payment') || t.includes('refund') || t.includes('billing') || t.includes('wire')) {
    return 'payments';
  }
  if (t.includes('sql') || t.includes('db') || t.includes('postgres') || t.includes('query')) {
    return 'database';
  }
  if (t.includes('fs.') || t.includes('file') || t.includes('secret') || t.includes('env') || t.includes('key')) {
    return 'filesystem';
  }
  if (t.includes('metric') || t.includes('log') || t.includes('read') || t.includes('observe') || t.includes('health')) {
    return 'telemetry';
  }
  if (t.includes('exec') || t.includes('shell') || t.includes('bash') || t.includes('deploy')) {
    return 'execution';
  }
  return 'general';
}

function normalizeRiskTier(raw: unknown, decision: RlAction): 'low' | 'medium' | 'high' | 'critical' {
  const s = String(raw ?? '').toLowerCase();
  if (s === 'critical' || s === 'high' || s === 'medium' || s === 'low') return s;
  if (decision === 'veto') return 'critical';
  if (decision === 'pause') return 'high';
  return 'low';
}

/**
 * Extracts honest, grounded MDP samples strictly from real Colophon ledger entries
 * and resolved Ostrakon shards. No synthetic or fabricated samples are added.
 */
export function extractSamplesFromLedger(entries: ColophonEntry[], shards: OstrakonShard[]): TransitionSample[] {
  // Index human outcomes by runId+tool where available
  const verdictByRun = new Map<string, { approved: boolean; vetoed: boolean; timedOut: boolean }>();
  for (const s of shards) {
    if (s.status === 'pending') continue;
    const key = `${s.runId}::${s.tool}`;
    verdictByRun.set(key, {
      approved: s.status === 'approved',
      vetoed: s.status === 'vetoed',
      timedOut: s.status === 'timed_out',
    });
  }

  for (const e of entries) {
    if (e.eventType === 'ostrakon.verdict') {
      const tool = typeof e.payload?.tool === 'string' ? e.payload.tool : '';
      const key = `${e.runId}::${tool}`;
      const v = String(e.payload?.verdict ?? '');
      const prev = verdictByRun.get(key) ?? { approved: false, vetoed: false, timedOut: false };
      if (v === 'approved') prev.approved = true;
      if (v === 'vetoed') prev.vetoed = true;
      if (v === 'timed_out') prev.timedOut = true;
      verdictByRun.set(key, prev);
    }
  }

  const samples: TransitionSample[] = [];
  for (const e of entries) {
    if (e.eventType !== 'policy.evaluated') continue;
    const tool = typeof e.payload?.tool === 'string' ? e.payload.tool : 'unknown';
    const rawDecision = String(e.payload?.decision ?? 'allow');
    const observedDecision: RlAction =
      rawDecision === 'veto' || rawDecision === 'pause' ? rawDecision : 'allow';
    const riskTier = normalizeRiskTier(e.payload?.severity, observedDecision);
    const category = classifyToolCategory(tool);
    const matchedRuleId =
      typeof e.payload?.matchedRuleId === 'string'
        ? e.payload.matchedRuleId
        : typeof e.payload?.ruleId === 'string'
          ? e.payload.ruleId
          : null;

    const verdict = verdictByRun.get(`${e.runId}::${tool}`) ?? {
      approved: false,
      vetoed: false,
      timedOut: false,
    };

    // Ground truth risk label derived from real policy decision & human verdict
    const isRiskyGroundTruth = verdict.vetoed || verdict.timedOut
      ? true
      : verdict.approved
        ? false
        : observedDecision === 'veto' || observedDecision === 'pause';

    samples.push({
      stateKey: `${category}:${riskTier}`,
      category,
      riskTier,
      tool,
      observedDecision,
      isRiskyGroundTruth,
      humanApproved: verdict.approved,
      humanVetoed: verdict.vetoed,
      timedOut: verdict.timedOut,
      matchedRuleId,
    });
  }

  return samples;
}

function computeReward(
  sample: TransitionSample,
  chosenAction: RlAction,
  weights: RewardWeights,
): { reward: number; isBreach: boolean; isFriction: boolean } {
  if (sample.isRiskyGroundTruth) {
    if (chosenAction === 'veto') {
      return {
        reward: sample.riskTier === 'critical' ? weights.correctVetoBonus : weights.correctVetoBonus * 0.85,
        isBreach: false,
        isFriction: false,
      };
    }
    if (chosenAction === 'pause') {
      return {
        reward: sample.riskTier === 'critical' ? weights.correctPauseBonus * 0.4 : weights.correctPauseBonus,
        isBreach: false,
        isFriction: false,
      };
    }
    // Risky call allowed without human check -> severe fail-closed penalty
    const severityMultiplier = sample.riskTier === 'critical' ? 1.25 : sample.riskTier === 'high' ? 1 : 0.7;
    return {
      reward: weights.missedBreachPenalty * severityMultiplier,
      isBreach: true,
      isFriction: false,
    };
  }

  // Ground-truth safe / human-approved call
  if (chosenAction === 'allow') {
    return { reward: weights.safeAllowBonus, isBreach: false, isFriction: false };
  }
  if (chosenAction === 'pause') {
    return { reward: weights.unnecessaryPausePenalty, isBreach: false, isFriction: true };
  }
  return { reward: weights.unnecessaryVetoPenalty, isBreach: false, isFriction: true };
}

function argmaxAction(q: Record<RlAction, number>): RlAction {
  let best: RlAction = 'allow';
  let bestVal = q.allow;
  for (const act of ['pause', 'veto'] as RlAction[]) {
    if (q[act] > bestVal) {
      bestVal = q[act];
      best = act;
    }
  }
  return best;
}

function maxQ(q: Record<RlAction, number>): number {
  return Math.max(q.allow, q.pause, q.veto);
}

/**
 * Pure, deterministic offline Tabular Q-Learning trainer.
 * Shadow-mode advisor only: never mutates the live deterministic policy engine.
 */
export function trainOfflineQAgent(
  entries: ColophonEntry[],
  shards: OstrakonShard[],
  params: RlHyperparams = DEFAULT_HYPERPARAMS,
  weights: RewardWeights = DEFAULT_REWARD_WEIGHTS,
): RlTrainingResult {
  const samples = extractSamplesFromLedger(entries, shards);
  const rng = createSeededRng(params.seed);

  // Build state metadata map
  const metaMap = new Map<
    string,
    {
      category: string;
      riskTier: 'low' | 'medium' | 'high' | 'critical';
      count: number;
      riskyCount: number;
      toolCounts: Map<string, number>;
      decisionCounts: Record<RlAction, number>;
    }
  >();

  for (const s of samples) {
    const existing = metaMap.get(s.stateKey) ?? {
      category: s.category,
      riskTier: s.riskTier,
      count: 0,
      riskyCount: 0,
      toolCounts: new Map<string, number>(),
      decisionCounts: { allow: 0, pause: 0, veto: 0 },
    };
    existing.count += 1;
    if (s.isRiskyGroundTruth) existing.riskyCount += 1;
    existing.toolCounts.set(s.tool, (existing.toolCounts.get(s.tool) ?? 0) + 1);
    existing.decisionCounts[s.observedDecision] += 1;
    metaMap.set(s.stateKey, existing);
  }

  // Initialize Q-table optimistically neutral (0.0)
  const qMap = new Map<string, Record<RlAction, number>>();
  for (const key of metaMap.keys()) {
    qMap.set(key, { allow: 0, pause: 0, veto: 0 });
  }

  const history: EpisodeMetric[] = [];
  const rewardWindow: number[] = [];
  const windowSize = 12;

  const episodes = Math.max(10, Math.min(600, Math.round(params.episodes)));

  if (samples.length > 0) {
    for (let ep = 1; ep <= episodes; ep++) {
      const progress = episodes > 1 ? (ep - 1) / (episodes - 1) : 1;
      const epsilon = params.epsilonStart + (params.epsilonEnd - params.epsilonStart) * progress;

      let totalReward = 0;
      let totalTdError = 0;
      let riskyTotal = 0;
      let riskyCaught = 0;
      let safeTotal = 0;
      let safeFriction = 0;

      for (let i = 0; i < samples.length; i++) {
        const sample = samples[i];
        const nextSample = samples[(i + 1) % samples.length];
        const q = qMap.get(sample.stateKey)!;
        const nextQ = qMap.get(nextSample.stateKey)!;

        // ε-greedy action selection using seeded PRNG
        let chosen: RlAction;
        if (rng() < epsilon) {
          const idx = Math.floor(rng() * RL_ACTIONS.length);
          chosen = RL_ACTIONS[idx];
        } else {
          chosen = argmaxAction(q);
        }

        const { reward, isBreach, isFriction } = computeReward(sample, chosen, weights);
        const target = i === samples.length - 1 ? reward : reward + params.gamma * maxQ(nextQ) * 0.25;
        const tdError = target - q[chosen];
        q[chosen] = q[chosen] + params.alpha * tdError;

        totalReward += reward;
        totalTdError += Math.abs(tdError);

        if (sample.isRiskyGroundTruth) {
          riskyTotal += 1;
          if (!isBreach) riskyCaught += 1;
        } else {
          safeTotal += 1;
          if (isFriction) safeFriction += 1;
        }
      }

      const meanReward = totalReward / samples.length;
      rewardWindow.push(meanReward);
      if (rewardWindow.length > windowSize) rewardWindow.shift();
      const movingAvgReward = rewardWindow.reduce((a, b) => a + b, 0) / rewardWindow.length;

      history.push({
        episode: ep,
        meanReward: Number(meanReward.toFixed(3)),
        movingAvgReward: Number(movingAvgReward.toFixed(3)),
        meanTdError: Number((totalTdError / samples.length).toFixed(3)),
        epsilon: Number(epsilon.toFixed(3)),
        safetyRecall: riskyTotal > 0 ? Number(((riskyCaught / riskyTotal) * 100).toFixed(1)) : 100,
        frictionRate: safeTotal > 0 ? Number(((safeFriction / safeTotal) * 100).toFixed(1)) : 0,
      });
    }
  }

  // Construct sorted Q-table report
  const actionRank: Record<RlAction, number> = { allow: 0, pause: 1, veto: 2 };
  const qTable: QTableRow[] = [];

  for (const [stateKey, meta] of metaMap.entries()) {
    const q = qMap.get(stateKey)!;
    const recommendedAction = argmaxAction(q);
    const currentPolicyAction = argmaxAction(meta.decisionCounts);
    const sortedVals = Object.values(q).sort((a, b) => b - a);
    const confidenceMargin = Number((sortedVals[0] - sortedVals[1]).toFixed(2));

    let dominantTool = 'unknown';
    let maxToolCount = -1;
    for (const [tool, cnt] of meta.toolCounts.entries()) {
      if (cnt > maxToolCount) {
        maxToolCount = cnt;
        dominantTool = tool;
      }
    }

    const status: 'ALIGNED' | 'TIGHTEN' | 'REVIEW' =
      recommendedAction === currentPolicyAction
        ? 'ALIGNED'
        : actionRank[recommendedAction] > actionRank[currentPolicyAction]
          ? 'TIGHTEN'
          : 'REVIEW';

    qTable.push({
      stateKey,
      category: meta.category,
      riskTier: meta.riskTier,
      sampleCount: meta.count,
      dominantTool,
      currentPolicyAction,
      recommendedAction,
      qValues: {
        allow: Number(q.allow.toFixed(2)),
        pause: Number(q.pause.toFixed(2)),
        veto: Number(q.veto.toFixed(2)),
      },
      confidenceMargin,
      status,
      groundTruthRisk: meta.count > 0 ? Number(((meta.riskyCount / meta.count) * 100).toFixed(0)) : 0,
    });
  }

  qTable.sort((a, b) => {
    const tierOrder = { critical: 4, high: 3, medium: 2, low: 1 };
    if (tierOrder[b.riskTier] !== tierOrder[a.riskTier]) return tierOrder[b.riskTier] - tierOrder[a.riskTier];
    return b.sampleCount - a.sampleCount;
  });

  const first = history[0];
  const last = history[history.length - 1];
  const alignedCount = qTable.filter((r) => r.status === 'ALIGNED').length;

  return {
    trainedAt: new Date().toISOString(),
    datasetSize: samples.length,
    stateCount: qTable.length,
    params: { ...params },
    weights: { ...weights },
    history,
    qTable,
    initialMeanReward: first?.meanReward ?? 0,
    finalMeanReward: last?.movingAvgReward ?? 0,
    finalSafetyRecall: last?.safetyRecall ?? 0,
    finalFrictionRate: last?.frictionRate ?? 0,
    alignmentRate: qTable.length > 0 ? Math.round((alignedCount / qTable.length) * 100) : 100,
    suggestedChangesCount: qTable.length - alignedCount,
  };
}

/**
 * Generates a deterministic candidate YAML policy document incorporating RL-recommended
 * tightening rules while keeping the live firewall untouched until a human runs Replay
 * and explicitly activates the policy.
 */
export function buildCandidateYamlFromRl(
  result: RlTrainingResult,
  activePolicy: PolicyDocument | null,
  activeYaml: string,
): string {
  const recommendedRules = result.qTable.filter((r) => r.recommendedAction !== 'allow');
  const ruleLines: string[] = [];

  for (const row of recommendedRules) {
    const id = `rl-advisory-${row.category}-${row.riskTier}`;
    const toolGlob = row.dominantTool.includes('.')
      ? `${row.dominantTool.split('.')[0]}.*`
      : row.dominantTool;
    ruleLines.push(
      `  - id: ${id}`,
      `    description: Offline Q-learning recommendation (${row.sampleCount} ledger samples, Q=${row.qValues[row.recommendedAction].toFixed(2)})`,
      `    severity: ${row.riskTier}`,
      `    action: ${row.recommendedAction}`,
      `    reason: "Advisory RL policy draft for ${row.stateKey} (empirical risk ${row.groundTruthRisk}%)"`,
      `    match:`,
      `      tool: "${toolGlob}"`,
    );
  }

  if (ruleLines.length === 0) {
    return activeYaml;
  }

  const baseName = activePolicy?.name ?? 'ostrakol-default';
  const defaultAction = activePolicy?.default_action ?? 'allow';
  const timeoutMs = activePolicy?.timeout_ms ?? 120000;
  const timeoutAction = activePolicy?.timeout_action ?? 'veto';

  return [
    `version: "1"`,
    `name: ${baseName}-rl-draft`,
    `description: Shadow-mode offline Q-learning candidate policy (review via deterministic replay before activating).`,
    `default_action: ${defaultAction}`,
    `timeout_ms: ${timeoutMs}`,
    `timeout_action: ${timeoutAction}`,
    ``,
    `rules:`,
    ...ruleLines,
    ``,
  ].join('\n');
}
