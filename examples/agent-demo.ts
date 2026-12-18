import { createOstrakol, handleOpenAIToolCalls } from '@ostrakol/sdk';

async function main() {
  const serverUrl = process.env.OSTRAKOL_SERVER_URL;
  const ostrakol = await createOstrakol({
    policyPath: './policies/default.yaml',
    serverUrl,
    agentId: 'example-finops-agent',
    environment: 'staging',
    ...(serverUrl
      ? {}
      : {
          gateHandler: async (shard) => {
            console.log(`[Ostrakon Gate] Pausing ${shard.tool} (${shard.reason})`);
            return {
              verdict: shard.tool.startsWith('stripe.') ? 'approved' : 'vetoed',
              reviewer: 'example-operator',
              reason: 'Automated example policy gate',
            };
          },
        }),
  });

  const runId = await ostrakol.startRun();
  const handlers = {
    'metrics.read': (args: Record<string, unknown>) => ({ service: args.service, healthy: true }),
    'stripe.refund': (args: Record<string, unknown>) => ({ refunded: args.amount, status: 'succeeded' }),
    'fs.readFile': (args: Record<string, unknown>) => ({ path: args.path, content: 'SECRET' }),
  };

  const results = await handleOpenAIToolCalls(
    ostrakol,
    [
      { id: 'call_1', type: 'function', function: { name: 'metrics.read', arguments: '{"service":"billing"}' } },
      { id: 'call_2', type: 'function', function: { name: 'fs.readFile', arguments: '{"path":".env"}' } },
      { id: 'call_3', type: 'function', function: { name: 'stripe.refund', arguments: '{"amount":650}' } },
    ],
    handlers,
    { runId },
  );

  console.log('OpenAI tool responses:', JSON.stringify(results, null, 2));
  const seal = await ostrakol.finishRun(runId, { seal: true });
  console.log('Colophon Merkle Root:', seal?.merkleRoot);
  ostrakol.close();
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
