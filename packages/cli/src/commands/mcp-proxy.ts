import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { createOstrakol, OstrakonVetoError } from '@ostrakol/sdk';
import { strFlag, type ParsedArgs } from '../args.js';

interface JsonRpcMessage {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
  result?: unknown;
  error?: unknown;
}

/**
 * Stdio MCP JSON-RPC Proxy: wraps any downstream stdio MCP server with Ostrakol
 * policy evaluation, Ostrakon HITL Pause/Veto Gate, and Colophon SHA-256 logging.
 */
export async function runMcpProxy(parsed: ParsedArgs): Promise<number> {
  const commandArgs = parsed.passthrough.length > 0 ? parsed.passthrough : parsed.positionals;
  if (commandArgs.length === 0) {
    console.error('Usage: ostrakol mcp-proxy [--policy ./ostrakol.yaml] [--server http://127.0.0.1:4310] -- <mcp-command> [args...]');
    return 1;
  }

  const [cmd, ...args] = commandArgs as [string, ...string[]];
  const policyPath = strFlag(parsed.flags, 'policy', 'p');
  const serverUrl = strFlag(parsed.flags, 'server', 's');
  const ostrakolDir = strFlag(parsed.flags, 'dir', 'd');

  const client = await createOstrakol({
    policyPath,
    serverUrl,
    ostrakolDir,
    agentId: 'mcp-proxy',
    framework: 'model-context-protocol',
  });
  const runId = await client.startRun();

  const child = spawn(cmd, args, {
    stdio: ['pipe', 'pipe', 'inherit'],
    shell: process.platform === 'win32',
  });

  const pendingForward = new Map<string | number, { resolve: (msg: JsonRpcMessage) => void; reject: (err: Error) => void }>();

  const childOut = createInterface({ input: child.stdout });
  childOut.on('line', (line) => {
    const trimmed = line.trim();
    if (!trimmed) return;
    try {
      const msg = JSON.parse(trimmed) as JsonRpcMessage;
      if (msg.id !== undefined && msg.id !== null && pendingForward.has(msg.id)) {
        const entry = pendingForward.get(msg.id)!;
        pendingForward.delete(msg.id);
        entry.resolve(msg);
        return;
      }
    } catch {
      // Forward non-JSON or notifications verbatim
    }
    process.stdout.write(`${trimmed}\n`);
  });

  const forwardAndWait = (msg: JsonRpcMessage): Promise<JsonRpcMessage> => {
    return new Promise((resolvePromise, rejectPromise) => {
      if (msg.id === undefined || msg.id === null) {
        child.stdin.write(`${JSON.stringify(msg)}\n`);
        resolvePromise({});
        return;
      }
      pendingForward.set(msg.id, { resolve: resolvePromise, reject: rejectPromise });
      child.stdin.write(`${JSON.stringify(msg)}\n`);
    });
  };

  const hostIn = createInterface({ input: process.stdin });
  hostIn.on('line', (line) => {
    void (async () => {
      const trimmed = line.trim();
      if (!trimmed) return;

      let msg: JsonRpcMessage;
      try {
        msg = JSON.parse(trimmed) as JsonRpcMessage;
      } catch {
        child.stdin.write(`${trimmed}\n`);
        return;
      }

      if (msg.method === 'tools/call' && msg.params && typeof msg.params.name === 'string') {
        const toolName = msg.params.name;
        const toolArgs = (msg.params.arguments as Record<string, unknown>) ?? {};
        try {
          const guarded = await client.executeToolCall({
            runId,
            tool: toolName,
            args: toolArgs,
            execute: async () => {
              const downstreamRes = await forwardAndWait(msg);
              return downstreamRes;
            },
          });
          process.stdout.write(`${JSON.stringify(guarded.result)}\n`);
        } catch (err) {
          if (err instanceof OstrakonVetoError) {
            const rpcError = {
              jsonrpc: '2.0',
              id: msg.id ?? null,
              error: {
                code: -32001,
                message: err.message,
                data: {
                  ostrakolVeto: true,
                  ruleId: err.ruleId,
                  shardId: err.shardId,
                  callId: err.callId,
                },
              },
            };
            process.stdout.write(`${JSON.stringify(rpcError)}\n`);
          } else {
            const rpcError = {
              jsonrpc: '2.0',
              id: msg.id ?? null,
              error: {
                code: -32000,
                message: err instanceof Error ? err.message : String(err),
              },
            };
            process.stdout.write(`${JSON.stringify(rpcError)}\n`);
          }
        }
        return;
      }

      child.stdin.write(`${JSON.stringify(msg)}\n`);
    })();
  });

  return new Promise<number>((resolveExit) => {
    child.on('exit', async (code) => {
      hostIn.close();
      childOut.close();
      await client.finishRun(runId, { seal: true });
      client.close();
      resolveExit(code ?? 0);
    });
  });
}
