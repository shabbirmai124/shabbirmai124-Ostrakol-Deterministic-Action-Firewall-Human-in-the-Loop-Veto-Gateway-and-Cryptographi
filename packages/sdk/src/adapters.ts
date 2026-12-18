import type { OstrakolClient } from './client.js';
import { OstrakonVetoError } from './errors.js';

export type ToolHandlerMap = Record<string, (args: Record<string, unknown>) => Promise<unknown> | unknown>;

export interface AdapterExecutionContext {
  runId?: string;
  agentId?: string;
  environment?: string;
  /**
   * When true, OstrakonVetoError propagates as an exception.
   * When false (default for LLM tool loops), returns a structured veto payload so the model halts gracefully.
   */
  throwOnVeto?: boolean;
}

async function runAdaptedTool(
  client: OstrakolClient,
  toolName: string,
  args: Record<string, unknown>,
  handlers: ToolHandlerMap,
  ctx?: AdapterExecutionContext,
): Promise<{ ok: boolean; data?: unknown; vetoed?: boolean; error?: string; ruleId?: string | null }> {
  const fn = handlers[toolName];
  if (!fn) {
    return { ok: false, error: `Unknown tool "${toolName}"` };
  }

  try {
    const out = await client.executeToolCall({
      runId: ctx?.runId,
      agentId: ctx?.agentId,
      environment: ctx?.environment,
      tool: toolName,
      args,
      execute: fn,
    });
    return { ok: true, data: out.result };
  } catch (err) {
    if (err instanceof OstrakonVetoError) {
      if (ctx?.throwOnVeto) throw err;
      return {
        ok: false,
        vetoed: true,
        ruleId: err.ruleId,
        error: err.message,
      };
    }
    return {
      ok: false,
      error: err instanceof Error ? err.message : String(err),
    };
  }
}

export interface OpenAIToolCall {
  id: string;
  type: 'function';
  function: { name: string; arguments: string };
}

export interface OpenAIToolMessage {
  role: 'tool';
  tool_call_id: string;
  content: string;
}

/**
 * Intercepts and guards OpenAI `chat.completions` tool_calls through Ostrakol.
 */
export async function handleOpenAIToolCalls(
  client: OstrakolClient,
  toolCalls: OpenAIToolCall[],
  handlers: ToolHandlerMap,
  ctx?: AdapterExecutionContext,
): Promise<OpenAIToolMessage[]> {
  const responses: OpenAIToolMessage[] = [];
  for (const call of toolCalls) {
    let parsedArgs: Record<string, unknown> = {};
    try {
      parsedArgs = JSON.parse(call.function.arguments || '{}') as Record<string, unknown>;
    } catch {
      parsedArgs = { rawArguments: call.function.arguments };
    }
    const result = await runAdaptedTool(client, call.function.name, parsedArgs, handlers, {
      ...ctx,
      agentId: ctx?.agentId ?? 'openai-agent',
    });
    responses.push({
      role: 'tool',
      tool_call_id: call.id,
      content: JSON.stringify(result),
    });
  }
  return responses;
}

export interface AnthropicToolUseBlock {
  type: 'tool_use';
  id: string;
  name: string;
  input: Record<string, unknown>;
}

export interface AnthropicToolResultBlock {
  type: 'tool_result';
  tool_use_id: string;
  is_error?: boolean;
  content: string;
}

/**
 * Intercepts and guards Anthropic `tool_use` content blocks through Ostrakol.
 */
export async function handleAnthropicToolUse(
  client: OstrakolClient,
  blocks: AnthropicToolUseBlock[],
  handlers: ToolHandlerMap,
  ctx?: AdapterExecutionContext,
): Promise<AnthropicToolResultBlock[]> {
  const results: AnthropicToolResultBlock[] = [];
  for (const block of blocks) {
    if (block.type !== 'tool_use') continue;
    const result = await runAdaptedTool(client, block.name, block.input ?? {}, handlers, {
      ...ctx,
      agentId: ctx?.agentId ?? 'anthropic-agent',
    });
    results.push({
      type: 'tool_result',
      tool_use_id: block.id,
      ...(result.ok ? {} : { is_error: true }),
      content: JSON.stringify(result),
    });
  }
  return results;
}

export interface GeminiFunctionCall {
  name: string;
  args?: Record<string, unknown>;
}

export interface GeminiFunctionResponsePart {
  functionResponse: {
    name: string;
    response: Record<string, unknown>;
  };
}

/**
 * Intercepts and guards Gemini `functionCall` parts through Ostrakol.
 */
export async function handleGeminiFunctionCalls(
  client: OstrakolClient,
  calls: GeminiFunctionCall[],
  handlers: ToolHandlerMap,
  ctx?: AdapterExecutionContext,
): Promise<GeminiFunctionResponsePart[]> {
  const parts: GeminiFunctionResponsePart[] = [];
  for (const call of calls) {
    const result = await runAdaptedTool(client, call.name, call.args ?? {}, handlers, {
      ...ctx,
      agentId: ctx?.agentId ?? 'gemini-agent',
    });
    parts.push({
      functionResponse: {
        name: call.name,
        response: result as Record<string, unknown>,
      },
    });
  }
  return parts;
}

export interface McpToolCallRequest {
  name: string;
  arguments?: Record<string, unknown>;
}

export interface McpToolCallResponse {
  content: Array<{ type: 'text'; text: string }>;
  isError?: boolean;
}

/**
 * Creates a Model Context Protocol (MCP) `tools/call` wrapper protected by Ostrakol.
 */
export function createMcpToolGuard(
  client: OstrakolClient,
  handlers: ToolHandlerMap,
  ctx?: AdapterExecutionContext,
): (request: McpToolCallRequest) => Promise<McpToolCallResponse> {
  return async (request: McpToolCallRequest) => {
    const result = await runAdaptedTool(client, request.name, request.arguments ?? {}, handlers, {
      ...ctx,
      agentId: ctx?.agentId ?? 'mcp-client',
    });
    return {
      content: [{ type: 'text', text: JSON.stringify(result, null, 2) }],
      ...(result.ok ? {} : { isError: true }),
    };
  };
}
