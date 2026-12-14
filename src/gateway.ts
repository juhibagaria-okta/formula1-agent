import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import { makeTracedFetch } from "./tracedFetch.js";

export interface ToolInfo {
  name: string;
  description: string;
  inputSchema: Record<string, unknown>;
  /** True when the tool changes data (its description starts with "WRITE:"). */
  write: boolean;
}

export interface ToolOutcome {
  ok: boolean;
  text: string;
}

export class GatewayAuthError extends Error {
  constructor() {
    super("The gateway rejected the access token (401). Please sign in again.");
  }
}

async function withClient<T>(url: string, token: string | undefined, fn: (client: Client) => Promise<T>): Promise<T> {
  const transport = new StreamableHTTPClientTransport(new URL(url), {
    requestInit: { headers: token ? { Authorization: `Bearer ${token}` } : {} },
    // Passive tracing only: the request is sent exactly as the SDK builds it.
    fetch: makeTracedFetch({
      hop: "mcp-gateway",
      grant: "MCP JSON-RPC",
      cache: token ? "hit" : "n/a",
      note: token ? "Reuses the access token issued at login (no new token minted by the agent)." : "No token sent (dev mode).",
    }),
  });
  const client = new Client({ name: "formula1-agent", version: "0.1.0" });
  try {
    await client.connect(transport);
    return await fn(client);
  } catch (err) {
    if (isUnauthorized(err)) throw new GatewayAuthError();
    throw err;
  } finally {
    await client.close().catch(() => undefined);
  }
}

function isUnauthorized(err: unknown): boolean {
  const code = (err as { code?: unknown })?.code;
  const message = err instanceof Error ? err.message : "";
  return code === 401 || /\b401\b/.test(message);
}

/** The gateway is the only source of tools: whatever it hides, the agent cannot see or call. */
export function listTools(url: string, token?: string): Promise<ToolInfo[]> {
  return withClient(url, token, async (client) => {
    const { tools } = await client.listTools();
    return tools.map((t) => ({
      name: t.name,
      description: t.description ?? "",
      inputSchema: (t.inputSchema ?? { type: "object", properties: {} }) as Record<string, unknown>,
      write: (t.description ?? "").trimStart().startsWith("WRITE:"),
    }));
  });
}

export function callTool(url: string, token: string | undefined, name: string, args: Record<string, unknown>): Promise<ToolOutcome> {
  return withClient(url, token, async (client) => {
    const result = await client.callTool({ name, arguments: args });
    const content = Array.isArray(result.content) ? result.content : [];
    const text = content
      .map((c) => (c && typeof c === "object" && "text" in c && typeof c.text === "string" ? c.text : ""))
      .filter(Boolean)
      .join("\n");
    return { ok: result.isError !== true, text };
  });
}
