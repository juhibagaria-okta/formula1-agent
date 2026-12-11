import type { ToolInfo } from "../gateway.js";
import type { Config } from "../config.js";
import type { Brain, Plan } from "./index.js";
import { RulesBrain } from "./rules.js";

/**
 * Optional model-backed classifier, like the reference repo: the model reads one chat message and
 * picks a single tool through a forced `dispatch` tool call. It never sees tokens, and the app (not
 * the model) runs the tool. Any failure falls back to the rules planner.
 */
export class LlmBrain implements Brain {
  readonly name = "llm";
  private readonly fallback = new RulesBrain();
  private client: any;

  constructor(private readonly cfg: Config) {}

  async plan(message: string, tools: ToolInfo[]): Promise<Plan> {
    try {
      if (!this.client) {
        const { default: Anthropic } = await import("@anthropic-ai/sdk");
        this.client = new Anthropic({ apiKey: this.cfg.anthropicApiKey, baseURL: this.cfg.anthropicBaseUrl });
      }
      const names = tools.map((t) => t.name);
      const catalog = tools
        .map((t) => `- ${t.name}: ${t.description} | input: ${JSON.stringify(t.inputSchema)}`)
        .join("\n");

      const response = await this.client.messages.create({
        model: this.cfg.llmModel,
        max_tokens: 300,
        system:
          "You route a user's chat message about a fictional Formula 1 demo (Ferrari vs McLaren) to exactly one tool. " +
          "Call `dispatch` with the best tool and its arguments, or tool \"none\" with a short reply if no tool fits or an argument is missing. " +
          "Race ids are r1 to r6, driver ids look like fer-1 or mcl-2, team ids are ferrari or mclaren.\n" +
          `Available tools:\n${catalog}`,
        tools: [
          {
            name: "dispatch",
            description: "Choose the tool to run.",
            input_schema: {
              type: "object",
              properties: {
                tool: { type: "string", enum: [...names, "none"] },
                args: { type: "object" },
                reply: { type: "string", description: "Short text shown to the user when tool is none." },
              },
              required: ["tool"],
            },
          },
        ],
        tool_choice: { type: "tool", name: "dispatch" },
        messages: [{ role: "user", content: message }],
      });

      const block = (response.content ?? []).find((b: any) => b.type === "tool_use");
      const input = block?.input as { tool?: string; args?: Record<string, unknown>; reply?: string } | undefined;
      if (!input?.tool) return this.fallback.plan(message);
      if (input.tool === "none") return { kind: "text", text: input.reply || "I couldn't match that to a tool. Type help for examples." };
      if (!names.includes(input.tool)) return this.fallback.plan(message);
      return { kind: "call", tool: input.tool, args: input.args ?? {} };
    } catch {
      return this.fallback.plan(message); // model unreachable or misconfigured
    }
  }
}
