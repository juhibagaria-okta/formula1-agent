import type { ToolInfo } from "../gateway.js";

/** What the brain decided to do with a chat message. */
export type Plan =
  | { kind: "text"; text: string }
  | { kind: "call"; tool: string; args: Record<string, unknown> };

/** A brain only chooses a tool and its arguments. It never sees tokens and never calls the gateway. */
export interface Brain {
  readonly name: string;
  plan(message: string, tools: ToolInfo[]): Promise<Plan>;
}

export const HELP_TEXT = [
  "Try one of these:",
  "  standings              teams                 team ferrari",
  "  drivers [team]         driver fer-1          results r3",
  "  laps r1 fer-1          parts ferrari         whoami",
  "  order ferrari ferrari-p2 2",
  "  strategy mclaren r2 2 stops soft medium hard",
  "  list tools             (what the gateway exposes to this agent)",
  "  telemetry 1 5 laps    race control [flag]   session (or: weather)",
  "  undercut gap 2.5       (Pitwall tools, live OpenF1 data)",
  "Tools hidden in the gateway are not available, and write actions ask you to confirm.",
].join("\n");
