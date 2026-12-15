import type { ToolInfo } from "../gateway.js";
import { HELP_TEXT, type Brain, type Plan } from "./index.js";

const teamOf = (s: string): "ferrari" | "mclaren" | undefined =>
  /\b(ferrari|fer|scuderia)\b/.test(s) ? "ferrari" : /\b(mclaren|mcl)\b/.test(s) ? "mclaren" : undefined;

const raceOf = (s: string): string | undefined => {
  const m = /\br(?:ace)?\s*-?\s*([1-9])\b/.exec(s) ?? /\brace\s+([1-9])\b/.exec(s);
  return m ? `r${m[1]}` : undefined;
};

const driverOf = (s: string): string | undefined => /\b(fer|mcl)-([12])\b/.exec(s)?.[0];
const partOf = (s: string): string | undefined => /\b(ferrari|mclaren)-p\d+\b/.exec(s)?.[0];

/** Plain-text list of the tools the gateway currently exposes, grouped by MCP server. */
function describeTools(tools: ToolInfo[]): string {
  if (!tools.length) return "The gateway is not exposing any tools to this agent right now.";
  const groups = new Map<string, ToolInfo[]>();
  for (const t of tools) {
    const i = t.name.indexOf("_");
    const server = i > 0 ? t.name.slice(0, i) : "other";
    groups.set(server, [...(groups.get(server) ?? []), t]);
  }
  const lines = [`The gateway exposes ${tools.length} tools:`];
  for (const [server, list] of groups) {
    lines.push("", `${server} (${list.length})`);
    for (const t of list) lines.push(`  ${t.write ? "[write]" : "[read] "} ${t.name.slice(server.length + 1) || t.name}: ${t.description.replace(/^WRITE:\s*/, "").split(/\.\s/)[0]}`);
  }
  return lines.join("\n");
}

const call = (tool: string, args: Record<string, unknown> = {}): Plan => ({ kind: "call", tool, args });
const say = (text: string): Plan => ({ kind: "text", text });

/** Deterministic planner: keyword and command matching. Needs no model and no key. */
export class RulesBrain implements Brain {
  readonly name = "rules";

  async plan(message: string, tools: ToolInfo[] = []): Promise<Plan> {
    const s = message.trim().toLowerCase();
    if (!s || /^(help|\?|commands?|what can you do.*)$/.test(s)) return say(HELP_TEXT);

    if (/^(?:(?:list|show|what|which|available|get)\b.*\btools?\b.*|tools)\??$/.test(s)) return say(describeTools(tools));

    if (/\bwho\s*am\s*i\b|\bwhoami\b|\bmy identity\b/.test(s)) return call("whoami");

    // Pitwall MCP (live OpenF1 data). Session defaults to "latest".
    const sessionKey = (): string | number => {
      const m = /\bsession\s+(\d{3,})\b/.exec(s);
      return m ? Number(m[1]) : "latest";
    };
    const carNo = /\b(?:telemetry|driver|car|undercut)\s+#?(\d{1,2})\b/.exec(s)?.[1];
    if (/\btelemetry\b/.test(s)) {
      if (!carNo) return say("To see telemetry: telemetry <car number> [N laps], for example: telemetry 1 5 laps");
      const laps = /\b(\d{1,3})\s*laps?\b/.exec(s)?.[1];
      return call("get_driver_telemetry", { driver_number: Number(carNo), session_key: sessionKey(), ...(laps ? { max_laps: Number(laps) } : {}) });
    }
    if (/\brace\s*control\b|\bflags?\b|\bsafety car\b/.test(s)) {
      const cat = /\b(flag|safetycar|drs|carevent)\b/.exec(s.replace("safety car", "safetycar"))?.[1];
      const category = cat ? { flag: "Flag", safetycar: "SafetyCar", drs: "Drs", carevent: "CarEvent" }[cat] : undefined;
      return call("get_race_control_feed", { session_key: sessionKey(), ...(category ? { category } : {}), limit: 15 });
    }
    if (/\bundercut\b/.test(s)) {
      const gap = /\bgap\s+(\d+(?:\.\d+)?)/.exec(s)?.[1] ?? /\bundercut\s+(\d+(?:\.\d+)?)\s*s?\b/.exec(s)?.[1];
      if (!gap && !carNo) return say("To simulate an undercut: undercut gap <seconds>, for example: undercut gap 2.5");
      return call("simulate_undercut_window", gap ? { gap_to_rival_s: Number(gap) } : { session_key: sessionKey(), driver_number: Number(carNo) });
    }
    if (/\b(session|circuit|weather)\b/.test(s)) return call("get_session_overview", { session_key: sessionKey() });

    if (/\border\b/.test(s)) {
      const part = partOf(s);
      const team = teamOf(s) ?? (part ? (part.split("-")[0] as "ferrari" | "mclaren") : undefined);
      if (!team || !part) return say("To order a part: order <team> <partId> [qty], for example: order ferrari ferrari-p2 2");
      const qty = /\bp\d+\D+(\d+)\b/.exec(s)?.[1] ?? /\bx\s*(\d+)\b/.exec(s)?.[1] ?? "1";
      return call("order_part", { teamId: team, partId: part, quantity: Number(qty) });
    }

    if (/\bstrateg/.test(s)) {
      const team = teamOf(s);
      const race = raceOf(s);
      const tires = [...s.matchAll(/\b(soft|medium|hard)\b/g)].map((m) => m[1]);
      const stops = /(\d)\s*stops?\b/.exec(s)?.[1] ?? (tires.length ? String(Math.max(0, tires.length - 1)) : undefined);
      if (!team || !race || stops === undefined || tires.length === 0) {
        return say("To set a strategy: strategy <team> <race> <N> stops <tires...>, for example: strategy mclaren r2 2 stops soft medium hard");
      }
      return call("update_race_strategy", { teamId: team, raceId: race, plannedStops: Number(stops), tires });
    }

    if (/\blaps?\b|lap times?/.test(s)) {
      const race = raceOf(s);
      const driver = driverOf(s);
      if (!race || !driver) return say("To see lap times: laps <race> <driver>, for example: laps r1 fer-1");
      return call("get_lap_times", { raceId: race, driverId: driver });
    }

    if (/\bparts?\b|inventory|\bstock\b/.test(s)) {
      const team = teamOf(s);
      return team ? call("get_parts_inventory", { teamId: team }) : say("Which team? For example: parts ferrari");
    }

    if (/\bresults?\b|\bfinish(ed|ing)?\b|\bwho won\b/.test(s)) {
      const race = raceOf(s);
      return race ? call("get_race_results", { raceId: race }) : say("Which race? For example: results r3 (races r1 to r6)");
    }

    if (/\bstandings?\b|leaderboard|championship|who leads|\bpoints table\b/.test(s)) return call("get_standings");

    const driver = driverOf(s);
    if (driver && /\b(driver|stats?)\b/.test(s)) return call("get_driver_stats", { driverId: driver });
    if (/\bdrivers\b/.test(s)) {
      const team = teamOf(s);
      return call("list_drivers", team ? { teamId: team } : {});
    }
    if (/\bteam\b/.test(s) && teamOf(s)) return call("get_team", { teamId: teamOf(s) });
    if (/\bteams\b/.test(s)) return call("list_teams");

    return say(`I didn't understand that.\n${HELP_TEXT}`);
  }
}
