import { HELP_TEXT, type Brain, type Plan } from "./index.js";

const teamOf = (s: string): "ferrari" | "mclaren" | undefined =>
  /\b(ferrari|fer|scuderia)\b/.test(s) ? "ferrari" : /\b(mclaren|mcl)\b/.test(s) ? "mclaren" : undefined;

const raceOf = (s: string): string | undefined => {
  const m = /\br(?:ace)?\s*-?\s*([1-9])\b/.exec(s) ?? /\brace\s+([1-9])\b/.exec(s);
  return m ? `r${m[1]}` : undefined;
};

const driverOf = (s: string): string | undefined => /\b(fer|mcl)-([12])\b/.exec(s)?.[0];
const partOf = (s: string): string | undefined => /\b(ferrari|mclaren)-p\d+\b/.exec(s)?.[0];

const call = (tool: string, args: Record<string, unknown> = {}): Plan => ({ kind: "call", tool, args });
const say = (text: string): Plan => ({ kind: "text", text });

/** Deterministic planner: keyword and command matching. Needs no model and no key. */
export class RulesBrain implements Brain {
  readonly name = "rules";

  async plan(message: string): Promise<Plan> {
    const s = message.trim().toLowerCase();
    if (!s || /^(help|\?|commands?|what can you do.*)$/.test(s)) return say(HELP_TEXT);

    if (/\bwho\s*am\s*i\b|\bwhoami\b|\bmy identity\b/.test(s)) return call("whoami");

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
