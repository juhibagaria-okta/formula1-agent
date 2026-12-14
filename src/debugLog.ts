import { AsyncLocalStorage } from "node:async_hooks";
import { decodeJwt, decodeProtectedHeader } from "jose";

/**
 * Per-session trace log for the XAA inspector. Events are recorded passively by tracedFetch; secrets are
 * masked (see debug-http.ts redaction) and JWTs are stored only as decoded header and claims, never raw.
 */

export type Hop = "okta-idp" | "id-jag" | "mcp-gateway" | "mcp-server" | "agent" | "okta-log";

export interface DecodedJwt {
  /** Where it was found, for example "id_token" or "Authorization: Bearer". */
  label: string;
  direction: "request" | "response" | "hint";
  header: Record<string, unknown>;
  claims: Record<string, unknown>;
}

export interface TraceEvent {
  id: number;
  ts: string;
  hop: Hop;
  /** authorization_code, oidc-discovery, token-exchange, jwt-bearer, MCP JSON-RPC, cache-clear ... */
  grant: string;
  label: string;
  method?: string;
  url?: string;
  status?: number;
  latencyMs?: number;
  /** "hit" = an already-issued token was reused; "fresh" = a new token was minted by this call. */
  cache: "hit" | "fresh" | "n/a";
  /** True when the hop happens on the gateway side and was not observed by this agent. */
  synthetic?: boolean;
  /** Which flow step a System Log event belongs to, when it can be told from the event type. */
  stage?: "idp" | "idjag";
  note?: string;
  request?: { headers: Record<string, string>; body: string };
  response?: { headers: Record<string, string>; body: string };
  jwts: DecodedJwt[];
}

export type NewEvent = Omit<TraceEvent, "id" | "ts" | "jwts"> & { jwts?: DecodedJwt[] };

interface SessionLog {
  events: TraceEvent[];
  seq: number;
  touched: number;
}

const MAX_EVENTS = 200;
const TTL_MS = 60 * 60 * 1000;
const logs = new Map<string, SessionLog>();
const als = new AsyncLocalStorage<{ sid: string; pending: Promise<unknown>[] }>();

function logFor(sid: string): SessionLog {
  const now = Date.now();
  for (const [k, v] of logs) if (now - v.touched > TTL_MS) logs.delete(k);
  let log = logs.get(sid);
  if (!log) logs.set(sid, (log = { events: [], seq: 0, touched: now }));
  log.touched = now;
  return log;
}

/** Runs `fn` with a trace context bound to this session id (propagates through awaits). */
export function runWithTrace<T>(sid: string, fn: () => T): T {
  return als.run({ sid, pending: [] }, fn);
}

/** The session id changes on login (fixation protection): carry the log over. */
export function moveTrace(from: string, to: string): void {
  const ctx = als.getStore();
  const log = logs.get(from);
  if (log && from !== to) {
    logs.delete(from);
    logs.set(to, log);
  }
  if (ctx) ctx.sid = to;
}

export function record(ev: NewEvent): TraceEvent | undefined {
  const ctx = als.getStore();
  if (!ctx) return undefined;
  const log = logFor(ctx.sid);
  const full: TraceEvent = { ...ev, jwts: ev.jwts ?? [], id: ++log.seq, ts: new Date().toISOString() };
  log.events.push(full);
  if (log.events.length > MAX_EVENTS) log.events.splice(0, log.events.length - MAX_EVENTS);
  return full;
}

/** Remember background work (reading a response body copy) so a handler can wait for it. */
export function track(p: Promise<unknown>): void {
  als.getStore()?.pending.push(p.catch(() => undefined));
}

export async function settle(timeoutMs = 750): Promise<void> {
  const pending = als.getStore()?.pending ?? [];
  await Promise.race([Promise.all(pending), new Promise((r) => setTimeout(r, timeoutMs))]);
}

export function lastId(): number {
  const ctx = als.getStore();
  return ctx ? (logs.get(ctx.sid)?.seq ?? 0) : 0;
}

export function eventsSince(sid: string, since = 0): TraceEvent[] {
  return (logs.get(sid)?.events ?? []).filter((e) => e.id > since);
}

export function currentSid(): string | undefined {
  return als.getStore()?.sid;
}

// ---- JWT decoding ---------------------------------------------------------------------------

const TOKEN_KEYS = new Set(["access_token", "id_token", "assertion", "subject_token", "actor_token", "client_assertion", "token"]);

export function decodeToken(token: string, label: string, direction: DecodedJwt["direction"]): DecodedJwt | null {
  try {
    return {
      label,
      direction,
      header: decodeProtectedHeader(token) as Record<string, unknown>,
      claims: decodeJwt(token) as Record<string, unknown>,
    };
  } catch {
    return null; // opaque token
  }
}

function walk(value: unknown, key: string, out: Array<[string, string]>): void {
  if (typeof value === "string") {
    if (TOKEN_KEYS.has(key.toLowerCase())) out.push([key, value]);
  } else if (Array.isArray(value)) {
    for (const v of value) walk(v, key, out);
  } else if (value && typeof value === "object") {
    for (const [k, v] of Object.entries(value)) walk(v, k, out);
  }
}

/** Finds JWTs in an Authorization header and in a JSON, form or SSE body, and decodes them. */
export function extractJwts(headers: Headers, body: string, direction: "request" | "response"): DecodedJwt[] {
  const found: Array<[string, string]> = [];
  const auth = /^Bearer\s+(.+)$/i.exec(headers.get("authorization") ?? "");
  if (auth) found.push(["Authorization: Bearer", auth[1]]);
  const text = body.trim();
  try {
    if (text.startsWith("{") || text.startsWith("[")) walk(JSON.parse(text), "", found);
    else if (/^[\w.%~+-]+=/.test(text) && !text.includes("\n")) walk(Object.fromEntries(new URLSearchParams(text)), "", found);
    else if (/^(event|data):/m.test(text)) {
      for (const line of text.split("\n")) if (line.startsWith("data:")) walk(JSON.parse(line.slice(5).trim()), "", found);
    }
  } catch {
    /* not parseable: nothing to decode */
  }
  const seen = new Set<string>();
  const out: DecodedJwt[] = [];
  for (const [label, token] of found) {
    if (seen.has(token)) continue;
    seen.add(token);
    const d = decodeToken(token, label, direction);
    if (d) out.push(d);
  }
  return out;
}
