import { createHash, randomBytes } from "node:crypto";
import type { Config } from "./config.js";
import type { LoginState } from "./auth.js";
import { redactBody } from "./debug-http.js";
import { type DecodedJwt, type NewEvent } from "./debugLog.js";
import { tracedFetch } from "./tracedFetch.js";

/**
 * Reads Okta's System Log with the signed-in user's own token, so the inspector can show what happened
 * inside the gateway (the ID-JAG exchange and downstream token events the agent cannot observe).
 *
 * `okta.logs.read` is an Okta management scope. Custom authorization servers (the gateway's) cannot issue
 * it, so this is a second, optional sign-in against the Okta ORG authorization server. The user must hold an
 * admin role that can read logs, and the agent's linked OIDC app must be granted `okta.logs.read` under
 * Okta API Scopes.
 */

export const LOGS_SCOPE = "okta.logs.read";
const MAX_PAGES = 3;
const PAGE_SIZE = 200;
const MAX_EVENTS = 60;

interface OrgMetadata {
  authorization_endpoint: string;
  token_endpoint: string;
}

export interface LogsLogin {
  token: string;
  /** Epoch seconds. */
  expiresAt: number;
}

export class SystemLogError extends Error {
  constructor(
    message: string,
    readonly kind: "login_required" | "forbidden" | "failed",
  ) {
    super(message);
  }
}

/** Who to look for in the log. Events that mention none of these are dropped. */
export interface LogMatch {
  user?: string | null;
  userId?: string | null;
  agentClientId?: string | null;
}

const b64url = (buf: Buffer) => buf.toString("base64url");

export function createSystemLog(cfg: Config) {
  let metadata: Promise<OrgMetadata> | undefined;

  const discover = (): Promise<OrgMetadata> => {
    metadata ??= (async () => {
      const res = await fetch(`${cfg.orgUrl}/.well-known/openid-configuration`);
      if (!res.ok) throw new Error(`Okta org discovery failed (${res.status})`);
      return (await res.json()) as OrgMetadata;
    })().catch((err) => {
      metadata = undefined;
      throw err;
    });
    return metadata;
  };

  async function startLogin(): Promise<{ url: string; login: LoginState }> {
    const meta = await discover();
    const login: LoginState = { state: b64url(randomBytes(24)), verifier: b64url(randomBytes(48)), nonce: b64url(randomBytes(24)) };
    const url = new URL(meta.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: cfg.clientId,
      redirect_uri: cfg.redirectUri,
      scope: `openid ${LOGS_SCOPE}`,
      state: login.state,
      nonce: login.nonce,
      code_challenge: b64url(createHash("sha256").update(login.verifier).digest()),
      code_challenge_method: "S256",
    }).toString();
    return { url: url.toString(), login };
  }

  async function finishLogin(
    params: { code?: string; state?: string; error?: string; error_description?: string },
    login: LoginState | undefined,
  ): Promise<LogsLogin> {
    if (params.error) throw new Error(`System Log sign-in failed: ${params.error}${params.error_description ? ` (${params.error_description})` : ""}`);
    if (!login || !params.state || params.state !== login.state) throw new Error("System Log sign-in failed: state mismatch.");
    if (!params.code) throw new Error("System Log sign-in failed: no authorization code.");
    const meta = await discover();
    const basic = Buffer.from(`${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(cfg.clientSecret)}`).toString("base64");
    const res = await tracedFetch(
      meta.token_endpoint,
      {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded", accept: "application/json", authorization: `Basic ${basic}` },
        body: new URLSearchParams({ grant_type: "authorization_code", code: params.code, redirect_uri: cfg.redirectUri, code_verifier: login.verifier }),
      },
      { hop: "okta-idp", grant: "authorization_code", label: `Okta org sign-in for System Log (${LOGS_SCOPE})`, cache: "fresh", note: "Separate token from the gateway login. Used only to read the System Log." },
    );
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok || typeof body.access_token !== "string") {
      throw new Error(`System Log token request failed (${res.status}${typeof body.error === "string" ? `: ${body.error}` : ""}).`);
    }
    const expiresIn = typeof body.expires_in === "number" ? body.expires_in : 3600;
    return { token: body.access_token, expiresAt: Math.floor(Date.now() / 1000) + expiresIn };
  }

  /**
   * Fetches events published since `sinceIso` that involve this user or agent. Newest last.
   *
   * Okta returns at most a few hundred events per page, and a busy org writes many unrelated events. Reading
   * oldest-first and stopping after a few pages therefore misses the newest events (the ones just produced by
   * the last prompt). So this reads NEWEST first, and also asks Okta to keyword-search for each identifier (`q`),
   * then keeps only events that really mention one of them.
   */
  async function fetchEvents(token: string, sinceIso: string, match: LogMatch): Promise<SystemLogEvent[]> {
    const needles = [match.user, match.userId, match.agentClientId].filter((v): v is string => Boolean(v));
    if (!needles.length) return [];
    const queries: Array<string | undefined> = [...needles, undefined];
    const byId = new Map<string, SystemLogEvent>();
    for (const q of queries) {
      const params = new URLSearchParams({ since: sinceIso, sortOrder: "DESCENDING", limit: String(PAGE_SIZE) });
      if (q) params.set("q", q);
      let url: string | null = `${cfg.orgUrl}/api/v1/logs?${params}`;
      for (let page = 0; url && page < (q ? MAX_PAGES : 1); page++) {
        const res: Response = await fetch(url, { headers: { authorization: `Bearer ${token}`, accept: "application/json" } });
        if (res.status === 401) throw new SystemLogError("The System Log sign-in expired. Connect again.", "login_required");
        if (res.status === 403) throw new SystemLogError("Okta refused the System Log read. The signed-in user needs an admin role that can view logs, and the agent's app needs the okta.logs.read grant.", "forbidden");
        if (!res.ok) throw new SystemLogError(`System Log request failed (${res.status}).`, "failed");
        const events = (await res.json()) as SystemLogEvent[];
        for (const e of events) if (!byId.has(e.uuid) && involves(e, needles)) byId.set(e.uuid, e);
        url = nextLink(res.headers.get("link"));
        if (events.length < PAGE_SIZE) break;
      }
    }
    return [...byId.values()].sort((x, y) => x.published.localeCompare(y.published)).slice(-MAX_EVENTS);
  }

  return { startLogin, finishLogin, fetchEvents };
}

// ---- event handling --------------------------------------------------------------------------

export interface SystemLogEvent {
  uuid: string;
  published: string;
  eventType: string;
  displayMessage?: string;
  severity?: string;
  actor?: { id?: string; type?: string; alternateId?: string; displayName?: string };
  client?: { id?: string; ipAddress?: string; userAgent?: { rawUserAgent?: string } };
  outcome?: { result?: string; reason?: string };
  target?: Array<{ id?: string; type?: string; alternateId?: string; displayName?: string }>;
  debugContext?: { debugData?: Record<string, unknown> };
  authenticationContext?: Record<string, unknown>;
  transaction?: { id?: string };
}

function involves(e: SystemLogEvent, needles: string[]): boolean {
  const text = JSON.stringify(e);
  return needles.some((n) => text.includes(n));
}

function nextLink(header: string | null): string | null {
  if (!header) return null;
  for (const part of header.split(",")) {
    const m = /<([^>]+)>\s*;\s*rel="next"/.exec(part.trim());
    if (m) return m[1];
  }
  return null;
}

/** Turns a System Log event into an inspector event. Raw bodies go through the same redaction as traffic. */
export function toTraceEvent(raw: SystemLogEvent): NewEvent {
  const e = scrub(raw) as SystemLogEvent;
  const who = e.actor?.alternateId ?? e.actor?.displayName ?? e.actor?.id ?? "unknown";
  const targets = (e.target ?? []).map((t) => `${t.type ?? "?"}:${t.displayName ?? t.alternateId ?? t.id ?? "?"}`).join(", ");
  const outcome = e.outcome?.result ? `${e.outcome.result}${e.outcome.reason ? ` (${e.outcome.reason})` : ""}` : "n/a";
  const debug = e.debugContext?.debugData;
  const jwts: DecodedJwt[] =
    debug && Object.keys(debug).length ? [{ label: "System Log debugData", direction: "hint", header: {}, claims: flatten(debug) }] : [];
  return {
    hop: "okta-log",
    stage: stageOf(e),
    grant: e.eventType,
    label: e.displayMessage ?? e.eventType,
    cache: "n/a",
    note: `Okta System Log, published ${e.published}. actor: ${who}. outcome: ${outcome}.${targets ? ` targets: ${targets}.` : ""}`,
    response: { headers: {}, body: redactBody(JSON.stringify(e)) },
    jwts,
  };
}

const EXCHANGE = /id[_-]?jag|token[-_.]exchange|jwt[-_.]bearer/i;
const LOGIN = /^(user\.(session|authentication|account)|policy\.evaluate|app\.(auth|oauth2\.(as\.)?(authorize|token))|security\.)/i;

/** Exchange events belong under ID-JAG, sign-in and policy events under Okta IdP, anything else under neither. */
export function stageOf(e: SystemLogEvent): "idp" | "idjag" | undefined {
  if (EXCHANGE.test(`${e.eventType} ${JSON.stringify(e.debugContext ?? {})}`)) return "idjag";
  return LOGIN.test(e.eventType) ? "idp" : undefined;
}

const SENSITIVE_KEY = /secret|token|password|assertion|verifier|authorization|credential|api[_-]?key|cookie/i;

/** Replaces the value of any secret-looking key, at any depth, so nothing sensitive is stored or shown. */
export function scrub(value: unknown, key = ""): unknown {
  if (SENSITIVE_KEY.test(key) && value !== null && value !== undefined && value !== "") return "<redacted>";
  if (Array.isArray(value)) return value.map((v) => scrub(v, key));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([k, v]) => [k, scrub(v, k)]));
  return value;
}

/** One level of flattening so nested debugData values stay readable in the claims table. */
function flatten(obj: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    out[k] = v && typeof v === "object" ? JSON.stringify(v) : v;
  }
  return out;
}
