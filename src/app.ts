import { randomBytes, timingSafeEqual } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import express, { type NextFunction, type Request, type Response } from "express";
import session from "express-session";
import { createAuth, type LoginState } from "./auth.js";
import type { Brain } from "./brain/index.js";
import { LlmBrain } from "./brain/llm.js";
import { RulesBrain } from "./brain/rules.js";
import type { Config } from "./config.js";
import { consentUrl, formatText, summarize } from "./format.js";
import { gatewayViewOf, identityOf, recordGatewayHops } from "./identity.js";
import { currentSid, eventsSince, lastId, moveTrace, record, runWithTrace, settle } from "./debugLog.js";
import { createSystemLog, SystemLogError, toTraceEvent } from "./systemLog.js";
import { callTool, GatewayAuthError, listTools, type ToolInfo } from "./gateway.js";

declare module "express-session" {
  interface SessionData {
    oidc?: LoginState;
    user?: { sub?: string; name?: string; email?: string };
    accessToken?: string;
    /** Epoch seconds. */
    expiresAt?: number;
    csrf?: string;
    /** Epoch seconds of the gateway login. */
    loginAt?: number;
    /** Optional second sign-in (Okta org AS) used only to read the System Log. */
    logsOidc?: LoginState;
    logsToken?: string;
    logsExpiresAt?: number;
    logsSeen?: string[];
  }
}

interface TraceEntry {
  tool: string;
  args: Record<string, unknown>;
  ok: boolean;
  summary: string;
  ms: number;
  /** Who the gateway sees acting (the registered agent) and for whom (the signed-in user). */
  actor?: { type: "Agent"; id: string; displayName: string };
  subject?: { type: "User"; alternateId: string };
}

const publicDir = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "public");

export function createApp(cfg: Config, brainOverride?: Brain) {
  const app = express();
  const auth = createAuth(cfg);
  const systemLog = createSystemLog(cfg);
  const brain: Brain = brainOverride ?? (cfg.anthropicApiKey ? new LlmBrain(cfg) : new RulesBrain());

  app.disable("x-powered-by");
  app.set("trust proxy", 1);
  app.use(express.json({ limit: "100kb" }));
  app.use(
    session({
      name: "f1agent.sid",
      secret: cfg.sessionSecret,
      resave: false,
      saveUninitialized: false,
      cookie: { httpOnly: true, sameSite: "lax", secure: cfg.secureCookies, maxAge: 60 * 60 * 1000 },
    }),
  );

  // Every request runs inside a trace context bound to its session, so tracedFetch can log without plumbing.
  app.use((req, _res, next) => runWithTrace(req.sessionID, next));

  // ---- helpers ---------------------------------------------------------------------------

  const isLoggedIn = (req: Request): boolean => {
    if (cfg.devNoAuth) return true;
    return Boolean(req.session.accessToken && req.session.expiresAt && req.session.expiresAt > Date.now() / 1000);
  };

  const tokenOf = (req: Request): string | undefined => (cfg.devNoAuth ? undefined : req.session.accessToken);

  const requireLogin = (req: Request, res: Response, next: NextFunction) => {
    if (isLoggedIn(req)) return next();
    res.status(401).json({ error: "login_required" });
  };

  const csrfOf = (req: Request): string => (req.session.csrf ??= randomBytes(24).toString("hex"));

  const requireCsrf = (req: Request, res: Response, next: NextFunction) => {
    const sent = Buffer.from(req.header("x-csrf-token") ?? "");
    const expected = Buffer.from(req.session.csrf ?? "");
    if (expected.length > 0 && sent.length === expected.length && timingSafeEqual(sent, expected)) return next();
    res.status(403).json({ error: "bad_csrf_token" });
  };

  function loginRequired(req: Request, res: Response) {
    delete req.session.accessToken;
    delete req.session.expiresAt;
    res.status(401).json({ error: "login_required" });
  }

  async function runTool(req: Request, tool: string, args: Record<string, unknown>) {
    const started = Date.now();
    let ok = false;
    let text: string;
    try {
      const outcome = await callTool(cfg.gatewayUrl, tokenOf(req), tool, args);
      ok = outcome.ok;
      text = outcome.text;
      recordGatewayHops(tokenOf(req), tool, outcome.text);
    } catch (err) {
      if (err instanceof GatewayAuthError) throw err;
      text = err instanceof Error ? err.message : "Tool call failed.";
    }
    const trace: TraceEntry = { tool, args, ok, summary: summarize(text), ms: Date.now() - started };
    const who = identityOf(tokenOf(req), cfg.clientId);
    if (who?.agent) trace.actor = { type: "Agent", id: who.agent, displayName: cfg.agentName };
    if (who?.user) trace.subject = { type: "User", alternateId: who.user };
    return { ok, text: formatText(text), trace, consentUrl: consentUrl(text) };
  }

  /** Trace events recorded since `since`, after waiting briefly for response bodies to be read. */
  const tracesSince = async (since: number) => {
    await settle();
    return eventsSince(currentSid() ?? "", since);
  };

  /** Drops the cached gateway access token so the next call needs a new login (and a fresh exchange). */
  function clearTokens(req: Request) {
    const had = Boolean(req.session.accessToken);
    delete req.session.accessToken;
    delete req.session.expiresAt;
    record({
      hop: "agent",
      grant: "cache-clear",
      label: "Token cache cleared",
      cache: "n/a",
      note: cfg.devNoAuth
        ? "Dev mode: no token is cached."
        : had
          ? "Session access token dropped. The next login runs a fresh authorization-code flow and a fresh gateway exchange."
          : "No cached token was present.",
    });
  }

  // The gateway lists tools as "<mcp-server>_<tool>" (for example "formula1-mcp_get_standings").
  // Accept an exact name first, then a bare tool name that matches exactly one gateway tool.
  const findTool = (tools: ToolInfo[], name: string) => {
    const exact = tools.find((t) => t.name === name);
    if (exact) return exact;
    const suffixed = tools.filter((t) => t.name.endsWith(`_${name}`));
    return suffixed.length === 1 ? suffixed[0] : undefined;
  };

  // ---- pages and session -----------------------------------------------------------------

  app.get("/health", (_req, res) => {
    res.json({ status: "ok" });
  });

  app.get("/", (req, res) => {
    res.redirect(isLoggedIn(req) ? "/chat" : "/login");
  });

  app.get("/chat", (req, res) => {
    if (!isLoggedIn(req)) return res.redirect("/login");
    res.sendFile(path.join(publicDir, "chat.html"));
  });

  app.get("/login", async (req, res, next) => {
    if (cfg.devNoAuth) return res.redirect("/chat");
    try {
      const { url, login } = await auth.startLogin();
      req.session.oidc = login;
      req.session.save((err) => (err ? next(err) : res.redirect(url)));
    } catch (err) {
      next(err);
    }
  });

  app.get("/callback", async (req, res, next) => {
    try {
      const q = req.query as Record<string, string | undefined>;
      // The optional System Log sign-in returns to the same redirect URI; its state tells the two apart.
      if (req.session.logsOidc && q.state === req.session.logsOidc.state) {
        const logsLogin = req.session.logsOidc;
        delete req.session.logsOidc;
        const got = await systemLog.finishLogin({ code: q.code, state: q.state, error: q.error, error_description: q.error_description }, logsLogin);
        req.session.logsToken = got.token;
        req.session.logsExpiresAt = got.expiresAt;
        return req.session.save((err) => (err ? next(err) : res.redirect("/chat")));
      }
      const result = await auth.finishLogin(
        { code: q.code, state: q.state, error: q.error, error_description: q.error_description },
        req.session.oidc,
      );
      // New session id after login prevents session fixation.
      const oldSid = req.sessionID;
      await new Promise<void>((resolve, reject) => req.session.regenerate((e) => (e ? reject(e) : resolve())));
      moveTrace(oldSid, req.sessionID);
      req.session.user = result.user;
      req.session.accessToken = result.accessToken;
      req.session.expiresAt = result.expiresAt;
      req.session.loginAt = Math.floor(Date.now() / 1000);
      csrfOf(req);
      req.session.save((err) => (err ? next(err) : res.redirect("/chat")));
    } catch (err) {
      const message = err instanceof Error ? err.message : "Login failed.";
      res.status(400).type("text/plain").send(`${message}\n\nGo to /login to try again.`);
    }
  });

  app.post("/logout", requireCsrf, (req, res) => {
    req.session.destroy(() => {
      res.clearCookie("f1agent.sid");
      res.json({ ok: true });
    });
  });

  const logsConnected = (req: Request): boolean => Boolean(req.session.logsToken && req.session.logsExpiresAt && req.session.logsExpiresAt > Date.now() / 1000);

  const withName = <T extends object>(id: T | null) => (id ? { ...id, agentName: cfg.agentName } : null);

  app.get("/api/me", (req, res) => {
    res.json({
      authenticated: isLoggedIn(req),
      devMode: cfg.devNoAuth,
      user: cfg.devNoAuth ? { name: "Local developer" } : (req.session.user ?? null),
      csrf: csrfOf(req),
      tokenExpiresAt: cfg.devNoAuth ? null : (req.session.expiresAt ?? null),
      brain: brain.name,
      gatewayHost: safeHost(cfg.gatewayUrl),
      // Who the gateway sees: the user plus the agent's client id, decoded from the token (never the token).
      systemLog: { available: !cfg.devNoAuth && Boolean(cfg.orgUrl), connected: logsConnected(req) },
      identity: cfg.devNoAuth ? null : withName(identityOf(req.session.accessToken, cfg.clientId)),
    });
  });

  // ---- tools and chat --------------------------------------------------------------------

  app.get("/api/tools", requireLogin, async (req, res, next) => {
    try {
      res.json({ tools: await listTools(cfg.gatewayUrl, tokenOf(req)) });
    } catch (err) {
      if (err instanceof GatewayAuthError) return loginRequired(req, res);
      next(err);
    }
  });

  app.post("/api/chat", requireLogin, requireCsrf, async (req, res, next) => {
    try {
      const since = lastId();
      const reply = async (body: Record<string, unknown>) => res.json({ ...body, traces: await tracesSince(since) });
      if (req.body?.forceFresh === true && !cfg.devNoAuth) {
        clearTokens(req);
        return res.json({ reply: "Token cache cleared. Sign in again for a fresh exchange.", trace: [], relogin: true, traces: await tracesSince(since) });
      }
      const message = typeof req.body?.message === "string" ? req.body.message.slice(0, 500) : "";
      const tools = await listTools(cfg.gatewayUrl, tokenOf(req));
      const plan = await brain.plan(message, tools);
      if (plan.kind === "text") return reply({ reply: plan.text, trace: [] });

      const tool = findTool(tools, plan.tool);
      if (!tool) {
        return reply({ reply: `The tool '${plan.tool}' is not available through the gateway.`, trace: [] });
      }
      if (tool.write) {
        return reply({
          reply: `'${tool.name}' changes data. Confirm to run it with ${JSON.stringify(plan.args)}.`,
          pendingConfirmation: { tool: tool.name, args: plan.args },
          trace: [],
        });
      }
      const out = await runTool(req, tool.name, plan.args);
      // For whoami, add the agent and user as the gateway sees the call (the MCP server cannot show the agent).
      const gatewayView = /(^|_)whoami$/.test(tool.name) && out.ok ? gatewayViewOf(identityOf(tokenOf(req), cfg.clientId), cfg.agentName) : null;
      await reply({ reply: gatewayView ? `${out.text}\n${gatewayView}` : out.text, trace: [out.trace], consentUrl: out.consentUrl });
    } catch (err) {
      if (err instanceof GatewayAuthError) return loginRequired(req, res);
      next(err);
    }
  });

  app.post("/api/tool", requireLogin, requireCsrf, async (req, res, next) => {
    try {
      const since = lastId();
      const name = typeof req.body?.tool === "string" ? req.body.tool : "";
      const args = req.body?.args && typeof req.body.args === "object" && !Array.isArray(req.body.args) ? req.body.args : {};
      const tools = await listTools(cfg.gatewayUrl, tokenOf(req));
      const tool = findTool(tools, name);
      if (!tool) return res.status(404).json({ error: "tool_not_available", message: `The tool '${name}' is not available through the gateway.` });
      if (tool.write && req.body?.confirm !== true) {
        return res.status(400).json({ error: "confirmation_required", message: `'${name}' changes data and must be confirmed.` });
      }
      const out = await runTool(req, tool.name, args);
      res.json({ ok: out.ok, reply: out.text, trace: [out.trace], consentUrl: out.consentUrl, traces: await tracesSince(since) });
    } catch (err) {
      if (err instanceof GatewayAuthError) return loginRequired(req, res);
      next(err);
    }
  });

  // ---- XAA inspector ---------------------------------------------------------------------

  app.get("/api/traces", requireLogin, async (req, res) => {
    await settle();
    const since = Number(req.query.since) || 0;
    res.json({ events: eventsSince(req.sessionID, since) });
  });

  // Optional second sign-in against the Okta org so the inspector can read the System Log.
  app.get("/logs/login", requireLogin, async (req, res, next) => {
    if (cfg.devNoAuth || !cfg.orgUrl) return res.redirect("/chat");
    try {
      const { url, login } = await systemLog.startLogin();
      req.session.logsOidc = login;
      req.session.save((err) => (err ? next(err) : res.redirect(url)));
    } catch (err) {
      next(err);
    }
  });

  /** Pulls this session's gateway-related System Log events into the inspector timeline (each event once). */
  app.get("/api/system-log", requireLogin, async (req, res, next) => {
    if (!logsConnected(req)) return res.status(409).json({ error: "logs_not_connected", message: "Connect the Okta System Log first." });
    try {
      const since = lastId();
      const who = identityOf(tokenOf(req), cfg.clientId);
      const sinceIso = new Date(((req.session.loginAt ?? Math.floor(Date.now() / 1000)) - 60) * 1000).toISOString();
      const events = await systemLog.fetchEvents(req.session.logsToken!, sinceIso, { user: who?.user ?? req.session.user?.email ?? req.session.user?.sub, userId: who?.userId, agentClientId: who?.agent });
      const seen = new Set(req.session.logsSeen ?? []);
      let added = 0;
      for (const e of events) {
        if (seen.has(e.uuid)) continue;
        seen.add(e.uuid);
        record(toTraceEvent(e));
        added++;
      }
      req.session.logsSeen = [...seen].slice(-500);
      res.json({ added, matched: events.length, events: eventsSince(req.sessionID, since) });
    } catch (err) {
      if (err instanceof SystemLogError) {
        if (err.kind === "login_required") {
          delete req.session.logsToken;
          delete req.session.logsExpiresAt;
        }
        return res.status(err.kind === "forbidden" ? 403 : err.kind === "login_required" ? 409 : 502).json({ error: `system_log_${err.kind}`, message: err.message });
      }
      next(err);
    }
  });

  app.post("/api/tokens/clear", requireLogin, requireCsrf, (req, res) => {
    clearTokens(req);
    res.json({ ok: true, relogin: cfg.devNoAuth ? null : "/login" });
  });

  app.use(express.static(publicDir, { index: false }));

  // eslint-disable-next-line @typescript-eslint/no-unused-vars
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error("request failed:", err instanceof Error ? err.message : err);
    res.status(502).json({ error: "gateway_error", message: "Could not reach the gateway or complete the request." });
  });

  return app;
}

function safeHost(url: string): string {
  try {
    return new URL(url).host;
  } catch {
    return "";
  }
}
