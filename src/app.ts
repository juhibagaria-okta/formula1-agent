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
import { gatewayViewOf, identityOf } from "./identity.js";
import { callTool, GatewayAuthError, listTools, type ToolInfo } from "./gateway.js";

declare module "express-session" {
  interface SessionData {
    oidc?: LoginState;
    user?: { sub?: string; name?: string; email?: string };
    accessToken?: string;
    /** Epoch seconds. */
    expiresAt?: number;
    csrf?: string;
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
      const result = await auth.finishLogin(
        { code: q.code, state: q.state, error: q.error, error_description: q.error_description },
        req.session.oidc,
      );
      // New session id after login prevents session fixation.
      await new Promise<void>((resolve, reject) => req.session.regenerate((e) => (e ? reject(e) : resolve())));
      req.session.user = result.user;
      req.session.accessToken = result.accessToken;
      req.session.expiresAt = result.expiresAt;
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

  const withName = <T extends object>(id: T | null) => (id ? { ...id, agentName: cfg.agentName } : null);

  app.get("/api/me", (req, res) => {
    res.json({
      authenticated: isLoggedIn(req),
      devMode: cfg.devNoAuth,
      user: cfg.devNoAuth ? { name: "Local developer" } : (req.session.user ?? null),
      csrf: csrfOf(req),
      brain: brain.name,
      gatewayHost: safeHost(cfg.gatewayUrl),
      // Who the gateway sees: the user plus the agent's client id, decoded from the token (never the token).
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
      const message = typeof req.body?.message === "string" ? req.body.message.slice(0, 500) : "";
      const tools = await listTools(cfg.gatewayUrl, tokenOf(req));
      const plan = await brain.plan(message, tools);
      if (plan.kind === "text") return res.json({ reply: plan.text, trace: [] });

      const tool = findTool(tools, plan.tool);
      if (!tool) {
        return res.json({ reply: `The tool '${plan.tool}' is not available through the gateway.`, trace: [] });
      }
      if (tool.write) {
        return res.json({
          reply: `'${tool.name}' changes data. Confirm to run it with ${JSON.stringify(plan.args)}.`,
          pendingConfirmation: { tool: tool.name, args: plan.args },
          trace: [],
        });
      }
      const out = await runTool(req, tool.name, plan.args);
      // For whoami, add the agent and user as the gateway sees the call (the MCP server cannot show the agent).
      const gatewayView = /(^|_)whoami$/.test(tool.name) && out.ok ? gatewayViewOf(identityOf(tokenOf(req), cfg.clientId), cfg.agentName) : null;
      res.json({ reply: gatewayView ? `${out.text}\n${gatewayView}` : out.text, trace: [out.trace], consentUrl: out.consentUrl });
    } catch (err) {
      if (err instanceof GatewayAuthError) return loginRequired(req, res);
      next(err);
    }
  });

  app.post("/api/tool", requireLogin, requireCsrf, async (req, res, next) => {
    try {
      const name = typeof req.body?.tool === "string" ? req.body.tool : "";
      const args = req.body?.args && typeof req.body.args === "object" && !Array.isArray(req.body.args) ? req.body.args : {};
      const tools = await listTools(cfg.gatewayUrl, tokenOf(req));
      const tool = findTool(tools, name);
      if (!tool) return res.status(404).json({ error: "tool_not_available", message: `The tool '${name}' is not available through the gateway.` });
      if (tool.write && req.body?.confirm !== true) {
        return res.status(400).json({ error: "confirmation_required", message: `'${name}' changes data and must be confirmed.` });
      }
      const out = await runTool(req, tool.name, args);
      res.json({ ok: out.ok, reply: out.text, trace: [out.trace], consentUrl: out.consentUrl });
    } catch (err) {
      if (err instanceof GatewayAuthError) return loginRequired(req, res);
      next(err);
    }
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
