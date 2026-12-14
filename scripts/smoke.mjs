// End-to-end smoke test with a fake Okta (OIDC + PKCE) and a fake Agent Gateway. No tenant needed.
import crypto from "node:crypto";
import http from "node:http";
import net from "node:net";
import express from "express";
import { exportJWK, generateKeyPair, SignJWT, UnsecuredJWT } from "jose";
import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { z } from "zod";

const { createApp } = await import("../dist/app.js");
const { loadConfig } = await import("../dist/config.js");
const { RulesBrain } = await import("../dist/brain/rules.js");
const { identityOf, gatewayViewOf } = await import("../dist/identity.js");
const { redact, redactHeaders, redactBody } = await import("../dist/debug-http.js");

let n = 0;
let failed = 0;
const check = (name, cond, extra = "") => {
  n++;
  if (!cond) failed++;
  console.log(`${cond ? "PASS" : "FAIL"}  ${name}${cond ? "" : "  " + extra}`);
};

const freePort = () =>
  new Promise((resolve) => {
    const s = net.createServer().listen(0, () => {
      const { port } = s.address();
      s.close(() => resolve(port));
    });
  });
const listen = (app, port) => new Promise((r) => { const s = http.createServer(app).listen(port, () => r(s)); });

// ---------- fake Okta -----------------------------------------------------------------------
const CLIENT_ID = "agent-client-id";
const CLIENT_SECRET = "agent-client-secret"; // test value only
const ACCESS_TOKEN = "test-access-token";
const LOGS_TOKEN = "test-logs-token";
const logsFake = { status: 200, calls: 0 };
const { publicKey, privateKey } = await generateKeyPair("RS256");
const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256", use: "sig" };
const oktaPort = await freePort();
const oktaBase = `http://127.0.0.1:${oktaPort}`;
const codes = new Map();
const okta = express();
okta.use(express.urlencoded({ extended: false }));
okta.get("/.well-known/openid-configuration", (_q, r) =>
  r.json({ issuer: oktaBase, authorization_endpoint: `${oktaBase}/authorize`, token_endpoint: `${oktaBase}/token`, jwks_uri: `${oktaBase}/keys` }));
okta.get("/keys", (_q, r) => r.json({ keys: [jwk] }));
okta.get("/authorize", (q, r) => {
  const p = q.query;
  if (p.response_type !== "code" || p.client_id !== CLIENT_ID || p.code_challenge_method !== "S256" || !p.state || !p.nonce) return r.status(400).send("bad authorize request");
  const code = crypto.randomBytes(8).toString("hex");
  codes.set(code, { challenge: p.code_challenge, nonce: p.nonce, redirect: p.redirect_uri, scope: p.scope ?? "" });
  r.redirect(`${p.redirect_uri}?code=${code}&state=${encodeURIComponent(p.state)}`);
});
okta.post("/token", async (q, r) => {
  const basic = Buffer.from((q.headers.authorization ?? "").replace(/^Basic /, ""), "base64").toString();
  if (basic !== `${CLIENT_ID}:${CLIENT_SECRET}`) return r.status(401).json({ error: "invalid_client" });
  const entry = codes.get(q.body.code);
  const verifierOk = entry && crypto.createHash("sha256").update(q.body.code_verifier ?? "").digest("base64url") === entry.challenge;
  if (!entry || !verifierOk || q.body.redirect_uri !== entry.redirect) return r.status(400).json({ error: "invalid_grant" });
  codes.delete(q.body.code);
  const id_token = await new SignJWT({ name: "Alice Test", email: "alice@example.com", nonce: entry.nonce })
    .setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(oktaBase).setAudience(CLIENT_ID).setSubject("alice@example.com").setExpirationTime("5m").sign(privateKey);
  r.json({ access_token: entry.scope.includes("okta.logs.read") ? LOGS_TOKEN : ACCESS_TOKEN, token_type: "Bearer", expires_in: 3600, id_token });
});
okta.get("/api/v1/logs", (q, r) => {
  logsFake.calls++;
  if (q.headers.authorization !== `Bearer ${LOGS_TOKEN}`) return r.status(401).json({ errorCode: "E0000011" });
  if (logsFake.status !== 200) return r.status(logsFake.status).json({ errorCode: "E0000006" });
  r.json([
    { uuid: "ev-1", published: "2026-12-13T10:00:00.000Z", eventType: "app.oauth2.as.token.grant.id_jag", displayMessage: "ID-JAG issued", actor: { id: "wlpGATEWAY", type: "PublicClientApp", alternateId: "unknown" }, outcome: { result: "SUCCESS" },
      target: [{ type: "User", alternateId: "alice@example.com", id: "00uALICE" }], debugContext: { debugData: { grantType: "urn:ietf:params:oauth:grant-type:token-exchange", requestedTokenType: "id-jag", clientSecret: "x", access_token: "RAW-LOG-TOKEN" } } },
    { uuid: "ev-2", published: "2026-12-13T10:00:01.000Z", eventType: "user.session.start", displayMessage: "Someone else", actor: { alternateId: "bob@example.com" }, outcome: { result: "SUCCESS" } },
  ]);
});
const oktaServer = await listen(okta, oktaPort);

// ---------- fake gateway --------------------------------------------------------------------
const gw = { requireToken: true, rejectToken: false, authHeaders: [], calls: [] };
const gwApp = express();
gwApp.use(express.json());
gwApp.post("/mcp", async (req, res) => {
  gw.authHeaders.push(req.header("authorization") ?? null);
  if (gw.requireToken && (gw.rejectToken || req.header("authorization") !== `Bearer ${ACCESS_TOKEN}`)) return res.status(401).json({ error: "invalid_token" });
  const server = new McpServer({ name: "fake-gateway", version: "1.0.0" });
  const text = (t) => ({ content: [{ type: "text", text: t }] });
  server.registerTool("get_standings", { description: "Standings." }, async () => { gw.calls.push("get_standings"); return text(JSON.stringify({ teams: [{ teamId: "ferrari", points: 70 }, { teamId: "mclaren", points: 60 }] })); });
  server.registerTool("whoami", { description: "Who am I." }, async () => { gw.calls.push("whoami"); return text(JSON.stringify({ sub: "alice@example.com", act: { sub: "formula1-agent" } })); });
  server.registerTool("order_part", { description: "WRITE: order a part.", inputSchema: { teamId: z.enum(["ferrari", "mclaren"]), partId: z.string(), quantity: z.number().int() } },
    async (a) => { gw.calls.push("order_part"); return text(JSON.stringify({ orderId: "ORD-TEST", ...a })); });
  // get_parts_inventory is deliberately NOT exposed: the gateway hides it.
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => { void transport.close(); void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
const gwPort = await freePort();
const gwServer = await listen(gwApp, gwPort);
const gatewayUrl = `http://127.0.0.1:${gwPort}/mcp`;

// ---------- agent under test ----------------------------------------------------------------
const agentPort = await freePort();
const agentBase = `http://127.0.0.1:${agentPort}`;
const baseEnv = { GATEWAY_URL: gatewayUrl, OKTA_ISSUER: oktaBase, AGENT_CLIENT_ID: CLIENT_ID, AGENT_CLIENT_SECRET: CLIENT_SECRET, AGENT_REDIRECT_URI: `${agentBase}/callback`, SESSION_SECRET: "test-session-secret" };
const agentServer = await listen(createApp(loadConfig(baseEnv)), agentPort);

// ---------- tiny cookie-aware client --------------------------------------------------------
function client(base) {
  const jar = new Map();
  const cookie = () => [...jar].map(([k, v]) => `${k}=${v}`).join("; ");
  const store = (res) => { for (const c of res.headers.getSetCookie?.() ?? []) { const [kv] = c.split(";"); const i = kv.indexOf("="); jar.set(kv.slice(0, i), kv.slice(i + 1)); } };
  const request = async (url, { method = "GET", body, csrf } = {}) => {
    const res = await fetch(url.startsWith("http") ? url : base + url, {
      method, redirect: "manual",
      headers: { cookie: cookie(), ...(body ? { "content-type": "application/json" } : {}), ...(csrf ? { "x-csrf-token": csrf } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    });
    store(res);
    return res;
  };
  return { request, jar };
}
async function login(c) {
  const a = await c.request("/login");
  const auth = await c.request(a.headers.get("location"));
  return c.request(auth.headers.get("location"));
}
const json = async (res) => res.json().catch(() => ({}));

// ---------- tests ---------------------------------------------------------------------------
const a = client(agentBase);
check("GET /health", (await json(await a.request("/health"))).status === "ok");
check("/chat without login redirects to /login", (await a.request("/chat")).headers.get("location") === "/login");
check("/api/tools without login -> 401", (await a.request("/api/tools")).status === 401);

const cb = await login(a);
check("login flow ends at /chat", cb.status === 302 && cb.headers.get("location") === "/chat", `${cb.status} ${cb.headers.get("location")}`);
const me = await json(await a.request("/api/me"));
check("/api/me shows signed-in user", me.authenticated === true && me.user?.name === "Alice Test" && me.brain === "rules", JSON.stringify(me));
const csrf = me.csrf;

check("POST without CSRF token -> 403", (await a.request("/api/chat", { method: "POST", body: { message: "standings" } })).status === 403);

const tools = (await json(await a.request("/api/tools"))).tools ?? [];
const names = tools.map((t) => t.name);
check("tool panel lists only gateway tools", names.join() === "get_standings,whoami,order_part", names.join());
check("write tool flagged from description", tools.find((t) => t.name === "order_part")?.write === true && tools.find((t) => t.name === "whoami")?.write === false);
check("gateway receives the user's Bearer token", gw.authHeaders.every((h) => h === `Bearer ${ACCESS_TOKEN}`) && gw.authHeaders.length > 0);

const chat = async (message) => json(await a.request("/api/chat", { method: "POST", csrf, body: { message } }));

const standings = await chat("standings");
check("chat 'standings' calls the gateway", standings.reply.includes("ferrari") && standings.trace?.[0]?.tool === "get_standings" && standings.trace[0].ok === true, JSON.stringify(standings));
check("tool call count recorded", gw.calls.includes("get_standings"));

const hidden = await chat("parts ferrari");
check("hidden tool reported as unavailable", /not available through the gateway/.test(hidden.reply) && !gw.calls.includes("get_parts_inventory"), hidden.reply);

const order = await chat("order ferrari ferrari-p2 2");
check("write tool asks for confirmation first", order.pendingConfirmation?.tool === "order_part" && order.pendingConfirmation.args.quantity === 2 && !gw.calls.includes("order_part"), JSON.stringify(order));
const noConfirm = await a.request("/api/tool", { method: "POST", csrf, body: { tool: "order_part", args: order.pendingConfirmation.args } });
check("/api/tool refuses write without confirm", noConfirm.status === 400 && !gw.calls.includes("order_part"));
const confirmed = await json(await a.request("/api/tool", { method: "POST", csrf, body: { tool: "order_part", args: order.pendingConfirmation.args, confirm: true } }));
check("confirmed write runs through the gateway", confirmed.ok === true && confirmed.reply.includes("ORD-TEST") && gw.calls.includes("order_part"), JSON.stringify(confirmed));

const unknownTool = await a.request("/api/tool", { method: "POST", csrf, body: { tool: "get_parts_inventory", args: { teamId: "ferrari" } } });
check("/api/tool refuses tools the gateway hides", unknownTool.status === 404);

const who = await chat("whoami");
check("whoami shows user and acting agent", who.reply.includes("alice@example.com") && who.reply.includes("formula1-agent"));
check("gibberish gets help text", (await chat("blorp")).reply.includes("Try one of these"));
check("empty message gets help text", (await chat("   ")).reply.includes("Try one of these"));

// ---------- XAA inspector traces ----------------------------------------------------------------------
const tr = await json(await a.request("/api/traces"));
const ev = tr.events ?? [];
const tokenEv = ev.find((e) => e.grant === "authorization_code");
check("traces: login token exchange captured with latency and fresh label", tokenEv?.status === 200 && typeof tokenEv.latencyMs === "number" && tokenEv.cache === "fresh", JSON.stringify(tokenEv));
check("traces: id_token decoded to claims", tokenEv?.jwts?.some((j) => j.label === "id_token" && j.claims.sub === "alice@example.com" && j.claims.aud === CLIENT_ID && j.header.alg === "RS256"), JSON.stringify(tokenEv?.jwts));
const traceDump = JSON.stringify(ev);
check("traces: secrets, codes and raw tokens never stored", !/agent-client-secret|code_verifier":"[^<]|test-access-token/.test(traceDump) && !traceDump.includes(Buffer.from(`${CLIENT_ID}:${CLIENT_SECRET}`).toString("base64")), traceDump.slice(0, 400));
check("traces: grant type stays visible", tokenEv?.request?.body.includes("authorization_code"));
check("traces: gateway MCP calls labelled and marked as token reuse", ev.some((e) => e.hop === "mcp-gateway" && e.label.startsWith("tools/call get_standings") && e.cache === "hit"));
check("traces: gateway-side exchange hops shown as synthetic", ev.some((e) => e.grant === "token-exchange" && e.synthetic) && ev.some((e) => e.grant === "jwt-bearer" && e.synthetic));
check("chat response carries traces", Array.isArray(standings.traces) && standings.traces.some((e) => e.hop === "mcp-gateway"), JSON.stringify(standings.traces?.length));
check("traces: gateway still got the unchanged Bearer token", gw.authHeaders.every((h) => h === `Bearer ${ACCESS_TOKEN}`));

// consent link handling
const consentRes = await a.request("/api/chat", { method: "POST", csrf, body: { message: "whoami" } });
check("chat endpoint returns JSON", (consentRes.headers.get("content-type") ?? "").includes("json"));

// clear token cache
check("clear cache needs CSRF", (await a.request("/api/tokens/clear", { method: "POST", body: {} })).status === 403);
const cleared = await json(await a.request("/api/tokens/clear", { method: "POST", csrf, body: {} }));
check("clear cache drops token and asks for login", cleared.ok === true && cleared.relogin === "/login" && (await a.request("/api/tools")).status === 401);
await login(a);
const me2 = await json(await a.request("/api/me"));
check("fresh login after clear runs a new code exchange and keeps the trace", me2.authenticated === true && (await json(await a.request("/api/traces"))).events.filter((e) => e.grant === "authorization_code").length === 2);
const csrfA = me2.csrf;
const forced = await json(await a.request("/api/chat", { method: "POST", csrf: csrfA, body: { message: "standings", forceFresh: true } }));
check("chat forceFresh clears token instead of calling the gateway", forced.relogin === true && (await a.request("/api/tools")).status === 401);
await login(a);

// ---------- Okta System Log (optional second sign-in) ----------------------------------------------
const meL0 = await json(await a.request("/api/me"));
check("system log: offered but not connected", meL0.systemLog?.available === true && meL0.systemLog?.connected === false, JSON.stringify(meL0.systemLog));
check("system log: reading before connecting -> 409", (await a.request("/api/system-log")).status === 409);
check("system log: needs gateway login first", (await client(agentBase).request("/logs/login")).status === 401);
const lg1 = await a.request("/logs/login");
const lgAuthUrl = new URL(lg1.headers.get("location"));
check("system log: asks the org for okta.logs.read", lgAuthUrl.origin === oktaBase && lgAuthUrl.searchParams.get("scope") === "openid okta.logs.read" && lgAuthUrl.searchParams.get("code_challenge_method") === "S256", lgAuthUrl.toString());
const lg2 = await a.request(lgAuthUrl.toString());
const lg3 = await a.request(lg2.headers.get("location"));
check("system log: sign-in returns to /chat", lg3.status === 302 && lg3.headers.get("location") === "/chat", `${lg3.status} ${lg3.headers.get("location")}`);
const meL1 = await json(await a.request("/api/me"));
check("system log: connected and gateway session untouched", meL1.systemLog?.connected === true && meL1.authenticated === true && !JSON.stringify(meL1).includes(LOGS_TOKEN));
const slog = await json(await a.request("/api/system-log"));
check("system log: only events about this user are kept", slog.matched === 1 && slog.added === 1, JSON.stringify({ m: slog.matched, a: slog.added }));
const slEv = slog.events.find((e) => e.hop === "okta-log");
check("system log: shown as an okta-log trace event", slEv?.grant === "app.oauth2.as.token.grant.id_jag" && slEv.label === "ID-JAG issued" && slEv.note.includes("2026-12-13T10:00:00") && slEv.note.includes("SUCCESS"), JSON.stringify(slEv));
check("system log: debugData is shown as a claims table", slEv?.jwts?.[0]?.claims?.grantType?.includes("token-exchange"));
const slDump = JSON.stringify(await json(await a.request("/api/traces")));
check("system log: secrets and the log token never reach the browser", !slDump.includes(LOGS_TOKEN) && !slDump.includes("RAW-LOG-TOKEN") && !JSON.stringify(slog).includes(LOGS_TOKEN), slDump.slice(0, 300));
const slog2 = await json(await a.request("/api/system-log"));
check("system log: refresh does not repeat events", slog2.added === 0 && slog2.matched === 1 && !slog2.events.some((e) => e.hop === "okta-log"));
logsFake.status = 403;
const slForbid = await a.request("/api/system-log");
check("system log: missing admin role gives a clear 403", slForbid.status === 403 && /admin role/.test((await json(slForbid)).message ?? ""));
logsFake.status = 200;

const { stageOf } = await import("../dist/systemLog.js");
check("system log stages: sign-in and policy events go to Okta IdP", stageOf({ eventType: "user.session.context.change" }) === "idp" && stageOf({ eventType: "policy.evaluate_sign_on" }) === "idp");
check("system log stages: exchange events go to ID-JAG", stageOf({ eventType: "app.oauth2.as.token.grant.id_jag" }) === "idjag" && stageOf({ eventType: "app.oauth2.as.token.grant", debugContext: { debugData: { grantType: "urn:ietf:params:oauth:grant-type:token-exchange" } } }) === "idjag");
check("system log stages: unrelated events have no stage", stageOf({ eventType: "group.user_membership.add" }) === undefined);
check("system log: event stage is passed to the browser", slEv?.stage === "idjag", JSON.stringify(slEv?.stage));

// login hardening
const b = client(agentBase);
const start = await b.request("/login");
const authRes = await b.request(start.headers.get("location"));
const back = new URL(authRes.headers.get("location"));
back.searchParams.set("state", "tampered");
const badState = await b.request(back.toString());
check("callback with wrong state is rejected", badState.status === 400, String(badState.status));
const noLogin = await b.request("/api/tools");
check("failed login leaves no session", noLogin.status === 401);

// gateway rejects the token -> user must sign in again
gw.rejectToken = true;
check("gateway 401 sends user back to login", (await a.request("/api/tools")).status === 401);
gw.rejectToken = false;
const reuse = await a.request("/api/tools");
check("token dropped after gateway rejection", reuse.status === 401);

// logout
const c = client(agentBase);
await login(c);
const meC = await json(await c.request("/api/me"));
check("logout needs CSRF", (await c.request("/logout", { method: "POST", body: {} })).status === 403);
check("logout succeeds", (await c.request("/logout", { method: "POST", csrf: meC.csrf, body: {} })).status === 200);
check("after logout API is closed", (await c.request("/api/tools")).status === 401);

// ---------- dev mode (no Okta) ----------------------------------------------------------------
gw.requireToken = false;
gw.authHeaders.length = 0;
const devPort = await freePort();
const devServer = await listen(createApp(loadConfig({ GATEWAY_URL: gatewayUrl, DEV_NO_AUTH: "true" })), devPort);
const d = client(`http://127.0.0.1:${devPort}`);
const devMe = await json(await d.request("/api/me"));
check("system log: not offered in dev mode (no Okta)", devMe.systemLog?.available === false);
check("dev mode skips login", devMe.authenticated === true && devMe.devMode === true);
const devChat = await json(await d.request("/api/chat", { method: "POST", csrf: devMe.csrf, body: { message: "standings" } }));
check("dev mode calls gateway without a token", devChat.reply?.includes("ferrari") && gw.authHeaders.every((h) => h === null), JSON.stringify(gw.authHeaders));
let devGuard = "";
try { loadConfig({ GATEWAY_URL: gatewayUrl, DEV_NO_AUTH: "true", RENDER: "true" }); } catch (e) { devGuard = e.message; }
check("DEV_NO_AUTH refused on Render", /not allowed/.test(devGuard), devGuard);
let prodGuard = "";
try { loadConfig({ ...baseEnv, NODE_ENV: "production", SESSION_SECRET: "" }); } catch (e) { prodGuard = e.message; }
check("production requires SESSION_SECRET", /SESSION_SECRET/.test(prodGuard), prodGuard);
let missing = "";
try { loadConfig({}); } catch (e) { missing = e.message; }
check("missing config is reported by name", /GATEWAY_URL/.test(missing) && /AGENT_CLIENT_SECRET/.test(missing), missing);

// ---------- model brain falls back to rules when the model is unreachable ------------------------
const llmPort = await freePort();
const llmServer = await listen(createApp(loadConfig({ GATEWAY_URL: gatewayUrl, DEV_NO_AUTH: "true", ANTHROPIC_API_KEY: "test-key", ANTHROPIC_BASE_URL: "http://127.0.0.1:1" })), llmPort);
const l = client(`http://127.0.0.1:${llmPort}`);
const lMe = await json(await l.request("/api/me"));
const lChat = await json(await l.request("/api/chat", { method: "POST", csrf: lMe.csrf, body: { message: "standings" } }));
check("llm brain selected when key set", lMe.brain === "llm");
check("llm failure falls back to rules planner", lChat.reply?.includes("ferrari") && lChat.trace?.[0]?.tool === "get_standings", JSON.stringify(lChat));

// ---------- gateway lists tools with a "<server>_" prefix ---------------------------------------------
const pfxApp = express();
pfxApp.use(express.json());
pfxApp.post("/mcp", async (req, res) => {
  const server = new McpServer({ name: "fake-prefixed-gateway", version: "1.0.0" });
  const text = (t) => ({ content: [{ type: "text", text: t }] });
  server.registerTool("formula1-mcp_get_standings", { description: "Standings." }, async () => text(JSON.stringify({ teams: [{ teamId: "ferrari", points: 70 }] })));
  server.registerTool("formula1-mcp_whoami", { description: "Who am I." }, async () => text(JSON.stringify({ sub: "alice@example.com" })));
  const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: undefined, enableJsonResponse: true });
  res.on("close", () => { void transport.close(); void server.close(); });
  await server.connect(transport);
  await transport.handleRequest(req, res, req.body);
});
const pfxGwPort = await freePort();
const pfxGwServer = await listen(pfxApp, pfxGwPort);
const pfxAgentPort = await freePort();
const pfxAgentServer = await listen(createApp(loadConfig({ GATEWAY_URL: `http://127.0.0.1:${pfxGwPort}/mcp`, DEV_NO_AUTH: "true" })), pfxAgentPort);
const px = client(`http://127.0.0.1:${pfxAgentPort}`);
const pxMe = await json(await px.request("/api/me"));
const pxChat = async (message) => json(await px.request("/api/chat", { method: "POST", csrf: pxMe.csrf, body: { message } }));
const pxStandings = await pxChat("standings");
check("prefixed gateway: bare tool name resolves", pxStandings.reply?.includes("ferrari") && pxStandings.trace?.[0]?.tool === "formula1-mcp_get_standings", JSON.stringify(pxStandings));
check("prefixed gateway: whoami resolves", (await pxChat("whoami")).reply?.includes("alice@example.com"));
check("prefixed gateway: tool panel can call the full name", (await json(await px.request("/api/tool", { method: "POST", csrf: pxMe.csrf, body: { tool: "formula1-mcp_whoami", args: {} } }))).ok === true);
check("prefixed gateway: unknown tool still refused", (await px.request("/api/tool", { method: "POST", csrf: pxMe.csrf, body: { tool: "nope", args: {} } })).status === 404);

// ---------- identity shown in the UI (decoded from the token the agent holds) -------------------------
const idTok = new UnsecuredJWT({ sub: "alice@example.com", uid: "00uTEST", cid: "wlpAGENT", scp: ["openid", "offline_access"], exp: 1999999999 }).encode();
const idOk = identityOf(idTok, "wlpAGENT");
check("identity: user and agent come from the token", idOk?.user === "alice@example.com" && idOk?.agent === "wlpAGENT" && idOk?.userId === "00uTEST");
check("identity: scopes and expiry are read", idOk?.scopes.join() === "openid,offline_access" && idOk?.expiresAt === 1999999999);
check("identity: matches the registered client", idOk?.agentMatchesConfigured === true && identityOf(idTok, "wlpOTHER")?.agentMatchesConfigured === false);
check("identity: opaque or missing token gives null", identityOf("not-a-jwt", "x") === null && identityOf(undefined, "x") === null);
const gv = gatewayViewOf(idOk, "Demo Agent");
check("whoami view names the agent and the user", gv?.includes("Demo Agent (wlpAGENT)") && gv?.includes("alice@example.com"));
check("whoami view is empty without a token identity", gatewayViewOf(null, "Demo Agent") === null);
check("identity: never contains the token", !JSON.stringify(idOk).includes(idTok));
check("config: agent display name defaults and can be set", loadConfig(baseEnv).agentName === "Formula 1 Agent" && loadConfig({ ...baseEnv, AGENT_NAME: "Demo Agent" }).agentName === "Demo Agent");
check("identity: /api/me has identity key and no token", "identity" in (await json(await a.request("/api/me"))) && !JSON.stringify(await json(await a.request("/api/me"))).includes(ACCESS_TOKEN));

// ---------- DEBUG_HTTP redaction ----------------------------------------------------------------------
const dbgJwt = new UnsecuredJWT({ sub: "alice@example.com", cid: "wlpAGENT" }).encode();
const dbgForm = redactBody(`grant_type=authorization_code&code=SECRETCODE123&code_verifier=VERIFIER456&client_secret=TOPSECRET789&redirect_uri=http%3A%2F%2Flocalhost%3A3000%2Fcallback`);
check("debug: form secrets and codes are redacted", !/SECRETCODE123|VERIFIER456|TOPSECRET789/.test(dbgForm) && dbgForm.includes("authorization_code"), dbgForm);
const dbgJson = redactBody(JSON.stringify({ access_token: dbgJwt, refresh_token: "REFRESH-SECRET", token_type: "Bearer" }));
check("debug: tokens print as claims, never raw", !dbgJson.includes(dbgJwt) && !dbgJson.includes("REFRESH-SECRET") && dbgJson.includes("wlpAGENT"), dbgJson);
const dbgHdr = JSON.stringify(redactHeaders(new Headers({ authorization: `Bearer ${dbgJwt}`, cookie: "sid=abc", accept: "application/json" })));
check("debug: auth header shows claims only, cookies hidden", !dbgHdr.includes(dbgJwt) && dbgHdr.includes("alice@example.com") && !dbgHdr.includes("sid=abc") && dbgHdr.includes("application/json"), dbgHdr);
check("debug: basic auth is redacted", JSON.stringify(redactHeaders(new Headers({ authorization: "Basic dXNlcjpzZWNyZXQ=" }))).includes("Basic <redacted>"));
check("debug: SSE data lines are parsed", redactBody('event: message\ndata: {"result":{"ok":true}}\n').includes('"ok": true'));
check("debug: redact leaves plain values alone", redact({ a: 1, b: "x" }).b === "x");

// ---------- rules planner ---------------------------------------------------------------------
const rules = new RulesBrain();
const plan = async (m) => JSON.stringify(await rules.plan(m, []));
const expectPlan = async (m, tool, args) => {
  const p = JSON.parse(await plan(m));
  check(`rules: "${m}"`, p.kind === "call" && p.tool === tool && JSON.stringify(p.args) === JSON.stringify(args), JSON.stringify(p));
};
await expectPlan("results r3", "get_race_results", { raceId: "r3" });
await expectPlan("who leads the championship", "get_standings", {});
await expectPlan("laps r1 fer-1", "get_lap_times", { raceId: "r1", driverId: "fer-1" });
await expectPlan("drivers mclaren", "list_drivers", { teamId: "mclaren" });
await expectPlan("driver fer-1", "get_driver_stats", { driverId: "fer-1" });
await expectPlan("team ferrari", "get_team", { teamId: "ferrari" });
await expectPlan("parts McLaren", "get_parts_inventory", { teamId: "mclaren" });
await expectPlan("order ferrari ferrari-p2 2", "order_part", { teamId: "ferrari", partId: "ferrari-p2", quantity: 2 });
await expectPlan("order mclaren-p3", "order_part", { teamId: "mclaren", partId: "mclaren-p3", quantity: 1 });
await expectPlan("strategy mclaren r2 2 stops soft medium hard", "update_race_strategy", { teamId: "mclaren", raceId: "r2", plannedStops: 2, tires: ["soft", "medium", "hard"] });
await expectPlan("who am i", "whoami", {});
check("rules: missing argument asks a question", JSON.parse(await plan("parts")).kind === "text");

console.log(`\n${n - failed}/${n} checks passed`);
for (const s of [agentServer, devServer, llmServer, pfxAgentServer, pfxGwServer, gwServer, oktaServer]) s.close();
process.exit(failed ? 1 : 0);
