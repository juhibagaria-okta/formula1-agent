import { createApp } from "./app.js";
import { loadConfig } from "./config.js";
import { installHttpDebug } from "./debug-http.js";

const cfg = loadConfig();
if (cfg.devNoAuth) {
  console.warn("WARNING: DEV_NO_AUTH=true. Okta login is OFF and no token is sent. Local development only.");
}
if (process.env.DEBUG_HTTP === "true") {
  if (process.env.NODE_ENV === "production" || process.env.RENDER) {
    console.warn("DEBUG_HTTP is ignored in production or on Render.");
  } else {
    installHttpDebug();
    console.warn("DEBUG_HTTP=true: printing every outbound HTTP call (tokens shown as decoded claims, secrets redacted). Local development only.");
  }
}
console.log(`brain: ${cfg.anthropicApiKey ? `llm (${cfg.llmModel})` : "rules (no model key set)"}`);

createApp(cfg).listen(cfg.port, () => {
  console.log(`formula1-agent listening on :${cfg.port}`);
});
