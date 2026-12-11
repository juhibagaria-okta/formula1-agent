import { createApp } from "./app.js";
import { loadConfig } from "./config.js";

const cfg = loadConfig();
if (cfg.devNoAuth) {
  console.warn("WARNING: DEV_NO_AUTH=true. Okta login is OFF and no token is sent. Local development only.");
}
console.log(`brain: ${cfg.anthropicApiKey ? `llm (${cfg.llmModel})` : "rules (no model key set)"}`);

createApp(cfg).listen(cfg.port, () => {
  console.log(`formula1-agent listening on :${cfg.port}`);
});
