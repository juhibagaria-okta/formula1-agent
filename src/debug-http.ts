import { decodeJwt } from "jose";

/**
 * Optional debug logging of every outbound HTTP call (Okta discovery and token endpoint, gateway MCP calls).
 * Enabled with DEBUG_HTTP=true, local development only. Tokens are never printed raw: a JWT is shown as its
 * decoded claims, and secrets, codes and opaque tokens are replaced with a length marker.
 */

const SECRET_KEYS = new Set([
  "client_secret", "code", "code_verifier", "refresh_token", "assertion", "client_assertion", "subject_token", "actor_token", "password",
]);
const TOKEN_KEYS = new Set(["access_token", "id_token", "token"]);
const MAX = 3000;

function claimsOf(value: string): unknown {
  try {
    return { jwt_claims: decodeJwt(value) };
  } catch {
    return `<opaque ${value.length} chars>`;
  }
}

/** Replaces secrets and tokens in parsed JSON or form data. Exported for tests. */
export function redact(value: unknown, key = ""): unknown {
  const k = key.toLowerCase();
  if (typeof value === "string") {
    if (SECRET_KEYS.has(k)) return `<redacted ${value.length} chars>`;
    if (TOKEN_KEYS.has(k)) return claimsOf(value);
    return value;
  }
  if (Array.isArray(value)) return value.map((v) => redact(v, key));
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.entries(value as Record<string, unknown>).map(([kk, v]) => [kk, redact(v, kk)]));
  }
  return value;
}

/** Headers with credentials removed. Exported for tests. */
export function redactHeaders(headers: Headers): Record<string, string> {
  const out: Record<string, string> = {};
  headers.forEach((v, name) => {
    const n = name.toLowerCase();
    if (n === "authorization") {
      const m = /^(Bearer|Basic)\s+(.+)$/i.exec(v);
      out[name] = !m ? "<redacted>" : m[1].toLowerCase() === "bearer" ? `Bearer ${JSON.stringify(claimsOf(m[2]))}` : "Basic <redacted>";
    } else if (n === "cookie" || n === "set-cookie") out[name] = "<redacted>";
    else out[name] = v;
  });
  return out;
}

/** Turns a request or response body into printable, redacted text. Exported for tests. */
export function redactBody(text: string): string {
  if (!text) return "";
  let shown: unknown = text;
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
    try {
      shown = redact(JSON.parse(trimmed));
    } catch {
      /* keep raw text */
    }
  } else if (/^[\w.%~+-]+=/.test(trimmed) && !trimmed.includes("\n")) {
    const form = Object.fromEntries(new URLSearchParams(trimmed));
    shown = redact(form);
  } else if (/^(event|data):/m.test(trimmed)) {
    // MCP responses may arrive as server-sent events: print the JSON in each data line.
    shown = trimmed
      .split("\n")
      .filter((l) => l.startsWith("data:"))
      .map((l) => {
        try {
          return redact(JSON.parse(l.slice(5).trim()));
        } catch {
          return l.slice(5).trim();
        }
      });
  }
  const printed = typeof shown === "string" ? shown : JSON.stringify(shown, null, 2);
  return printed.length > MAX ? `${printed.slice(0, MAX)}\n... (${printed.length - MAX} more chars)` : printed;
}

let installed = false;

export function installHttpDebug(): void {
  if (installed) return;
  installed = true;
  const real = globalThis.fetch.bind(globalThis);
  let counter = 0;

  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const id = ++counter;
    const started = Date.now();
    const req = new Request(input as RequestInfo, init);
    let body = "";
    try {
      body = req.method === "GET" || req.method === "HEAD" ? "" : await req.clone().text();
    } catch {
      /* body not readable */
    }
    console.log(`\n[http #${id} →] ${req.method} ${req.url}`);
    console.log(`  headers: ${JSON.stringify(redactHeaders(req.headers))}`);
    if (body) console.log(`  body: ${redactBody(body)}`);

    const res = await real(req);
    console.log(`[http #${id} ←] ${res.status} ${res.statusText} (${Date.now() - started} ms)`);
    // Read a copy of the response in the background so long-lived streams do not block the caller.
    void res
      .clone()
      .text()
      .then((t) => {
        if (t) console.log(`[http #${id} ← body] ${redactBody(t)}`);
      })
      .catch(() => undefined);
    return res;
  }) as typeof fetch;
}
