import { extractJwts, record, track, type Hop, type TraceEvent } from "./debugLog.js";
import { redactBody, redactHeaders } from "./debug-http.js";

export interface TraceMeta {
  hop: Hop;
  grant: string;
  label?: string;
  cache?: TraceEvent["cache"];
  note?: string;
}

/** A readable name for an MCP JSON-RPC request body (initialize, tools/list, tools/call get_standings). */
function jsonRpcLabel(body: string): string | undefined {
  try {
    const m = JSON.parse(body) as { method?: string; params?: { name?: string } } | Array<{ method?: string }>;
    const one = Array.isArray(m) ? m[0] : m;
    if (!one?.method) return undefined;
    const name = !Array.isArray(m) && m.params?.name ? ` ${m.params.name}` : "";
    return `${one.method}${name}`;
  } catch {
    return undefined;
  }
}

/**
 * Drop-in `fetch` that records the call for the XAA inspector. The real request is sent exactly as given
 * (same url, headers and body); logging works on a separate copy.
 */
export async function tracedFetch(input: RequestInfo | URL, init: RequestInit | undefined, meta: TraceMeta): Promise<Response> {
  const started = Date.now();
  let copy: Request | undefined;
  let reqBody = "";
  try {
    copy = new Request(input as RequestInfo, init);
    reqBody = copy.method === "GET" || copy.method === "HEAD" ? "" : await copy.clone().text();
  } catch {
    /* body not readable: still send the real request */
  }
  const method = copy?.method ?? init?.method ?? "GET";
  const url = copy?.url ?? String(input);
  const reqHeaders = copy?.headers ?? new Headers(init?.headers);
  const base = {
    hop: meta.hop,
    grant: meta.grant,
    label: meta.label ?? jsonRpcLabel(reqBody) ?? meta.grant,
    cache: meta.cache ?? "n/a",
    note: meta.note,
    method,
    url,
  } as const;
  const reqJwts = extractJwts(reqHeaders, reqBody, "request");
  const request = { headers: redactHeaders(reqHeaders), body: redactBody(reqBody) };

  let res: Response;
  try {
    res = await fetch(input as RequestInfo, init);
  } catch (err) {
    record({ ...base, status: 0, latencyMs: Date.now() - started, note: `${meta.note ? `${meta.note} ` : ""}Request failed: ${err instanceof Error ? err.message : "network error"}`, request, jwts: reqJwts });
    throw err;
  }

  const ev = record({
    ...base,
    status: res.status,
    latencyMs: Date.now() - started,
    request,
    response: { headers: redactHeaders(res.headers), body: "" },
    jwts: reqJwts,
  });
  const streaming = (res.headers.get("content-type") ?? "").includes("text/event-stream") && method === "GET";
  if (ev && !streaming) {
    // Read a copy in the background so the caller is never delayed; handlers wait briefly via settle().
    track(
      res
        .clone()
        .text()
        .then((text) => {
          ev.response = { headers: ev.response?.headers ?? {}, body: redactBody(text) };
          ev.jwts.push(...extractJwts(res.headers, text, "response"));
        }),
    );
  }
  return res;
}

export const makeTracedFetch =
  (meta: TraceMeta) =>
  (input: RequestInfo | URL, init?: RequestInit): Promise<Response> =>
    tracedFetch(input, init, meta);
