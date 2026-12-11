import { decodeJwt } from "jose";

/** What the gateway can see about the caller, read from the access token this agent holds. */
export interface CallerIdentity {
  /** The user the agent acts for (token `sub`). */
  user: string | null;
  /** Okta user id (token `uid`). */
  userId: string | null;
  /** The agent's client id (token `cid`). */
  agent: string | null;
  /** True when the token's client id is this app's registered client id. */
  agentMatchesConfigured: boolean;
  scopes: string[];
  /** Seconds since epoch. */
  expiresAt: number | null;
}

/**
 * Reads the user and agent identity out of the gateway-scoped access token for display in the UI.
 * The token came straight from Okta's token endpoint, so it is not re-verified here, and it is never
 * returned to the browser. Returns null when the token is missing or not a JWT.
 */
export function identityOf(token: string | undefined, configuredClientId: string): CallerIdentity | null {
  if (!token) return null;
  try {
    const p = decodeJwt(token);
    const scp = Array.isArray(p.scp) ? p.scp.map(String) : typeof p.scp === "string" ? p.scp.split(" ").filter(Boolean) : [];
    const agent = typeof p.cid === "string" ? p.cid : null;
    return {
      user: typeof p.sub === "string" ? p.sub : null,
      userId: typeof p.uid === "string" ? p.uid : null,
      agent,
      agentMatchesConfigured: agent !== null && agent === configuredClientId,
      scopes: scp,
      expiresAt: typeof p.exp === "number" ? p.exp : null,
    };
  } catch {
    return null;
  }
}
