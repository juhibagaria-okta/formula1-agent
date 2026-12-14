import { createHash, randomBytes } from "node:crypto";
import { createRemoteJWKSet, decodeJwt, jwtVerify } from "jose";
import type { Config } from "./config.js";
import { tracedFetch } from "./tracedFetch.js";

interface OidcMetadata {
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  issuer: string;
}

export interface LoginState {
  state: string;
  verifier: string;
  nonce: string;
}

export interface LoginResult {
  accessToken: string;
  /** Epoch seconds. */
  expiresAt: number;
  user: { sub?: string; name?: string; email?: string };
}

const b64url = (buf: Buffer) => buf.toString("base64url");

/**
 * Authorization code flow with PKCE against the gateway's custom authorization server.
 * The agent is a confidential client: it authenticates with its client ID and secret.
 */
export function createAuth(cfg: Config) {
  let metadata: Promise<OidcMetadata> | undefined;
  let jwks: ReturnType<typeof createRemoteJWKSet> | undefined;

  function discover(): Promise<OidcMetadata> {
    metadata ??= (async () => {
      const res = await tracedFetch(`${cfg.issuer}/.well-known/openid-configuration`, undefined, {
        hop: "okta-idp",
        grant: "oidc-discovery",
        label: "OIDC discovery",
      });
      if (!res.ok) throw new Error(`OIDC discovery failed (${res.status})`);
      return (await res.json()) as OidcMetadata;
    })().catch((err) => {
      metadata = undefined; // allow retry
      throw err;
    });
    return metadata;
  }

  async function startLogin(): Promise<{ url: string; login: LoginState }> {
    const meta = await discover();
    const login: LoginState = {
      state: b64url(randomBytes(24)),
      verifier: b64url(randomBytes(48)),
      nonce: b64url(randomBytes(24)),
    };
    const challenge = b64url(createHash("sha256").update(login.verifier).digest());
    const url = new URL(meta.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: cfg.clientId,
      redirect_uri: cfg.redirectUri,
      scope: cfg.scopes,
      state: login.state,
      nonce: login.nonce,
      code_challenge: challenge,
      code_challenge_method: "S256",
    }).toString();
    return { url: url.toString(), login };
  }

  async function finishLogin(
    params: { code?: string; state?: string; error?: string; error_description?: string },
    login: LoginState | undefined,
  ): Promise<LoginResult> {
    if (params.error) throw new Error(`Login failed: ${params.error}${params.error_description ? ` (${params.error_description})` : ""}`);
    if (!login || !params.state || params.state !== login.state) throw new Error("Login failed: state mismatch.");
    if (!params.code) throw new Error("Login failed: no authorization code.");

    const meta = await discover();
    const basic = Buffer.from(`${encodeURIComponent(cfg.clientId)}:${encodeURIComponent(cfg.clientSecret)}`).toString("base64");
    const res = await tracedFetch(
      meta.token_endpoint,
      {
        method: "POST",
        headers: {
          "content-type": "application/x-www-form-urlencoded",
          accept: "application/json",
          authorization: `Basic ${basic}`,
        },
        body: new URLSearchParams({
          grant_type: "authorization_code",
          code: params.code,
          redirect_uri: cfg.redirectUri,
          code_verifier: login.verifier,
        }),
      },
      {
        hop: "okta-idp",
        grant: "authorization_code",
        label: "User login: code + PKCE for gateway-scoped access token and id_token",
        cache: "fresh",
        note: "Fresh token minted. This access token is what the agent sends to the gateway.",
      },
    );
    const body = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    if (!res.ok || typeof body.access_token !== "string") {
      // Never echo the response body: it can contain sensitive fields.
      throw new Error(`Token request failed (${res.status}${typeof body.error === "string" ? `: ${body.error}` : ""}).`);
    }

    let user: LoginResult["user"] = {};
    if (typeof body.id_token === "string") {
      jwks ??= createRemoteJWKSet(new URL(meta.jwks_uri));
      const { payload } = await jwtVerify(body.id_token, jwks, { issuer: meta.issuer, audience: cfg.clientId });
      if (payload.nonce !== login.nonce) throw new Error("Login failed: nonce mismatch.");
      user = { sub: payload.sub, name: str(payload.name), email: str(payload.email) };
    } else {
      // No id_token (no openid scope): read display info from the access token without trusting it for access.
      try {
        const p = decodeJwt(body.access_token);
        user = { sub: p.sub, email: str(p.email) };
      } catch {
        /* opaque token */
      }
    }

    const expiresIn = typeof body.expires_in === "number" ? body.expires_in : 3600;
    return { accessToken: body.access_token, expiresAt: Math.floor(Date.now() / 1000) + expiresIn, user };
  }

  return { startLogin, finishLogin };
}

const str = (v: unknown) => (typeof v === "string" ? v : undefined);
