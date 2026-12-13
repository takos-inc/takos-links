/**
 * Pure WebCrypto authentication for Takoform Edge v1 apps:
 * - Takosumi Accounts OIDC PKCE (authorization code + S256 + JWKS RS256/ES256 verification)
 * - Takosumi Interface OAuth opaque `taksrv_*` token verification via `/oauth/userinfo`
 *   (validating token_use, aud, scope === "mcp.invoke", workspace_id, capsule_id, interface evidence)
 * - Optional APP_ACCESS_TOKEN passphrase/bearer gate
 * - Optional ALLOW_UNAUTHENTICATED_ACCESS (only when OIDC & APP_ACCESS_TOKEN are unset)
 * - MCP Bearer auth via constant-time MCP_AUTH_TOKEN, Takosumi Interface OAuth, or OIDC JWKS Bearer JWT
 * - RFC 9728 OAuth Protected Resource Metadata (/.well-known/oauth-protected-resource)
 */

import {
  applySecurityHeaders,
  base64UrlDecode,
  buildSetCookie,
  getCanonicalOrigin,
  jsonResponse,
  parseCookies,
  randomToken,
  readBoundedBytes,
  readBoundedJson,
  sha256Base64Url,
  sha256Hex,
  signCookiePayload,
  timingSafeEqual,
  verifyCookiePayload,
  verifySameOriginCsrf,
} from "./security";

export interface AuthEnv {
  APP_URL?: string;
  APP_WORKSPACE_ID?: string;
  APP_CAPSULE_ID?: string;
  OIDC_ISSUER_URL?: string;
  OIDC_CLIENT_ID?: string;
  OIDC_CLIENT_SECRET?: string;
  OIDC_REDIRECT_URI?: string;
  OIDC_OWNER_SUB?: string;
  APP_SESSION_SECRET?: string;
  APP_ACCESS_TOKEN?: string;
  MCP_AUTH_TOKEN?: string;
  ALLOW_UNAUTHENTICATED_ACCESS?: string;
  MCP_ALLOW_UNAUTHENTICATED?: string;
  __OIDC_FETCH__?: typeof fetch;
}

export type AuthMode = "oidc" | "token" | "open" | "locked";

export interface AuthUser {
  sub: string;
  name?: string;
  email?: string;
  method: "oidc" | "token" | "open";
}

export interface AuthCheckResult {
  authenticated: boolean;
  authMode: AuthMode;
  user?: AuthUser;
  viaCookie?: boolean;
}

interface SessionCookiePayload extends Record<string, unknown> {
  kind: "session";
  sub: string;
  name?: string;
  email?: string;
  method: "oidc" | "token";
  exp: number;
}

interface OidcTxCookiePayload extends Record<string, unknown> {
  kind: "oidc_tx";
  state: string;
  nonce: string;
  code_verifier: string;
  redirect_uri: string;
  exp: number;
}

interface OidcDiscoveryDoc {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  jwks_uri: string;
  token_endpoint_auth_methods_supported?: string[];
}

interface JwkKey {
  kty?: string;
  kid?: string;
  use?: string;
  alg?: string;
  crv?: string;
  n?: string;
  e?: string;
  x?: string;
  y?: string;
}

const SESSION_COOKIE_NAME = "takos_session";
const OIDC_TX_COOKIE_NAME = "takos_oidc_tx";
const SESSION_TTL_SECONDS = 86_400;
const OIDC_TX_TTL_SECONDS = 600;
const INTERFACE_TOKEN_PREFIX = "taksrv_";
const MAX_INTERFACE_BEARER_LENGTH = 8_192;
const MAX_USERINFO_BYTES = 64 * 1024;
const MAX_EVIDENCE_ID_LENGTH = 512;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function getAuthMode(env: AuthEnv): AuthMode {
  const issuer = env.OIDC_ISSUER_URL?.trim() ?? "";
  const clientId = env.OIDC_CLIENT_ID?.trim() ?? "";
  if (issuer && clientId) return "oidc";
  if (env.APP_ACCESS_TOKEN?.trim()) return "token";
  if (env.ALLOW_UNAUTHENTICATED_ACCESS === "1") return "open";
  return "locked";
}

async function resolveSessionSecret(env: AuthEnv): Promise<string | null> {
  const configured = env.APP_SESSION_SECRET?.trim();
  if (configured && configured.length >= 16) return configured;
  const accessToken = env.APP_ACCESS_TOKEN?.trim();
  if (accessToken) {
    return sha256Hex(`takos-edge-session-v1:${accessToken}`);
  }
  return null;
}

function isAllowedRemoteHttpsUrl(raw: string, allowTestHttp: boolean): boolean {
  try {
    const parsed = new URL(raw);
    if (parsed.username !== "" || parsed.password !== "") return false;
    if (parsed.protocol === "https:") return true;
    if (
      allowTestHttp &&
      parsed.protocol === "http:" &&
      (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1")
    ) {
      return true;
    }
    return false;
  } catch {
    return false;
  }
}

function boundedId(value: unknown): value is string {
  return (
    typeof value === "string" &&
    value.length > 0 &&
    value.length <= MAX_EVIDENCE_ID_LENGTH &&
    value === value.trim() &&
    !/\s/u.test(value)
  );
}

async function fetchOidcDiscovery(env: AuthEnv): Promise<OidcDiscoveryDoc> {
  const configuredIssuer = (env.OIDC_ISSUER_URL ?? "").trim().replace(/\/+$/u, "");
  const allowTestHttp = Boolean(env.__OIDC_FETCH__);
  if (!isAllowedRemoteHttpsUrl(configuredIssuer, allowTestHttp)) {
    throw new Error("OIDC_ISSUER_URL must be an https:// origin");
  }
  const fetchFn = env.__OIDC_FETCH__ ?? fetch;
  const res = await fetchFn(`${configuredIssuer}/.well-known/openid-configuration`, {
    headers: { Accept: "application/json" },
    redirect: "manual",
  });
  if (res.status !== 200) {
    throw new Error(`OIDC discovery failed with HTTP ${res.status}`);
  }
  const bounded = await readBoundedBytes(res, MAX_USERINFO_BYTES);
  if (!bounded.ok) throw new Error("OIDC discovery document too large");
  const doc = JSON.parse(textDecoder.decode(bounded.bytes)) as Partial<OidcDiscoveryDoc>;

  // OIDC Discovery §4.3: returned issuer MUST exactly match configured issuer
  if (typeof doc.issuer !== "string" || doc.issuer !== configuredIssuer) {
    throw new Error("OIDC discovery issuer mismatch");
  }
  if (
    typeof doc.authorization_endpoint !== "string" ||
    typeof doc.token_endpoint !== "string" ||
    typeof doc.jwks_uri !== "string"
  ) {
    throw new Error("OIDC discovery document missing required endpoints");
  }
  if (
    !isAllowedRemoteHttpsUrl(doc.authorization_endpoint, allowTestHttp) ||
    !isAllowedRemoteHttpsUrl(doc.token_endpoint, allowTestHttp) ||
    !isAllowedRemoteHttpsUrl(doc.jwks_uri, allowTestHttp)
  ) {
    throw new Error("OIDC endpoints must use https://");
  }
  return {
    issuer: doc.issuer,
    authorization_endpoint: doc.authorization_endpoint,
    token_endpoint: doc.token_endpoint,
    jwks_uri: doc.jwks_uri,
    token_endpoint_auth_methods_supported: Array.isArray(doc.token_endpoint_auth_methods_supported)
      ? doc.token_endpoint_auth_methods_supported.filter((x): x is string => typeof x === "string")
      : undefined,
  };
}

function parseJwtParts(token: string): {
  header: Record<string, unknown>;
  payload: Record<string, unknown>;
  signingInput: string;
  signature: Uint8Array;
} | null {
  const parts = token.split(".");
  if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;
  try {
    const header = JSON.parse(textDecoder.decode(base64UrlDecode(parts[0]))) as Record<
      string,
      unknown
    >;
    const payload = JSON.parse(textDecoder.decode(base64UrlDecode(parts[1]))) as Record<
      string,
      unknown
    >;
    const signature = base64UrlDecode(parts[2]);
    return {
      header,
      payload,
      signingInput: `${parts[0]}.${parts[1]}`,
      signature,
    };
  } catch {
    return null;
  }
}

async function verifyJwtWithJwks(options: {
  token: string;
  jwksUri: string;
  expectedIssuer: string;
  expectedAudiences: readonly string[];
  expectedNonce?: string;
  ownerSub?: string;
  fetchFn: typeof fetch;
}): Promise<Record<string, unknown> | null> {
  const parsed = parseJwtParts(options.token);
  if (!parsed) return null;

  const alg = parsed.header.alg;
  if (alg !== "RS256" && alg !== "ES256") return null;

  const jwksRes = await options.fetchFn(options.jwksUri, {
    headers: { Accept: "application/json" },
    redirect: "manual",
  });
  if (jwksRes.status !== 200) return null;
  const bounded = await readBoundedBytes(jwksRes, 256 * 1024);
  if (!bounded.ok) return null;
  const jwksDoc = JSON.parse(textDecoder.decode(bounded.bytes)) as { keys?: JwkKey[] };
  if (!Array.isArray(jwksDoc.keys) || jwksDoc.keys.length === 0) return null;

  const kid = typeof parsed.header.kid === "string" ? parsed.header.kid : undefined;
  const candidates = jwksDoc.keys.filter((k) => {
    if (k.use && k.use !== "sig") return false;
    if (kid && k.kid && k.kid !== kid) return false;
    if (alg === "RS256") return k.kty === "RSA";
    return k.kty === "EC" && k.crv === "P-256";
  });

  let signatureValid = false;
  for (const jwk of candidates) {
    try {
      const importAlg: RsaHashedImportParams | EcKeyImportParams =
        alg === "RS256"
          ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" }
          : { name: "ECDSA", namedCurve: "P-256" };
      const key = await crypto.subtle.importKey(
        "jwk",
        jwk as JsonWebKey,
        importAlg,
        false,
        ["verify"],
      );
      const verifyAlg: AlgorithmIdentifier | EcdsaParams =
        alg === "RS256" ? "RSASSA-PKCS1-v1_5" : { name: "ECDSA", hash: "SHA-256" };
      const ok = await crypto.subtle.verify(
        verifyAlg,
        key,
        parsed.signature as BufferSource,
        textEncoder.encode(parsed.signingInput),
      );
      if (ok) {
        signatureValid = true;
        break;
      }
    } catch {
      // Try next candidate JWK
    }
  }
  if (!signatureValid) return null;

  const claims = parsed.payload;
  const nowSec = Math.floor(Date.now() / 1000);
  if (typeof claims.iss !== "string" || claims.iss !== options.expectedIssuer) return null;

  if (typeof claims.exp !== "number" || !Number.isFinite(claims.exp) || nowSec >= claims.exp + 60) {
    return null;
  }
  if (typeof claims.nbf === "number" && Number.isFinite(claims.nbf) && nowSec + 60 < claims.nbf) {
    return null;
  }

  const aud = claims.aud;
  const audList = typeof aud === "string" ? [aud] : Array.isArray(aud) ? aud : [];
  if (
    options.expectedAudiences.length > 0 &&
    !audList.some((a) => typeof a === "string" && options.expectedAudiences.includes(a))
  ) {
    return null;
  }

  if (options.expectedNonce !== undefined) {
    if (
      typeof claims.nonce !== "string" ||
      !(await timingSafeEqual(claims.nonce, options.expectedNonce))
    ) {
      return null;
    }
  }

  if (typeof claims.sub !== "string" || claims.sub.trim() === "") return null;
  if (options.ownerSub && claims.sub !== options.ownerSub) return null;

  return claims;
}

/**
 * Verifies opaque Takosumi Interface OAuth tokens (`taksrv_*`) against
 * `${OIDC_ISSUER_URL}/oauth/userinfo`, matching the exact Takosumi Accounts
 * resource-server contract (`token_use === "interface_oauth"`, exact `aud`,
 * exact `scope === "mcp.invoke"`, `workspace_id`, `capsule_id`, and positive revision).
 */
export async function verifyTakosumiInterfaceOAuthToken(
  request: Request,
  token: string,
  expectedPermission: string,
  env: AuthEnv,
): Promise<boolean> {
  const issuer = env.OIDC_ISSUER_URL?.trim();
  const workspaceId = env.APP_WORKSPACE_ID?.trim();
  const capsuleId = env.APP_CAPSULE_ID?.trim();
  const allowTestHttp = Boolean(env.__OIDC_FETCH__);
  if (
    !issuer ||
    !isAllowedRemoteHttpsUrl(issuer, allowTestHttp) ||
    !boundedId(workspaceId) ||
    !boundedId(capsuleId) ||
    !token.startsWith(INTERFACE_TOKEN_PREFIX) ||
    token.length <= INTERFACE_TOKEN_PREFIX.length ||
    token.length > MAX_INTERFACE_BEARER_LENGTH ||
    token !== token.trim() ||
    /\s/u.test(token)
  ) {
    return false;
  }

  const origin = getCanonicalOrigin(request, env.APP_URL);
  const expectedAudience = `${origin}/mcp`;
  const endpoint = new URL("/oauth/userinfo", new URL(issuer).origin);

  try {
    const fetchFn = env.__OIDC_FETCH__ ?? fetch;
    const response = await fetchFn(endpoint, {
      method: "GET",
      headers: {
        accept: "application/json",
        authorization: `Bearer ${token}`,
      },
      redirect: "manual",
    });
    if (response.status !== 200) return false;
    const bounded = await readBoundedBytes(response, MAX_USERINFO_BYTES);
    if (!bounded.ok) return false;
    const claims = JSON.parse(textDecoder.decode(bounded.bytes)) as Record<string, unknown>;
    const evidence = claims.takosumi as Record<string, unknown> | undefined;
    if (!evidence || typeof evidence !== "object" || Array.isArray(evidence)) return false;

    const scopeStr = typeof claims.scope === "string" ? claims.scope : "";
    const scopes = scopeStr.split(/\s+/u).filter(Boolean);
    const ownerSub = env.OIDC_OWNER_SUB?.trim();

    if (
      claims.token_use !== "interface_oauth" ||
      !boundedId(claims.sub) ||
      (ownerSub && claims.sub !== ownerSub) ||
      claims.aud !== expectedAudience ||
      !scopes.includes(expectedPermission) ||
      evidence.workspace_id !== workspaceId ||
      evidence.capsule_id !== capsuleId ||
      !boundedId(evidence.interface_id) ||
      !boundedId(evidence.interface_binding_id) ||
      !Number.isSafeInteger(evidence.interface_resolved_revision) ||
      (evidence.interface_resolved_revision as number) <= 0
    ) {
      return false;
    }
    return true;
  } catch {
    return false;
  }
}

function extractBearerToken(request: Request): string | null {
  const authHeader = request.headers.get("Authorization");
  if (!authHeader) return null;
  const match = /^Bearer\s+(.+)$/iu.exec(authHeader.trim());
  return match && match[1] ? match[1].trim() : null;
}

export async function checkAppAuth(request: Request, env: AuthEnv): Promise<AuthCheckResult> {
  const mode = getAuthMode(env);

  if (mode === "open") {
    return {
      authenticated: true,
      authMode: "open",
      user: { sub: "local-owner", name: "Workspace Owner", method: "open" },
      viaCookie: false,
    };
  }

  if (mode === "locked") {
    return { authenticated: false, authMode: "locked" };
  }

  const accessToken = env.APP_ACCESS_TOKEN?.trim();
  const bearer = extractBearerToken(request);
  if (bearer && accessToken && (await timingSafeEqual(bearer, accessToken))) {
    return {
      authenticated: true,
      authMode: mode,
      user: { sub: "token-owner", name: "Access Token", method: "token" },
      viaCookie: false,
    };
  }

  const secret = await resolveSessionSecret(env);
  if (secret) {
    const cookies = parseCookies(request);
    const session = await verifyCookiePayload<SessionCookiePayload>(
      secret,
      cookies[SESSION_COOKIE_NAME],
      "session",
    );
    if (session) {
      if (mode === "oidc" && session.method !== "oidc") {
        return { authenticated: false, authMode: mode };
      }
      const ownerSub = env.OIDC_OWNER_SUB?.trim();
      if (mode === "oidc" && ownerSub && session.sub !== ownerSub) {
        return { authenticated: false, authMode: mode };
      }
      return {
        authenticated: true,
        authMode: mode,
        user: {
          sub: session.sub,
          name: session.name,
          email: session.email,
          method: session.method,
        },
        viaCookie: true,
      };
    }
  }

  return { authenticated: false, authMode: mode };
}

/**
 * Checks MCP endpoint (/mcp) authorization:
 * 1. Standalone constant-time MCP_AUTH_TOKEN (if configured)
 * 2. Takosumi Interface OAuth opaque token (`taksrv_*`) validated via `/oauth/userinfo`
 * 3. OIDC JWKS Bearer JWT (if issuer configured and non-opaque JWT supplied)
 * 4. Explicit MCP_ALLOW_UNAUTHENTICATED === "1" (only when MCP_AUTH_TOKEN is unset)
 */
export async function checkMcpAuth(request: Request, env: AuthEnv): Promise<boolean> {
  const bearer = extractBearerToken(request);
  const configuredToken = env.MCP_AUTH_TOKEN?.trim();

  if (configuredToken && bearer && (await timingSafeEqual(bearer, configuredToken))) {
    return true;
  }

  const issuer = env.OIDC_ISSUER_URL?.trim();
  if (bearer && issuer) {
    if (bearer.startsWith(INTERFACE_TOKEN_PREFIX)) {
      if (await verifyTakosumiInterfaceOAuthToken(request, bearer, "mcp.invoke", env)) {
        return true;
      }
    } else if (bearer.split(".").length === 3) {
      try {
        const discovery = await fetchOidcDiscovery(env);
        const origin = getCanonicalOrigin(request, env.APP_URL);
        const expectedAudiences = [
          `${origin}/mcp`,
          origin,
          ...(env.OIDC_CLIENT_ID?.trim() ? [env.OIDC_CLIENT_ID.trim()] : []),
          ...(env.APP_CAPSULE_ID?.trim() ? [env.APP_CAPSULE_ID.trim()] : []),
        ];
        const claims = await verifyJwtWithJwks({
          token: bearer,
          jwksUri: discovery.jwks_uri,
          expectedIssuer: discovery.issuer,
          expectedAudiences,
          ownerSub: env.OIDC_OWNER_SUB?.trim() || undefined,
          fetchFn: env.__OIDC_FETCH__ ?? fetch,
        });
        if (claims) return true;
      } catch {
        // Fall through to unauthorized
      }
    }
  }

  if (env.MCP_ALLOW_UNAUTHENTICATED === "1" && !configuredToken) {
    return true;
  }

  return false;
}

/**
 * Serves RFC 9728 OAuth 2.0 Protected Resource Metadata for MCP OAuth discovery.
 */
export function handleProtectedResourceMetadata(
  request: Request,
  url: URL,
  env: AuthEnv,
): Response | null {
  if (
    request.method !== "GET" ||
    (url.pathname !== "/.well-known/oauth-protected-resource" &&
      url.pathname !== "/.well-known/oauth-protected-resource/mcp")
  ) {
    return null;
  }
  const issuer = env.OIDC_ISSUER_URL?.trim().replace(/\/+$/u, "");
  if (!issuer) {
    return jsonResponse({ error: "OAuth authorization server is not configured" }, 404);
  }
  const origin = getCanonicalOrigin(request, env.APP_URL);
  return jsonResponse({
    resource: `${origin}/mcp`,
    authorization_servers: [issuer],
    scopes_supported: ["mcp.invoke"],
    bearer_methods_supported: ["header"],
  });
}

export async function handleAuthRoute(
  request: Request,
  url: URL,
  env: AuthEnv,
): Promise<Response | null> {
  const path = url.pathname;
  const isHttps = url.protocol === "https:" || (env.APP_URL?.startsWith("https://") ?? false);

  if (path === "/api/auth/status" && request.method === "GET") {
    const auth = await checkAppAuth(request, env);
    return jsonResponse({
      authenticated: auth.authenticated,
      authMode: auth.authMode,
      user: auth.user ?? null,
      loginUrl: auth.authMode === "oidc" ? "/api/auth/login" : null,
    });
  }

  if (path === "/api/auth/login" && request.method === "GET") {
    if (getAuthMode(env) !== "oidc") {
      return jsonResponse({ error: "OIDC is not configured on this instance" }, 400);
    }
    const secret = await resolveSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: "APP_SESSION_SECRET is required for OIDC login" }, 500);
    }
    try {
      const discovery = await fetchOidcDiscovery(env);
      const origin = getCanonicalOrigin(request, env.APP_URL);
      const redirectUri = env.OIDC_REDIRECT_URI?.trim() || `${origin}/api/auth/callback`;
      const state = randomToken(32);
      const nonce = randomToken(32);
      const codeVerifier = randomToken(32);
      const codeChallenge = await sha256Base64Url(codeVerifier);

      const txCookie = await signCookiePayload(secret, {
        kind: "oidc_tx",
        state,
        nonce,
        code_verifier: codeVerifier,
        redirect_uri: redirectUri,
        exp: Math.floor(Date.now() / 1000) + OIDC_TX_TTL_SECONDS,
      } satisfies OidcTxCookiePayload);

      const authUrl = new URL(discovery.authorization_endpoint);
      authUrl.searchParams.set("response_type", "code");
      authUrl.searchParams.set("client_id", env.OIDC_CLIENT_ID!.trim());
      authUrl.searchParams.set("redirect_uri", redirectUri);
      authUrl.searchParams.set("scope", "openid profile email");
      authUrl.searchParams.set("state", state);
      authUrl.searchParams.set("nonce", nonce);
      authUrl.searchParams.set("code_challenge", codeChallenge);
      authUrl.searchParams.set("code_challenge_method", "S256");

      return applySecurityHeaders(
        new Response(null, {
          status: 302,
          headers: {
            Location: authUrl.href,
            "Cache-Control": "no-store",
            "Set-Cookie": buildSetCookie({
              name: OIDC_TX_COOKIE_NAME,
              value: txCookie,
              maxAge: OIDC_TX_TTL_SECONDS,
              path: "/api/auth",
              secure: isHttps,
            }),
          },
        }),
      );
    } catch (err) {
      return jsonResponse(
        { error: err instanceof Error ? err.message : "OIDC login failed" },
        502,
      );
    }
  }

  if (path === "/api/auth/callback" && request.method === "GET") {
    if (getAuthMode(env) !== "oidc") {
      return jsonResponse({ error: "OIDC is not configured" }, 400);
    }
    const secret = await resolveSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: "APP_SESSION_SECRET is missing" }, 500);
    }
    const code = url.searchParams.get("code") ?? "";
    const state = url.searchParams.get("state") ?? "";
    const cookies = parseCookies(request);
    const tx = await verifyCookiePayload<OidcTxCookiePayload>(
      secret,
      cookies[OIDC_TX_COOKIE_NAME],
      "oidc_tx",
    );
    if (!tx || !code || !state || !(await timingSafeEqual(state, tx.state))) {
      return jsonResponse({ error: "Invalid or expired OIDC login state" }, 400);
    }

    try {
      const discovery = await fetchOidcDiscovery(env);
      const clientId = env.OIDC_CLIENT_ID!.trim();
      const clientSecret = env.OIDC_CLIENT_SECRET?.trim() ?? "";
      const form = new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: tx.redirect_uri,
        code_verifier: tx.code_verifier,
      });

      const tokenHeaders: Record<string, string> = {
        "Content-Type": "application/x-www-form-urlencoded",
        Accept: "application/json",
      };

      const supportedMethods = discovery.token_endpoint_auth_methods_supported;
      const preferBasic =
        Boolean(clientSecret) &&
        (!supportedMethods ||
          supportedMethods.includes("client_secret_basic") ||
          !supportedMethods.includes("client_secret_post"));

      if (clientSecret && preferBasic) {
        tokenHeaders.Authorization = `Basic ${btoa(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`)}`;
      } else {
        form.set("client_id", clientId);
        if (clientSecret) form.set("client_secret", clientSecret);
      }

      const fetchFn = env.__OIDC_FETCH__ ?? fetch;
      const tokenRes = await fetchFn(discovery.token_endpoint, {
        method: "POST",
        headers: tokenHeaders,
        body: form.toString(),
        redirect: "manual",
      });
      if (tokenRes.status !== 200) {
        return jsonResponse({ error: "OIDC token exchange failed" }, 401);
      }
      const tokenBounded = await readBoundedBytes(tokenRes, MAX_USERINFO_BYTES);
      if (!tokenBounded.ok) return jsonResponse({ error: "OIDC token response too large" }, 502);
      const tokenJson = JSON.parse(textDecoder.decode(tokenBounded.bytes)) as {
        id_token?: string;
      };
      if (typeof tokenJson.id_token !== "string" || !tokenJson.id_token) {
        return jsonResponse({ error: "OIDC response missing id_token" }, 401);
      }
      const claims = await verifyJwtWithJwks({
        token: tokenJson.id_token,
        jwksUri: discovery.jwks_uri,
        expectedIssuer: discovery.issuer,
        expectedAudiences: [clientId],
        expectedNonce: tx.nonce,
        ownerSub: env.OIDC_OWNER_SUB?.trim() || undefined,
        fetchFn,
      });
      if (!claims) {
        return jsonResponse(
          { error: "OIDC ID token verification failed or account not authorized" },
          403,
        );
      }

      const sessionCookie = await signCookiePayload(secret, {
        kind: "session",
        sub: String(claims.sub),
        name: typeof claims.name === "string" ? claims.name : undefined,
        email: typeof claims.email === "string" ? claims.email : undefined,
        method: "oidc",
        exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
      } satisfies SessionCookiePayload);

      const headers = new Headers({
        Location: "/",
        "Cache-Control": "no-store",
      });
      headers.append(
        "Set-Cookie",
        buildSetCookie({
          name: SESSION_COOKIE_NAME,
          value: sessionCookie,
          maxAge: SESSION_TTL_SECONDS,
          path: "/",
          secure: isHttps,
        }),
      );
      headers.append(
        "Set-Cookie",
        buildSetCookie({
          name: OIDC_TX_COOKIE_NAME,
          value: "",
          maxAge: 0,
          path: "/api/auth",
          secure: isHttps,
        }),
      );
      return applySecurityHeaders(new Response(null, { status: 302, headers }));
    } catch (err) {
      return jsonResponse(
        { error: err instanceof Error ? err.message : "OIDC callback failed" },
        502,
      );
    }
  }

  if (path === "/api/auth/token-login" && request.method === "POST") {
    if (!verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin request rejected" }, 403);
    }
    const configuredToken = env.APP_ACCESS_TOKEN?.trim();
    if (!configuredToken) {
      return jsonResponse({ error: "Access token sign-in is not configured" }, 400);
    }
    const body = await readBoundedJson<{ token?: unknown }>(request, 16 * 1024);
    if (!body.ok) return jsonResponse({ error: body.error }, body.status);
    const provided = typeof body.data.token === "string" ? body.data.token.trim() : "";
    if (!provided || !(await timingSafeEqual(provided, configuredToken))) {
      return jsonResponse({ error: "Invalid access token" }, 401);
    }
    const secret = await resolveSessionSecret(env);
    if (!secret) {
      return jsonResponse({ error: "Session secret unavailable" }, 500);
    }
    const sessionCookie = await signCookiePayload(secret, {
      kind: "session",
      sub: "token-owner",
      name: "Workspace Owner",
      method: "token",
      exp: Math.floor(Date.now() / 1000) + SESSION_TTL_SECONDS,
    } satisfies SessionCookiePayload);

    return jsonResponse(
      { ok: true },
      200,
      {
        "Set-Cookie": buildSetCookie({
          name: SESSION_COOKIE_NAME,
          value: sessionCookie,
          maxAge: SESSION_TTL_SECONDS,
          path: "/",
          secure: isHttps,
        }),
      },
    );
  }

  if (path === "/api/auth/logout" && request.method === "POST") {
    if (!verifySameOriginCsrf(request, env.APP_URL)) {
      return jsonResponse({ error: "Cross-origin request rejected" }, 403);
    }
    return jsonResponse(
      { ok: true },
      200,
      {
        "Set-Cookie": buildSetCookie({
          name: SESSION_COOKIE_NAME,
          value: "",
          maxAge: 0,
          path: "/",
          secure: isHttps,
        }),
      },
    );
  }

  return null;
}
