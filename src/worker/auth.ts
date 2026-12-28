/**
 * Pure WebCrypto authentication for Takoform Edge v1 apps:
 * - MCP Bearer auth via @takos-inc/edge-kit/auth (constant-time MCP_AUTH_TOKEN,
 *   Takosumi Interface OAuth opaque `taksrv_*` tokens via `/oauth/userinfo`, RFC 9728 metadata)
 *   plus OIDC JWKS Bearer JWT fallback
 * - Browser sign-in via Takosumi Accounts OIDC PKCE (authorization code + S256 + JWKS RS256/ES256),
 *   optional APP_ACCESS_TOKEN passphrase/bearer gate, or ALLOW_UNAUTHENTICATED_ACCESS
 */

import {
  TAKOSUMI_INTERFACE_TOKEN_PREFIX,
  authenticateRequest,
  createInterfaceTokenCache,
  createProtectedResourceMetadataResponse,
  extractBearerToken,
  timingSafeEqual,
  type InterfaceTokenCache,
} from "@takos-inc/edge-kit/auth";
import {
  getCanonicalOrigin,
  jsonResponse,
  readBoundedBytes,
  withSecurityHeaders,
} from "@takos-inc/edge-kit/http";
import type { McpAuthorizeResult } from "@takos-inc/edge-kit/mcp";
import {
  base64UrlDecode,
  buildSetCookie,
  parseCookies,
  randomToken,
  readBoundedJsonObject,
  sha256Base64Url,
  sha256Hex,
  signCookiePayload,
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
  __INTERFACE_TOKEN_CACHE__?: InterfaceTokenCache;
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
const MAX_OIDC_DOC_BYTES = 64 * 1024;
const OIDC_FETCH_TIMEOUT_MS = 10_000;

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const defaultInterfaceTokenCache = createInterfaceTokenCache({ ttlMs: 30_000, maxEntries: 256 });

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

async function fetchBoundedBodyWithTimeout(
  fetchFn: typeof fetch,
  url: string,
  init: RequestInit,
  maxBytes: number,
): Promise<
  | { ok: true; status: number; bytes: Uint8Array }
  | { ok: false; status: number; reason: "http" | "size" }
> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), OIDC_FETCH_TIMEOUT_MS);
  try {
    const res = await fetchFn(url, {
      ...init,
      redirect: "manual",
      signal: controller.signal,
    });
    if (res.status !== 200) {
      await res.body?.cancel().catch(() => {});
      return { ok: false, status: res.status, reason: "http" };
    }
    const bounded = await readBoundedBytes(res, maxBytes);
    if (!bounded.ok) {
      return { ok: false, status: bounded.status, reason: "size" };
    }
    return { ok: true, status: res.status, bytes: bounded.bytes };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchOidcDiscovery(env: AuthEnv): Promise<OidcDiscoveryDoc> {
  const configuredIssuer = (env.OIDC_ISSUER_URL ?? "").trim().replace(/\/+$/u, "");
  const allowTestHttp = Boolean(env.__OIDC_FETCH__);
  if (!isAllowedRemoteHttpsUrl(configuredIssuer, allowTestHttp)) {
    throw new Error("OIDC_ISSUER_URL must be an https:// origin");
  }
  const fetchFn = env.__OIDC_FETCH__ ?? fetch;
  const res = await fetchBoundedBodyWithTimeout(
    fetchFn,
    `${configuredIssuer}/.well-known/openid-configuration`,
    { headers: { Accept: "application/json" } },
    MAX_OIDC_DOC_BYTES,
  );
  if (!res.ok) {
    throw new Error(
      res.reason === "size"
        ? "OIDC discovery document too large"
        : `OIDC discovery failed with HTTP ${res.status}`,
    );
  }
  const doc = JSON.parse(textDecoder.decode(res.bytes)) as Partial<OidcDiscoveryDoc>;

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

const ALLOWED_ACCESS_TOKEN_TYPS = new Set([
  "at+jwt",
  "application/at+jwt",
  "jwt",
  "application/jwt",
]);
const REJECTED_ID_TOKEN_TYPS = new Set(["at+jwt", "application/at+jwt"]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function extractJwtScopes(claims: Record<string, unknown>): Set<string> | null {
  const scopes = new Set<string>();

  if (claims.scope !== undefined) {
    if (typeof claims.scope !== "string") return null;
    for (const part of claims.scope.trim().split(/\s+/u)) {
      if (part) scopes.add(part);
    }
  }

  if (claims.scp !== undefined) {
    if (typeof claims.scp === "string") {
      for (const part of claims.scp.trim().split(/\s+/u)) {
        if (part) scopes.add(part);
      }
    } else if (Array.isArray(claims.scp)) {
      for (const item of claims.scp) {
        if (typeof item !== "string" || item.length === 0 || /\s/u.test(item)) {
          return null;
        }
        scopes.add(item);
      }
    } else {
      return null;
    }
  }

  return scopes;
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
    const header: unknown = JSON.parse(textDecoder.decode(base64UrlDecode(parts[0])));
    const payload: unknown = JSON.parse(textDecoder.decode(base64UrlDecode(parts[1])));
    if (!isPlainRecord(header) || !isPlainRecord(payload)) return null;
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
  tokenKind: "id_token" | "access_token";
  jwksUri: string;
  expectedIssuer: string;
  expectedAudiences: readonly string[];
  expectedAzp?: string;
  expectedNonce?: string;
  requiredScopes?: readonly string[];
  ownerSub?: string;
  fetchFn: typeof fetch;
}): Promise<Record<string, unknown> | null> {
  const parsed = parseJwtParts(options.token);
  if (!parsed) return null;

  const alg = parsed.header.alg;
  if (alg !== "RS256" && alg !== "ES256") return null;

  if (parsed.header.typ !== undefined) {
    if (typeof parsed.header.typ !== "string") return null;
    const normalizedTyp = parsed.header.typ.trim().toLowerCase();
    if (options.tokenKind === "access_token") {
      if (!ALLOWED_ACCESS_TOKEN_TYPS.has(normalizedTyp)) return null;
    } else if (REJECTED_ID_TOKEN_TYPS.has(normalizedTyp)) {
      return null;
    }
  }

  const jwksRes = await fetchBoundedBodyWithTimeout(
    options.fetchFn,
    options.jwksUri,
    { headers: { Accept: "application/json" } },
    256 * 1024,
  );
  if (!jwksRes.ok) return null;
  let jwksDoc: { keys?: JwkKey[] };
  try {
    jwksDoc = JSON.parse(textDecoder.decode(jwksRes.bytes)) as { keys?: JwkKey[] };
  } catch {
    return null;
  }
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
  if (claims.nbf !== undefined) {
    if (typeof claims.nbf !== "number" || !Number.isFinite(claims.nbf) || nowSec + 60 < claims.nbf) {
      return null;
    }
  }

  if (options.tokenKind === "access_token") {
    // Reject OIDC ID tokens and non-access JWTs presented as Bearer access tokens
    if (claims.token_use !== undefined && claims.token_use !== "access") {
      return null;
    }
    if (
      claims.nonce !== undefined ||
      claims.at_hash !== undefined ||
      claims.c_hash !== undefined ||
      claims.s_hash !== undefined
    ) {
      return null;
    }
  } else if (claims.token_use !== undefined && claims.token_use !== "id") {
    return null;
  }

  const rawAud = claims.aud;
  let audList: string[];
  if (typeof rawAud === "string" && rawAud.length > 0) {
    audList = [rawAud];
  } else if (
    Array.isArray(rawAud) &&
    rawAud.length > 0 &&
    rawAud.every((a): a is string => typeof a === "string" && a.length > 0)
  ) {
    audList = rawAud;
  } else {
    return null;
  }

  if (
    options.expectedAudiences.length === 0 ||
    !audList.some((a) => options.expectedAudiences.includes(a))
  ) {
    return null;
  }

  if (options.tokenKind === "id_token") {
    const allowedAzp = options.expectedAzp ? [options.expectedAzp] : options.expectedAudiences;
    if (audList.length > 1) {
      if (typeof claims.azp !== "string" || !allowedAzp.includes(claims.azp)) {
        return null;
      }
    } else if (claims.azp !== undefined) {
      if (typeof claims.azp !== "string" || !allowedAzp.includes(claims.azp)) {
        return null;
      }
    }
  } else if (audList.length > 1) {
    if (
      !options.expectedAzp ||
      typeof claims.azp !== "string" ||
      claims.azp !== options.expectedAzp
    ) {
      return null;
    }
  } else if (
    claims.azp !== undefined &&
    (typeof claims.azp !== "string" || claims.azp.trim() === "")
  ) {
    return null;
  }

  if (options.requiredScopes && options.requiredScopes.length > 0) {
    const scopes = extractJwtScopes(claims);
    if (!scopes || !options.requiredScopes.every((required) => scopes.has(required))) {
      return null;
    }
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
 * Authorizes Streamable-HTTP MCP requests using @takos-inc/edge-kit/auth:
 * 1. Standalone constant-time MCP_AUTH_TOKEN (if configured)
 * 2. Takosumi Interface OAuth opaque token (`taksrv_*`) validated via `/oauth/userinfo`
 * 3. Hardened standalone OAuth2/OIDC Bearer JWT access tokens (ONLY when Takosumi
 *    Interface OAuth workspace/capsule context is not configured; strictly enforces
 *    aud === `${origin}/mcp`, `mcp.invoke` scope, non-ID-token type/claims, and multi-aud azp)
 * 4. Explicit MCP_ALLOW_UNAUTHENTICATED === "1" ONLY when neither MCP_AUTH_TOKEN nor OIDC issuer is set
 */
export async function authorizeMcpRequest(
  request: Request,
  env: AuthEnv,
): Promise<McpAuthorizeResult> {
  const origin = getCanonicalOrigin(request, env.APP_URL);
  const staticToken = env.MCP_AUTH_TOKEN?.trim() || "";
  const issuer = env.OIDC_ISSUER_URL?.trim().replace(/\/+$/u, "") || "";
  const workspaceId = env.APP_WORKSPACE_ID?.trim() || "";
  const capsuleId = env.APP_CAPSULE_ID?.trim() || "";
  const ownerSub = env.OIDC_OWNER_SUB?.trim() || undefined;
  const hasTakosumiBindingContext = Boolean(workspaceId || capsuleId);
  const hasInterfaceOAuth = Boolean(issuer && workspaceId && capsuleId);
  const tokenCache =
    env.__INTERFACE_TOKEN_CACHE__ ?? (env.__OIDC_FETCH__ ? undefined : defaultInterfaceTokenCache);

  const authResult = await authenticateRequest(request, {
    ...(staticToken ? { staticToken } : {}),
    ...(hasInterfaceOAuth
      ? {
          interfaceOAuth: {
            issuerUrl: issuer,
            expectedAudience: `${origin}/mcp`,
            workspaceId,
            capsuleId,
            requiredScope: "mcp.invoke",
            ...(ownerSub ? { ownerSub } : {}),
            ...(tokenCache ? { cache: tokenCache } : {}),
            ...(env.__OIDC_FETCH__
              ? { fetch: env.__OIDC_FETCH__, allowInsecureLocalhost: true }
              : {}),
          },
        }
      : {}),
    allowUnauthenticated: env.MCP_ALLOW_UNAUTHENTICATED === "1" && !staticToken && !issuer,
    realm: "mcp",
    ...(issuer ? { resourceMetadataUrl: `${origin}/.well-known/oauth-protected-resource` } : {}),
    ...(issuer ? { scope: "mcp.invoke" } : {}),
  });

  if (authResult.ok) {
    return authResult;
  }

  // Standalone OAuth2/OIDC Bearer JWT access tokens are only accepted when Takosumi
  // Interface OAuth binding context is not configured, so revoked/unbound Takosumi
  // clients cannot bypass live /oauth/userinfo interface binding checks.
  const bearer = extractBearerToken(request);
  if (
    bearer &&
    issuer &&
    !hasTakosumiBindingContext &&
    !bearer.startsWith(TAKOSUMI_INTERFACE_TOKEN_PREFIX) &&
    bearer.split(".").length === 3
  ) {
    try {
      const discovery = await fetchOidcDiscovery(env);
      const clientId = env.OIDC_CLIENT_ID?.trim() || undefined;
      const claims = await verifyJwtWithJwks({
        token: bearer,
        tokenKind: "access_token",
        jwksUri: discovery.jwks_uri,
        expectedIssuer: discovery.issuer,
        expectedAudiences: [`${origin}/mcp`],
        ...(clientId ? { expectedAzp: clientId } : {}),
        requiredScopes: ["mcp.invoke"],
        ownerSub,
        fetchFn: env.__OIDC_FETCH__ ?? fetch,
      });
      if (claims) {
        return { ok: true, auth: { method: "oidc_jwt", subject: String(claims.sub) } };
      }
    } catch {
      // Fall through to fail-closed 401 challenge from authenticateRequest
    }
  }

  return authResult;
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
  try {
    return createProtectedResourceMetadataResponse({
      resource: `${origin}/mcp`,
      authorizationServers: [issuer],
      scopesSupported: ["mcp.invoke"],
      bearerMethodsSupported: ["header"],
      allowInsecureLocalhost: Boolean(env.__OIDC_FETCH__),
    });
  } catch {
    return jsonResponse({ error: "Invalid OAuth authorization server configuration" }, 500);
  }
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

      return withSecurityHeaders(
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
      const tokenRes = await fetchBoundedBodyWithTimeout(
        fetchFn,
        discovery.token_endpoint,
        {
          method: "POST",
          headers: tokenHeaders,
          body: form.toString(),
        },
        MAX_OIDC_DOC_BYTES,
      );
      if (!tokenRes.ok) {
        return jsonResponse(
          {
            error:
              tokenRes.reason === "size"
                ? "OIDC token response too large"
                : "OIDC token exchange failed",
          },
          tokenRes.reason === "size" ? 502 : 401,
        );
      }
      const tokenJson = JSON.parse(textDecoder.decode(tokenRes.bytes)) as {
        id_token?: string;
      };
      if (typeof tokenJson.id_token !== "string" || !tokenJson.id_token) {
        return jsonResponse({ error: "OIDC response missing id_token" }, 401);
      }
      const claims = await verifyJwtWithJwks({
        token: tokenJson.id_token,
        tokenKind: "id_token",
        jwksUri: discovery.jwks_uri,
        expectedIssuer: discovery.issuer,
        expectedAudiences: [clientId],
        expectedAzp: clientId,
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
      return withSecurityHeaders(new Response(null, { status: 302, headers }));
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
    const body = await readBoundedJsonObject<{ token?: unknown }>(request, 16 * 1024);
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
