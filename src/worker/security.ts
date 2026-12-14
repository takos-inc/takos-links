/**
 * App-specific browser session/OIDC cookie, PKCE, CSRF, and bounded JSON object helpers
 * layered over @takos-inc/edge-kit.
 */

import { timingSafeEqual } from "@takos-inc/edge-kit/auth";
import { getCanonicalOrigin, readBoundedJson } from "@takos-inc/edge-kit/http";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  const padded =
    input.replace(/-/gu, "+").replace(/_/gu, "/") + "===".slice((input.length + 3) % 4);
  const binary = atob(padded);
  const out = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    out[i] = binary.charCodeAt(i);
  }
  return out;
}

export function randomToken(bytes = 32): string {
  return base64UrlEncode(crypto.getRandomValues(new Uint8Array(bytes)));
}

export async function sha256Hex(input: string | Uint8Array): Promise<string> {
  const data = typeof input === "string" ? textEncoder.encode(input) : input;
  const digest = await crypto.subtle.digest("SHA-256", data as BufferSource);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export async function sha256Base64Url(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", textEncoder.encode(input));
  return base64UrlEncode(new Uint8Array(digest));
}

export async function signCookiePayload(
  secret: string,
  payload: Record<string, unknown>,
): Promise<string> {
  const encoded = base64UrlEncode(textEncoder.encode(JSON.stringify(payload)));
  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, textEncoder.encode(encoded));
  return `${encoded}.${base64UrlEncode(new Uint8Array(sig))}`;
}

export async function verifyCookiePayload<T extends Record<string, unknown>>(
  secret: string,
  cookieValue: string | undefined,
  expectedKind: string,
): Promise<T | null> {
  if (!cookieValue || !secret) return null;
  const dot = cookieValue.indexOf(".");
  if (dot <= 0 || dot !== cookieValue.lastIndexOf(".")) return null;
  const encoded = cookieValue.slice(0, dot);
  const sig = cookieValue.slice(dot + 1);
  if (!encoded || !sig) return null;

  const key = await crypto.subtle.importKey(
    "raw",
    textEncoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expectedSigBytes = await crypto.subtle.sign("HMAC", key, textEncoder.encode(encoded));
  const expectedSig = base64UrlEncode(new Uint8Array(expectedSigBytes));
  if (!(await timingSafeEqual(sig, expectedSig))) return null;

  try {
    const parsed = JSON.parse(textDecoder.decode(base64UrlDecode(encoded))) as Record<
      string,
      unknown
    >;
    if (parsed.kind !== expectedKind) return null;
    if (typeof parsed.exp !== "number" || parsed.exp <= Math.floor(Date.now() / 1000)) return null;
    return parsed as T;
  } catch {
    return null;
  }
}

export function parseCookies(request: Request): Record<string, string> {
  const header = request.headers.get("Cookie");
  if (!header) return {};
  const out: Record<string, string> = {};
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const k = part.slice(0, eq).trim();
    const v = part.slice(eq + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

export function buildSetCookie(options: {
  name: string;
  value: string;
  maxAge: number;
  path: string;
  secure: boolean;
}): string {
  const parts = [
    `${options.name}=${options.value}`,
    `Path=${options.path}`,
    `Max-Age=${options.maxAge}`,
    "HttpOnly",
    "SameSite=Lax",
  ];
  if (options.secure) parts.push("Secure");
  return parts.join("; ");
}

export function verifySameOriginCsrf(request: Request, configuredAppUrl?: string): boolean {
  const origin = request.headers.get("Origin");
  const expectedOrigin = getCanonicalOrigin(request, configuredAppUrl);
  const reqOrigin = new URL(request.url).origin;
  if (origin) {
    return origin === expectedOrigin || origin === reqOrigin;
  }
  const secFetchSite = request.headers.get("Sec-Fetch-Site");
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }
  return true;
}

export async function readBoundedJsonObject<T = Record<string, unknown>>(
  request: Request,
  maxBytes = 1024 * 1024,
): Promise<{ ok: true; data: T } | { ok: false; status: 400 | 413; error: string }> {
  const parsed = await readBoundedJson<unknown>(request, maxBytes);
  if (!parsed.ok) return parsed;
  if (parsed.data === null || typeof parsed.data !== "object" || Array.isArray(parsed.data)) {
    return { ok: false, status: 400, error: "Expected JSON object body" };
  }
  return { ok: true, data: parsed.data as T };
}
