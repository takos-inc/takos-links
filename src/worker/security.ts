/**
 * Pure WebCrypto security primitives: constant-time comparison, HMAC-signed cookies,
 * strict CSP & security headers, streaming bounded body readers, and safe path decoding.
 */

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const STRICT_CSP = [
  "default-src 'self'",
  "script-src 'self'",
  "style-src 'self'",
  "img-src 'self' data:",
  "font-src 'self'",
  "connect-src 'self'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
].join("; ");

export function applySecurityHeaders(response: Response, extra?: Record<string, string>): Response {
  const headers = new Headers(response.headers);
  headers.set("Content-Security-Policy", STRICT_CSP);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (extra) {
    for (const [k, v] of Object.entries(extra)) {
      headers.set(k, v);
    }
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

export function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders,
  });
  return applySecurityHeaders(new Response(JSON.stringify(body), { status, headers }));
}

export function safeDecodePathParam(raw: string): string | null {
  try {
    return decodeURIComponent(raw);
  } catch {
    return null;
  }
}

export function base64UrlEncode(bytes: Uint8Array): string {
  let binary = "";
  const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) {
    binary += String.fromCharCode(...bytes.subarray(i, i + chunk));
  }
  return btoa(binary).replace(/\+/gu, "-").replace(/\//gu, "_").replace(/=+$/u, "");
}

export function base64UrlDecode(input: string): Uint8Array {
  const padded = input.replace(/-/gu, "+").replace(/_/gu, "/") + "===".slice((input.length + 3) % 4);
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

export async function timingSafeEqual(a: string, b: string): Promise<boolean> {
  const rawKey = crypto.getRandomValues(new Uint8Array(32));
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    rawKey,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const [macA, macB] = await Promise.all([
    crypto.subtle.sign("HMAC", hmacKey, textEncoder.encode(a)),
    crypto.subtle.sign("HMAC", hmacKey, textEncoder.encode(b)),
  ]);
  const bytesA = new Uint8Array(macA);
  const bytesB = new Uint8Array(macB);
  let diff = bytesA.length ^ bytesB.length;
  for (let i = 0; i < bytesA.length; i++) {
    diff |= bytesA[i]! ^ bytesB[i]!;
  }
  return diff === 0;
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

export function getCanonicalOrigin(request: Request, configuredAppUrl?: string): string {
  const trimmed = configuredAppUrl?.trim();
  if (trimmed) {
    try {
      const parsed = new URL(trimmed);
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.origin;
      }
    } catch {
      // fall through
    }
  }
  return new URL(request.url).origin;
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

/**
 * Incrementally reads a Request/Response stream up to `maxBytes` without buffering unbounded data.
 */
export async function readBoundedBytes(
  message: { headers: Headers; body: ReadableStream<Uint8Array> | null; arrayBuffer(): Promise<ArrayBuffer> },
  maxBytes: number,
): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number; error: string }> {
  const rawLength = message.headers.get("Content-Length");
  if (rawLength) {
    const declared = Number(rawLength);
    if (Number.isFinite(declared) && declared > maxBytes) {
      return { ok: false, status: 413, error: "Request body too large" };
    }
  }

  if (!message.body) {
    try {
      const bytes = new Uint8Array(await message.arrayBuffer());
      if (bytes.byteLength > maxBytes) {
        return { ok: false, status: 413, error: "Request body too large" };
      }
      return { ok: true, bytes };
    } catch {
      return { ok: false, status: 400, error: "Unable to read request body" };
    }
  }

  const reader = message.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel().catch(() => {});
        return { ok: false, status: 413, error: "Request body too large" };
      }
      chunks.push(value);
    }
  } catch {
    return { ok: false, status: 400, error: "Unable to read request body" };
  } finally {
    reader.releaseLock();
  }

  const combined = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    combined.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { ok: true, bytes: combined };
}

export async function readBoundedJson<T = Record<string, unknown>>(
  request: Request,
  maxBytes = 1024 * 1024,
): Promise<{ ok: true; data: T } | { ok: false; status: number; error: string }> {
  const read = await readBoundedBytes(request, maxBytes);
  if (!read.ok) return read;
  try {
    const parsed = JSON.parse(textDecoder.decode(read.bytes)) as T;
    if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, status: 400, error: "Expected JSON object body" };
    }
    return { ok: true, data: parsed };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON body" };
  }
}
