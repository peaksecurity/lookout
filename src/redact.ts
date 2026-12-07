import { sha256Hex } from "./hash";

const CONTINUITY_COOKIE = "_pk_bt";

/**
 * Pure static media/font/stylesheet extensions with no query string bypass the
 * remote call immediately so images, fonts, audio/video, and CSS incur zero
 * network hops.
 */
const staticMediaRe =
  /\.(?:css|png|jpe?g|webp|gif|svg|ico|woff2?|ttf|otf|eot|avif|mp4|webm|mp3|m4a|ogg|wav|mov|m4v|wasm|webmanifest|lottie)$/i;

const nonStaticPrefixRe =
  /^\/(?:api|v[0-9]+|graphql|rest|rpc|mcp|auth|admin|account|profile|settings|users?|exports?|webhooks?)(?:\/|$)/i;

/**
 * Headers that always disqualify local fast-path leasing or CORS preflight
 * bypasses so override, proxy-spoof, or assessor requests always reach Lookout Edge.
 */
const leaseDisqualifyingHeaders = [
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
  "x-original-url",
  "x-rewrite-url",
  "x-forwarded-host",
  "x-host",
  "x-custom-ip-authorization",
  "x-lookout-assessor-token",
  "x-edge-assessor-token",
] as const;

const suspiciousPreflightPathRe = /\.\.|%2e|%00|\\/i;

/**
 * Allowlist of non-credential structural headers forwarded to Lookout Edge.
 * Any header outside this list is never transmitted.
 */
const allowedWireHeaders = [
  "user-agent",
  "accept",
  "accept-language",
  "content-type",
  "content-length",
  "content-disposition",
  "origin",
  "sec-fetch-mode",
  "sec-fetch-dest",
  "sec-fetch-site",
  "sec-fetch-user",
  "sec-ch-ua",
  "sec-ch-ua-mobile",
  "sec-ch-ua-platform",
  "x-forwarded-proto",
  "x-forwarded-host",
  "x-host",
  "forwarded",
  "x-original-url",
  "x-rewrite-url",
  "x-custom-ip-authorization",
  "x-http-method-override",
  "x-method-override",
  "x-http-method",
  "x-file-name",
  "x-filename",
  "x-service-actor",
  "x-correlation-tenant",
  "x-lookout-assessor-token",
  "x-edge-assessor-token",
] as const;

const proxyHeaders = ["x-forwarded-for", "x-real-ip"] as const;

const opaqueIdRe =
  /\b(?:(?:usr|user|org|tenant|inv|invoice|proj|project|doc|file|job|exp|ord|order|acct|cust|team|ws|wh|thr|thread|msg|tkt)_[a-z0-9-]{1,48}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi;

export function hasLeaseDisqualifyingHeaders(headers: Headers): boolean {
  for (const name of leaseDisqualifyingHeaders) {
    if (headers.has(name)) return true;
  }
  return false;
}

/**
 * Standard browser CORS preflights (`OPTIONS` with `Origin` and
 * `Access-Control-Request-Method`) carry no auth/body and bypass Lookout
 * locally with zero network hops. Non-CORS `OPTIONS` probes still reach the
 * edge API.
 */
export function isCorsPreflightRequest(request: Request): boolean {
  if (request.method !== "OPTIONS") return false;
  if (
    !request.headers.get("origin") ||
    !request.headers.get("access-control-request-method")
  ) {
    return false;
  }
  if (hasLeaseDisqualifyingHeaders(request.headers)) return false;
  try {
    const url = new URL(request.url);
    return !suspiciousPreflightPathRe.test(url.pathname);
  } catch {
    return false;
  }
}

export function isStaticMediaRequest(request: Request): boolean {
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  try {
    const url = new URL(request.url);
    if (url.search) return false;
    if (nonStaticPrefixRe.test(url.pathname)) return false;
    return staticMediaRe.test(url.pathname);
  } catch {
    return false;
  }
}

/**
 * Redacts the `Authorization` header locally before anything leaves the
 * customer's process. Raw bearer tokens, passwords, and API keys are never
 * sent to Lookout Edge. For JWT-shaped tokens, only the unprivileged header
 * segment (before the first `.`) is preserved alongside a one-way digest.
 */
function redactAuthorization(raw: string): string {
  const trimmed = raw.trim();
  const digest = sha256Hex(trimmed, 16);
  const bearerMatch = /^bearer\s+([A-Za-z0-9_-]{2,256})\.([A-Za-z0-9_-]*)\.([A-Za-z0-9_-]*)$/i.exec(
    trimmed,
  );
  if (bearerMatch?.[1]) {
    return `Bearer ${bearerMatch[1]}.redacted.${digest}`;
  }
  return `Redacted ${digest}`;
}

/**
 * Redacts customer session cookies locally. Only Lookout's optional `_pk_bt`
 * continuity token passes through; all customer cookies are collapsed into a
 * single one-way SHA-256 session fingerprint.
 */
function redactCookie(raw: string): string | undefined {
  let continuity: string | undefined;
  const appPairs: string[] = [];

  for (const part of raw.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith(`${CONTINUITY_COOKIE}=`)) {
      continuity = trimmed;
    } else {
      appPairs.push(trimmed);
    }
  }

  const out: string[] = [];
  if (continuity) out.push(continuity);
  if (appPairs.length > 0) {
    appPairs.sort();
    out.push(`_lk_session=${sha256Hex(appPairs.join(";"), 16)}`);
  }
  return out.length > 0 ? out.join("; ") : undefined;
}

/** Strips query strings and fragments from `Referer` before sending. */
function redactReferer(raw: string): string | undefined {
  try {
    const parsed = new URL(raw);
    return `${parsed.origin}${parsed.pathname}`;
  } catch {
    return undefined;
  }
}

export function buildSanitizedHeaders(
  headers: Headers,
  trustProxy: boolean,
): Record<string, string> {
  const out: Record<string, string> = {};

  for (const name of allowedWireHeaders) {
    const value = headers.get(name);
    if (value !== null && value !== "") {
      out[name] = value.slice(0, 1024);
    }
  }

  if (trustProxy) {
    for (const name of proxyHeaders) {
      const value = headers.get(name);
      if (value !== null && value !== "") {
        out[name] = value.slice(0, 512);
      }
    }
  }

  const referer = headers.get("referer");
  if (referer) {
    const safeReferer = redactReferer(referer);
    if (safeReferer) out["referer"] = safeReferer.slice(0, 512);
  }

  const auth = headers.get("authorization");
  if (auth) {
    out["authorization"] = redactAuthorization(auth);
  }

  const cookie = headers.get("cookie");
  if (cookie) {
    const safeCookie = redactCookie(cookie);
    if (safeCookie) out["cookie"] = safeCookie;
  }

  const apiKey = headers.get("x-api-key");
  if (apiKey) {
    out["x-api-key"] = `redacted:${sha256Hex(apiKey.trim(), 16)}`;
  }

  return out;
}

/**
 * Extracts only generic opaque ID tokens from a bounded JSON/HTML response
 * locally so raw customer response bodies never leave the customer's server.
 */
export function extractOpaqueIds(text: string): string[] {
  const found = new Set<string>();
  for (const match of text.matchAll(opaqueIdRe)) {
    found.add(match[0].toLowerCase());
    if (found.size >= 64) break;
  }
  return [...found];
}
