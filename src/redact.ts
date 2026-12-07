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

const JWT_PRINCIPAL_CLAIMS = ["sub", "user_id", "userId", "uid", "oid"] as const;

/**
 * Common non-authentication analytics, CDN, consent, and UI preference cookies
 * excluded from the session fingerprint so routine client-side cookie updates
 * do not rotate an active user's fingerprint or make anonymous visitors look
 * authenticated.
 */
const nonSessionCookieRe =
  /^(?:_ga(?:_.*)?|_gid|_gat(?:_.*)?|_gcl_.*|_fbp|_fbc|_tt_.*|_uetsid|_uetvid|_clck|_clsk|_hj.*|ph_.*|mp_.*|ajs_.*|amplitude_.*|_dd_s|fs_uid|intercom-.*|hubspotutk|__hs.*|_pin_unauth|_rdt_uuid|_scid|__cf_bm|cf_clearance|_cfuvid|optanon.*|cookieconsent|euconsent.*|__stripe_mid|__stripe_sid|theme|color[-_]scheme|locale|lang|tz|timezone|next_locale|i18next|(?:__(?:secure|host)-)?(?:better-auth\.session_data|(?:next-auth|authjs)\.(?:csrf-token|callback-url|pkce\.code_verifier|state|nonce)|xsrf-token|csrf[-_]?token|csrftoken|_csrf|g_state|g_csrf_token))$/i;

function decodeBase64UrlUtf8(segment: string): string | undefined {
  if (!segment || segment.length > 8_192) return undefined;
  try {
    const normalized = segment.replace(/-/g, "+").replace(/_/g, "/");
    const pad = normalized.length % 4;
    const padded = pad === 0 ? normalized : normalized + "=".repeat(4 - pad);
    const binary = atob(padded);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i += 1) {
      bytes[i] = binary.charCodeAt(i);
    }
    return new TextDecoder().decode(bytes);
  } catch {
    return undefined;
  }
}

function extractJwtPrincipalMaterial(payloadSegment: string): string | undefined {
  const decoded = decodeBase64UrlUtf8(payloadSegment);
  if (!decoded) return undefined;
  try {
    const parsed = JSON.parse(decoded) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return undefined;
    }
    const iss = typeof parsed.iss === "string" ? parsed.iss.trim() : "";
    for (const key of JWT_PRINCIPAL_CLAIMS) {
      const val = parsed[key];
      if (typeof val === "string" && val.trim().length > 0) {
        return `${iss}\0${key}=${val.trim()}`;
      }
      if (typeof val === "number" && Number.isFinite(val)) {
        return `${iss}\0${key}=${val}`;
      }
    }
  } catch {
    return undefined;
  }
  return undefined;
}

/**
 * Redacts the `Authorization` header locally before anything leaves the
 * customer's process. Raw bearer tokens, JWT payloads, signatures, passwords,
 * and API keys are never sent to Lookout Edge.
 *
 * For signed JWTs that carry a standard subject claim (`sub` or equivalent),
 * the one-way digest is derived from the subject and issuer so short-lived
 * access-token refreshes preserve a stable principal fingerprint without
 * revealing any claim values.
 */
function redactAuthorization(raw: string): string {
  const trimmed = raw.trim();
  const digest = sha256Hex(trimmed, 16);
  const bearerMatch = /^bearer\s+([A-Za-z0-9_-]{2,256})\.([A-Za-z0-9_-]*)\.([A-Za-z0-9_-]*)$/i.exec(
    trimmed,
  );
  if (bearerMatch?.[1]) {
    const headerSeg = bearerMatch[1];
    const payloadSeg = bearerMatch[2] ?? "";
    const sigSeg = bearerMatch[3] ?? "";
    if (payloadSeg.length > 0 && sigSeg.length > 0) {
      const principal = extractJwtPrincipalMaterial(payloadSeg);
      if (principal) {
        return `Bearer ${headerSeg}.sub.${sha256Hex(principal, 16)}`;
      }
    }
    return `Bearer ${headerSeg}.redacted.${digest}`;
  }
  return `Redacted ${digest}`;
}

/**
 * Redacts customer session cookies locally. Only Lookout's optional `_pk_bt`
 * continuity token passes through; application session cookies are collapsed
 * into a single one-way SHA-256 fingerprint while common analytics, CDN, and
 * UI preference cookies are ignored.
 */
function redactCookie(raw: string): string | undefined {
  let continuity: string | undefined;
  const appPairs: string[] = [];

  for (const part of raw.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith(`${CONTINUITY_COOKIE}=`)) {
      continuity = trimmed;
      continue;
    }
    const eq = trimmed.indexOf("=");
    const name = eq >= 0 ? trimmed.slice(0, eq).trim() : trimmed;
    if (!name || nonSessionCookieRe.test(name)) continue;
    appPairs.push(trimmed);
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
