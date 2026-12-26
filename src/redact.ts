import { sha256Hex } from "./hash";
import type { ScriptHintsDirective } from "./protocol";

export const CONTINUITY_COOKIE = "_pk_bt";

/**
 * Pure static media/font/stylesheet extensions with no query string bypass the
 * remote call immediately so images, fonts, audio/video, and CSS incur zero
 * network hops.
 */
const staticMediaRe =
  /\.(?:css|png|jpe?g|webp|gif|svg|ico|woff2?|ttf|otf|eot|avif|mp4|webm|mp3|m4a|ogg|wav|mov|m4v|wasm|webmanifest|lottie)$/i;

const nonStaticPathRe =
  /(?:^|\/)(?:api|v[0-9]+|graphql|rest|rpc|mcp|auth|oauth2?|login|signin|sign-in|logout|signout|signup|sign-up|register|sso|me|account|profile|settings|session|token|billing|admin|users?|exports?|webhooks?|internal|debug|__debug__|pprof|diagnostics|metrics|wp-(?:includes|admin)\/(?:js|css|blocks)|media\/system\/(?:js|css))(?:\/|$)|^\/(?:storage\/v[0-9]+|functions\/v[0-9]+|_serverFn|_next\/data|_actions)(?:\/|$)|(?:^|\/)\./i;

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

const proxyToleratedLeaseHeaders = new Set(["x-forwarded-host", "x-host"]);

const suspiciousRawPathRe = /\\|;|\0|\/{2,}|\.\.|%(?:00|2e|2f|3b|5c|25)/i;
const suspiciousDecodedPathRe = /\\|;|\/{2,}|\.\.|[\u0000-\u001f\u007f]/;

function rawPathnameFromUrl(rawUrl: string): string {
  const match = /^https?:\/\/[^/?#]+([^?#]*)/i.exec(rawUrl);
  return match?.[1] || "/";
}

function hasSuspiciousRawPath(rawUrl: string): boolean {
  const raw = rawPathnameFromUrl(rawUrl);
  if (suspiciousRawPathRe.test(raw)) return true;
  try {
    const decoded = decodeURIComponent(raw);
    return suspiciousDecodedPathRe.test(decoded);
  } catch {
    return true;
  }
}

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
  "x-lookout-assessor-token",
  "x-edge-assessor-token",
] as const;

const proxyHeaders = ["x-forwarded-for", "x-real-ip"] as const;

const customStaticAuthHeaderRe =
  /^(?:api[-_]?key|ocp-apim-subscription-key|cf-access-(?:client-secret|jwt-assertion)|x-gitlab-token|x-(?:[a-z0-9-]+-)?(?:api[-_]?key|actions-key|admin-key|auth-key|access-key|service-key|internal-key|secret-key|private-key|master-key|bot-key|worker-key|webhook-key|functions-key|subscription-key|dev-key|client-key|server-key|app-key|operator-key|machine-key|auth-token|access-token|service-token|internal-token|admin-token|webhook-token|bot-token|api-token|secret))$/i;

const customWebhookSigHeaderRe =
  /^(?:(?:stripe|svix|webhook|paddle|linear|resend|clerk|shopify|twilio|slack|github|gitlab|vercel|discord|intercom|zendesk|hubspot|mailgun|sendgrid|postmark|adyen|square|braintree|paypal|box|dropbox|docusign|typeform|cal|calendly)-signature(?:-\d+)?|x-(?:hub|slack|twilio|shopify|vercel|linear|github|gitlab|webhook|signature|hmac|ed25519|rsa|ecdsa)[a-z0-9-]*(?:signature|hmac)[a-z0-9-]*|x-[a-z0-9-]+-(?:signature|hmac)(?:-(?:256|512|sha1|sha256|sha512|v\d+))?)$/i;

const opaqueIdRe =
  /\b(?:(?:usr|user|org|tenant|inv|invoice|proj|project|doc|file|job|exp|ord|order|acct|cust|team|ws|wh|thr|thread|msg|tkt)_[a-z0-9-]{1,48}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b/gi;

const jsonNumericIdRe =
  /"(?:id|[a-z0-9_]*_id|[a-z0-9]+Id)"\s*:\s*(?:"([1-9]\d{0,11})"|([1-9]\d{0,11})(?=[\s,}\]]|$))/gi;

const jsonHexIdRe =
  /"(_?id|[a-z0-9_]*_id|[a-z0-9]+Id)"\s*:\s*"([0-9a-f]{16,24})"/gi;

const sensitiveEntityIdKeyRe =
  /^(?:session|token|secret|key|csrf|xsrf|nonce|auth)_?id$/i;

const linkNumericIdRe =
  /(?:href|action|url|path)["'=:\s]+[^"'\s>]{0,200}\/([1-9]\d{0,11})(?=[/?#"'\s]|$)/gi;

const sensitiveQueryParamRe =
  /(?:^|[_-])(?:pass(?:word|wd|code|phrase)?|pwd|secret|token|ticket|access[_-]?token|refresh[_-]?token|id[_-]?token|api[_-]?key|apikey|auth|authorization|jwt|session(?:[_-]?id)?|sid|sig|signature|hmac|nonce|state|code|code[_-]?verifier|otp|totp|mfa|pin|reset|verify|verification|magic|invite|key|private[_-]?key|credential|email|phone|ssn|card)(?:$|[_-])/i;

const signedQueryParamRe =
  /^(?:ticket|sig|signature|x-amz-signature|x-goog-signature|sas|token|access_token|share(?:_?token|_?key)|invite(?:_?id|_?token))$/i;

const signedBodyCapabilityKeyRe =
  /^(?:token|share(?:_?token|_?key)|invite(?:_?token))$/i;

const lowEntropyCapabilityUuidRe =
  /^(?:0{8}-0{4}-[0-9a-f]0{3}-[0-9a-f]0{3}-[0-9a-f]{12}|0{7}[0-9a-f]-0{4}-[0-9a-f]0{3}-[0-9a-f]0{3}-0{10}[0-9a-f]{2}|f{8}-f{4}-[0-9a-f]f{3}-[0-9a-f]f{3}-f{11}[0ef]|f{8}-f{4}-f{4}-f{4}-[0-9a-f]{12}|([0-9a-f])\1{7}-\1{4}-\1{4}-\1{4}-\1{12})$/i;

function isHighEntropyCapabilityValue(rawVal: string): boolean {
  const trimmed = rawVal.trim();
  if (trimmed.length < 16 || trimmed.length > 128) return false;
  if (/^_lk_(?:signed|redacted)_/i.test(trimmed)) return false;
  if (!/^[a-z0-9._~+/-]+$/i.test(trimmed)) return false;
  if (/^\d+$/.test(trimmed) || !/[a-z]/i.test(trimmed)) return false;
  if (!/\d/.test(trimmed) && !(/[a-z]/.test(trimmed) && /[A-Z]/.test(trimmed))) {
    return false;
  }
  if (lowEntropyCapabilityUuidRe.test(trimmed)) return false;
  const entropyBasis = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(
    trimmed,
  )
    ? trimmed.replace(/-/g, "").toLowerCase()
    : trimmed.toLowerCase();
  return new Set(entropyBasis).size >= 6;
}

const sensitiveBodySnakeKeyRe =
  /(?:^|[_-])(?:pass(?:word|wd|code|phrase)?|pwd|new[_-]?pass(?:word)?|current[_-]?pass(?:word)?|old[_-]?pass(?:word)?|confirm[_-]?pass(?:word)?|secret|client[_-]?secret|api[_-]?key|apikey|token|access[_-]?token|refresh[_-]?token|id[_-]?token|csrf|xsrf|otp|totp|mfa(?:[_-]?code)?|pin|recovery[_-]?code|backup[_-]?code|ssn|social[_-]?security|tax[_-]?id|card(?:[_-]?number)?|pan|cvv|cvc|csc|expiry|iban|routing[_-]?number|account[_-]?number|bank[_-]?account|private[_-]?key|seed[_-]?phrase|mnemonic|credential|authorization|cookie|email|phone)(?:$|[_-])/i;

const sensitiveBodyCamelSuffixRe =
  /(?:Password|Passwd|Passcode|Passphrase|Secret|Token|ApiKey|Otp|Totp|OtpCode|TotpCode|MfaCode|AuthCode|VerificationCode|ResetCode|SecurityCode|AccessCode|PinCode|Pin|RecoveryCode|BackupCode|Ssn|CardNumber|Cvv|Cvc|Iban|RoutingNumber|AccountNumber|PrivateKey|SeedPhrase|Credential|Email|Phone)$/;

const sensitiveBodyCamelPrefixRe =
  /^(?:password|passwd|passcode|passphrase|secret|token|apiKey|otp|totp|mfa|recoveryCode|backupCode|cardNumber|cvv|cvc|privateKey|seedPhrase)[A-Z]/;

const sensitiveAuthPathRe =
  /(?:^|\/)(?:login|signin|sign-in|signup|sign-up|register|password|reset-password|forgot-password|oauth2?|mfa|2fa|totp|verify-email)(?:\/|$)/i;

const safeHintPathRe = /^\/[a-zA-Z0-9._/-]{1,128}$/;

function isSensitiveBodyKey(
  key: string,
  extraKeys?: ReadonlySet<string>,
): boolean {
  if (extraKeys && extraKeys.has(key.toLowerCase())) return true;
  return (
    sensitiveBodySnakeKeyRe.test(key) ||
    sensitiveBodyCamelSuffixRe.test(key) ||
    sensitiveBodyCamelPrefixRe.test(key) ||
    signedBodyCapabilityKeyRe.test(key)
  );
}

/**
 * Strips URL userinfo and fragments and hashes sensitive query parameter values
 * (reset tokens, OAuth codes, API keys, passwords, signatures, emails) locally
 * before the URL leaves the customer's process, while preserving raw path
 * encoding and query parameter names.
 */
export function sanitizeUrlForWire(rawUrl: string): string {
  const hashIdx = rawUrl.indexOf("#");
  const withoutFragment = hashIdx >= 0 ? rawUrl.slice(0, hashIdx) : rawUrl;

  let parsed: URL;
  try {
    parsed = new URL(withoutFragment);
  } catch {
    return withoutFragment;
  }

  const schemeHost = `${parsed.protocol}//${parsed.host}`;
  const afterScheme = withoutFragment.indexOf("://");
  const pathStart =
    afterScheme >= 0 ? withoutFragment.indexOf("/", afterScheme + 3) : -1;
  const qIdx = withoutFragment.indexOf("?", pathStart >= 0 ? pathStart : 0);
  const rawPath =
    pathStart >= 0
      ? qIdx >= 0
        ? withoutFragment.slice(pathStart, qIdx)
        : withoutFragment.slice(pathStart)
      : "/";

  if (qIdx < 0) {
    return `${schemeHost}${rawPath}`;
  }

  const rawQuery = withoutFragment.slice(qIdx + 1);
  if (!rawQuery) {
    return `${schemeHost}${rawPath}`;
  }

  const sanitizedPairs: string[] = [];
  for (const part of rawQuery.split("&")) {
    if (!part) continue;
    const eq = part.indexOf("=");
    if (eq < 0) {
      sanitizedPairs.push(part);
      continue;
    }
    const rawKey = part.slice(0, eq);
    const rawVal = part.slice(eq + 1);
    let decodedKey = rawKey;
    try {
      decodedKey = decodeURIComponent(rawKey.replace(/\+/g, " "));
    } catch {
      // keep rawKey
    }
    if (
      (sensitiveQueryParamRe.test(decodedKey) ||
        signedQueryParamRe.test(decodedKey)) &&
      rawVal.length > 0
    ) {
      const isSignedCap =
        signedQueryParamRe.test(decodedKey) &&
        isHighEntropyCapabilityValue(rawVal);
      const prefix = isSignedCap ? "_lk_signed_" : "_lk_redacted_";
      sanitizedPairs.push(`${rawKey}=${prefix}${sha256Hex(rawVal, 12)}`);
    } else {
      sanitizedPairs.push(part);
    }
  }

  return sanitizedPairs.length > 0
    ? `${schemeHost}${rawPath}?${sanitizedPairs.join("&")}`
    : `${schemeHost}${rawPath}`;
}

function redactJsonValue(
  node: unknown,
  extraKeys: ReadonlySet<string> | undefined,
  depth = 0,
): unknown {
  if (depth > 8 || node === null || node === undefined) return node;
  if (Array.isArray(node)) {
    return node.map((item) => redactJsonValue(item, extraKeys, depth + 1));
  }
  if (typeof node !== "object") return node;

  const out: Record<string, unknown> = Object.create(null);
  for (const key of Object.keys(node as Record<string, unknown>)) {
    const val = (node as Record<string, unknown>)[key];
    let nextVal: unknown;
    if (isSensitiveBodyKey(key, extraKeys)) {
      if (val !== null && typeof val === "object") {
        // Keep structural containers (e.g. NoSQL operator objects) while scrubbing primitives inside.
        nextVal = redactJsonValue(val, extraKeys, depth + 1);
      } else if (
        typeof val === "string" &&
        !(extraKeys && extraKeys.has(key.toLowerCase())) &&
        signedBodyCapabilityKeyRe.test(key) &&
        isHighEntropyCapabilityValue(val)
      ) {
        nextVal = `_lk_signed_${sha256Hex(val, 12)}`;
      } else if (val !== null && val !== undefined) {
        nextVal = "[REDACTED]";
      } else {
        nextVal = val;
      }
    } else {
      nextVal = redactJsonValue(val, extraKeys, depth + 1);
    }
    Object.defineProperty(out, key, {
      value: nextVal,
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  return out;
}

const rawJsonSecretPairRe =
  /("(?:[^"\\]{0,64}(?:pass(?:word|wd|code|phrase)?|pwd|secret|token|share[_-]?key|api[_-]?key|apikey|otp|totp|pin|cvv|cvc|ssn|card[_-]?number|private[_-]?key|email|phone)[^"\\]{0,32})"\s*:\s*)(?:"(?:\\.|[^"\\])*"|-?\d+(?:\.\d+)?)/gi;

const rawTextSecretRe =
  /(\b(?:pass(?:word|wd|code)?|pwd|secret|token|share[_-]?key|api[_-]?key|apikey|otp|pin|cvv|ssn|authorization)\s*[:=]\s*)(?:Bearer\s+)?[^\s&;,"']+/gi;

/**
 * Scrubs passwords, tokens, payment card numbers, OTPs, secrets, and contact
 * PII from request bodies locally before sending them to Lookout Edge.
 * Preserves structural attack patterns (keys, prototype keys, NoSQL operators,
 * non-credential fields).
 */
export function sanitizeBodyForWire(
  request: Request,
  bodyText: string,
  extraRedactFields?: readonly string[],
): string | undefined {
  if (!bodyText) return bodyText;
  const extraKeys =
    extraRedactFields && extraRedactFields.length > 0
      ? new Set(extraRedactFields.map((k) => k.trim().toLowerCase()).filter(Boolean))
      : undefined;

  let pathname = "/";
  try {
    pathname = new URL(request.url).pathname;
  } catch {
    pathname = "/";
  }

  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  const trimmed = bodyText.trimStart();

  if (
    contentType.includes("json") ||
    trimmed.startsWith("{") ||
    trimmed.startsWith("[")
  ) {
    try {
      const parsed: unknown = JSON.parse(bodyText);
      return JSON.stringify(redactJsonValue(parsed, extraKeys));
    } catch {
      return bodyText.replace(rawJsonSecretPairRe, '$1"[REDACTED]"');
    }
  }

  if (contentType.includes("x-www-form-urlencoded")) {
    const params = new URLSearchParams(bodyText);
    const out = new URLSearchParams();
    for (const [k, v] of params.entries()) {
      const nextVal =
        !isSensitiveBodyKey(k, extraKeys) || v.length === 0
          ? v
          : !(extraKeys && extraKeys.has(k.toLowerCase())) &&
              signedBodyCapabilityKeyRe.test(k) &&
              isHighEntropyCapabilityValue(v)
            ? `_lk_signed_${sha256Hex(v, 12)}`
            : "[REDACTED]";
      out.append(k, nextVal);
    }
    return out.toString();
  }

  // On authentication/password endpoints, never forward unstructured raw bodies.
  if (sensitiveAuthPathRe.test(pathname)) {
    return undefined;
  }

  return bodyText.replace(rawTextSecretRe, "$1[REDACTED]");
}

/**
 * Renders strictly validated relative path hints as non-executable JS comments.
 * Rejects any path containing comment delimiters, quotes, whitespace, traversal,
 * or non-path characters so no executable code can ever be injected.
 */
export function buildSafeScriptComment(
  hints: ScriptHintsDirective | undefined,
): string | undefined {
  if (!hints || !Array.isArray(hints.paths)) return undefined;
  const safePaths: string[] = [];
  for (const raw of hints.paths.slice(0, 12)) {
    if (
      typeof raw === "string" &&
      safeHintPathRe.test(raw) &&
      !raw.includes("..") &&
      !raw.includes("/*") &&
      !raw.includes("*/")
    ) {
      safePaths.push(`"${raw}"`);
    }
  }
  const safeMap =
    typeof hints.sourceMap === "string" &&
    safeHintPathRe.test(hints.sourceMap) &&
    !hints.sourceMap.includes("..") &&
    !hints.sourceMap.includes("/*") &&
    !hints.sourceMap.includes("*/")
      ? hints.sourceMap
      : undefined;

  if (safePaths.length === 0 && !safeMap) return undefined;
  const lines = [""];
  if (safePaths.length > 0) {
    lines.push(`/* service-map: ${safePaths.join(" ")} */`);
  }
  if (safeMap) {
    lines.push(`//# sourceMappingURL=${safeMap}`);
  }
  lines.push("");
  return lines.join("\n");
}

const maliciousJwtKidRe =
  /(?:(?:^|[/\\])\.\.(?:;|%3b|[/\\]|$)|%2e%2e|%252e|\0|%00|\/etc\/(?:passwd|shadow|hosts)|win\.ini|'\s*(?:or|and)\s*['"\d]\s*=|union(?:\s|\/\*[^*]{0,32}\*\/|\()+?(?:all(?:\s|\/\*[^*]{0,32}\*\/|\()+)?select\b|(?:pg_sleep|waitfor\s+delay|benchmark|sleep)\s*\(|(?:[;|`]|&&|\|\|)\s*(?:cat\s+\/|whoami\b|id\b|uname\b|sleep\s+\d+|curl\s+|wget\s+|sh\s+-c|bash\s+-)|\$\(\s*(?:id|whoami|cat\s+\/|uname\b|sleep\s+\d+|curl\s+|wget\s+))/i;

const jwtHeaderHintPattern =
  "(?:ey[AIJKL]|ew[ko0]|IHs|C[Xn]s|DXs|(?:IC|CS|Ci|DS)[AB]|(?:IA|CQ|Cg|DQ)[klop01])";
const jwtTokenHintRe = new RegExp(
  `\\b(?:${jwtHeaderHintPattern}[A-Za-z0-9_-]{9,}={0,2}|e30={0,2})\\.[A-Za-z0-9_-]{2,}={0,2}\\.`,
);
const jwtAuthTokenHintRe = new RegExp(
  `\\b(?:${jwtHeaderHintPattern}[A-Za-z0-9_-]{9,}={0,2}|e30={0,2})\\.[A-Za-z0-9_-]*={0,2}\\.`,
);
const tokenPctRe =
  /%(09|20|2[bBdDeEfF]|3[0-9aA]|4[1-9a-fA-F]|5[0-9aAfF]|6[1-9a-fA-F]|7[0-9aA])/g;
const primarySessionCookieRe =
  /^(?:__(?:host|secure)-)?(?:connect\.sid|session|sid|_session)(?:\.sig)?$/i;
const exactSessionCookieRe =
  /^(?:__(?:host|secure)-)?(?:sess|session_?id|auth|auth_?token|access_?token|id_?token|refresh_?token|jwt|token|next-auth\.session-token|user_?session)(?:\.sig)?$/i;
const sessionCookieHintRe =
  /(?:^|[._-])(?:sid|sess|session|auth|token|jwt|access|refresh|login|user|account|identity)(?:$|[._-])/i;

interface MalformedJwtInfo {
  readonly headerSeg: string;
  readonly hasSig: boolean;
}

const FAIL_CLOSED_JWT_INFO: MalformedJwtInfo = {
  headerSeg: "eyJhbGciOiJub25lIn0",
  hasSig: false,
};

function normalizeCookieJwtPct(text: string): string {
  if (!text.includes("%")) return text;
  return text.replace(tokenPctRe, (_match, hex: string) =>
    String.fromCharCode(parseInt(hex, 16)),
  );
}

function inspectMalformedJwtToken(
  rawToken: string,
  fromCookie: boolean,
): MalformedJwtInfo | undefined {
  const token = rawToken
    .trim()
    .replace(
      fromCookie ? /^(?:Bearer|Token|JWT)[\s+]+/i : /^(?:Bearer|Token|JWT)\s+/i,
      "",
    )
    .trim();
  const parts = token.split(".");
  if (parts.length !== 3) return undefined;
  const rawHeaderSeg = parts[0]!;
  const payloadSeg = parts[1]!;
  const sigSeg = parts[2]!.trim();
  if (!/^[A-Za-z0-9_-]+={0,2}$/.test(rawHeaderSeg)) {
    return undefined;
  }
  const headerSeg = rawHeaderSeg.replace(/=+$/, "");
  if (headerSeg.length < 2 || headerSeg.length > 2_048) {
    return undefined;
  }
  const headerJson = decodeBase64UrlUtf8(headerSeg);
  if (!headerJson) return undefined;
  let parsed: Record<string, unknown>;
  try {
    const candidate = JSON.parse(headerJson) as unknown;
    if (!candidate || typeof candidate !== "object" || Array.isArray(candidate)) {
      return undefined;
    }
    parsed = candidate as Record<string, unknown>;
  } catch {
    return undefined;
  }

  const hasMaliciousKid =
    typeof parsed.kid === "string" && maliciousJwtKidRe.test(parsed.kid);
  const hasHeaderAnomalyField =
    typeof parsed.jku === "string" ||
    typeof parsed.x5u === "string" ||
    (typeof parsed.jwk === "object" && parsed.jwk !== null) ||
    hasMaliciousKid;

  if (fromCookie) {
    const hasAlgKey = Object.prototype.hasOwnProperty.call(parsed, "alg");
    const hasJwtTyp =
      typeof parsed.typ === "string" &&
      parsed.typ.length <= 64 &&
      /^(?:application\/)?(?:[a-z0-9_-]+\+)?jwt\b/i.test(parsed.typ.trim());
    if (!hasAlgKey && !hasJwtTyp && !hasHeaderAnomalyField) return undefined;

    if (payloadSeg.length < 2 || payloadSeg.length > 8_192) return undefined;
    const payloadJson = decodeBase64UrlUtf8(payloadSeg);
    if (!payloadJson) return undefined;
    try {
      const parsedPayload = JSON.parse(payloadJson) as unknown;
      if (
        !parsedPayload ||
        typeof parsedPayload !== "object" ||
        Array.isArray(parsedPayload)
      ) {
        return undefined;
      }
    } catch {
      return undefined;
    }
  }

  const alg = typeof parsed.alg === "string" ? parsed.alg.toLowerCase().trim() : "";
  if (alg === "none" || alg === "" || sigSeg === "" || hasHeaderAnomalyField) {
    return { headerSeg, hasSig: sigSeg.length > 0 };
  }
  return undefined;
}

const MAX_AUTH_HEADER_JWT_INSPECT = 32;
const MAX_COOKIE_JWT_INSPECT = 64;

function findMalformedAuthHeaderJwt(
  rawAuth: string | null,
  fromCookie = false,
): MalformedJwtInfo | undefined {
  if (!rawAuth) return undefined;
  if (!rawAuth.includes(",")) {
    return inspectMalformedJwtToken(rawAuth, fromCookie);
  }
  const authScan = rawAuth.length > 32_768 ? rawAuth.slice(0, 32_768) : rawAuth;
  if (!jwtAuthTokenHintRe.test(authScan)) return undefined;
  const parts: string[] = [];
  const distinctJwtParts = new Set<string>();
  for (const seg of authScan.split(",")) {
    const trimmed = seg.trim();
    const firstDot = trimmed.indexOf(".");
    if (
      firstDot < 0 ||
      trimmed.indexOf(".", firstDot + 1) < 0 ||
      !jwtAuthTokenHintRe.test(trimmed)
    ) {
      continue;
    }
    parts.push(trimmed);
    distinctJwtParts.add(trimmed);
  }
  const seenParts = new Set<string>();
  let inspected = 0;
  let lo = 0;
  let hi = parts.length - 1;
  while (lo <= hi && inspected < MAX_AUTH_HEADER_JWT_INSPECT) {
    const vLo = parts[lo]!;
    if (!seenParts.has(vLo)) {
      seenParts.add(vLo);
      inspected += 1;
      const found = inspectMalformedJwtToken(vLo, fromCookie);
      if (found) return found;
    }
    if (hi > lo && inspected < MAX_AUTH_HEADER_JWT_INSPECT) {
      const vHi = parts[hi]!;
      if (!seenParts.has(vHi)) {
        seenParts.add(vHi);
        inspected += 1;
        const found = inspectMalformedJwtToken(vHi, fromCookie);
        if (found) return found;
      }
    }
    lo += 1;
    hi -= 1;
  }
  if (distinctJwtParts.size > MAX_AUTH_HEADER_JWT_INSPECT) {
    return FAIL_CLOSED_JWT_INFO;
  }
  return undefined;
}

function findMalformedCookieJwt(rawCookie: string | null): MalformedJwtInfo | undefined {
  if (!rawCookie) return undefined;
  const cookieScan = normalizeCookieJwtPct(
    rawCookie.length > 65_536 ? rawCookie.slice(0, 65_536) : rawCookie,
  );
  if (!jwtTokenHintRe.test(cookieScan)) return undefined;

  const tier0a: string[] = [];
  const tier0b: string[] = [];
  const tier1: string[] = [];
  const tier2: string[] = [];
  const distinctJwtVals = new Set<string>();

  for (const pair of cookieScan.split(";")) {
    const eq = pair.indexOf("=");
    if (eq < 0) continue;
    let val = pair.slice(eq + 1).trim();
    if (val.length >= 2 && val.startsWith('"') && val.endsWith('"')) {
      val = val.slice(1, -1).trim();
    }
    const firstDot = val.indexOf(".");
    if (
      firstDot < 0 ||
      val.indexOf(".", firstDot + 1) < 0 ||
      !jwtTokenHintRe.test(val)
    ) {
      continue;
    }
    distinctJwtVals.add(val);
    const name = pair.slice(0, eq).trim();
    if (name && primarySessionCookieRe.test(name)) {
      tier0a.push(val);
    } else if (name && exactSessionCookieRe.test(name)) {
      tier0b.push(val);
    } else if (name && sessionCookieHintRe.test(name)) {
      tier1.push(val);
    } else {
      tier2.push(val);
    }
  }

  const seenInspected = new Set<string>();
  let inspected = 0;
  const inspectHeadTail = (list: readonly string[]): MalformedJwtInfo | undefined => {
    let lo = 0;
    let hi = list.length - 1;
    while (lo <= hi && inspected < MAX_COOKIE_JWT_INSPECT) {
      const vLo = list[lo]!;
      if (!seenInspected.has(vLo)) {
        seenInspected.add(vLo);
        inspected += 1;
        const found = inspectMalformedJwtToken(vLo, true);
        if (found) return found;
      }
      if (hi > lo && inspected < MAX_COOKIE_JWT_INSPECT) {
        const vHi = list[hi]!;
        if (!seenInspected.has(vHi)) {
          seenInspected.add(vHi);
          inspected += 1;
          const found = inspectMalformedJwtToken(vHi, true);
          if (found) return found;
        }
      }
      lo += 1;
      hi -= 1;
    }
    return undefined;
  };

  const hit =
    inspectHeadTail(tier0a) ??
    inspectHeadTail(tier0b) ??
    inspectHeadTail(tier1) ??
    inspectHeadTail(tier2);
  if (hit) return hit;
  if (distinctJwtVals.size > MAX_COOKIE_JWT_INSPECT) {
    return FAIL_CLOSED_JWT_INFO;
  }
  return undefined;
}

export function hasLeaseDisqualifyingHeaders(
  headers: Headers,
  trustProxy = false,
): boolean {
  for (const name of leaseDisqualifyingHeaders) {
    if (trustProxy && proxyToleratedLeaseHeaders.has(name)) continue;
    if (headers.has(name)) return true;
  }
  if (findMalformedAuthHeaderJwt(headers.get("authorization"), false) !== undefined) {
    return true;
  }
  if (findMalformedAuthHeaderJwt(headers.get("x-auth-token"), false) !== undefined) {
    return true;
  }
  if (findMalformedAuthHeaderJwt(headers.get("x-session-token"), false) !== undefined) {
    return true;
  }
  if (findMalformedCookieJwt(headers.get("cookie")) !== undefined) return true;
  return false;
}

/**
 * Standard browser CORS preflights (`OPTIONS` with `Origin` and
 * `Access-Control-Request-Method`) carry no auth/body and bypass Lookout
 * locally with zero network hops. Non-CORS `OPTIONS` probes still reach the
 * edge API.
 */
export function isCorsPreflightRequest(
  request: Request,
  trustProxy = false,
): boolean {
  if (request.method !== "OPTIONS") return false;
  if (
    !request.headers.get("origin") ||
    !request.headers.get("access-control-request-method")
  ) {
    return false;
  }
  if (hasLeaseDisqualifyingHeaders(request.headers, trustProxy)) return false;
  if (hasSuspiciousRawPath(request.url)) return false;
  try {
    new URL(request.url);
    return true;
  } catch {
    return false;
  }
}

export function isStaticMediaRequest(
  request: Request,
  trustProxy = false,
): boolean {
  if (request.method !== "GET" && request.method !== "HEAD") return false;
  if (
    hasLeaseDisqualifyingHeaders(request.headers, trustProxy) ||
    request.headers.has("authorization") ||
    request.headers.has("x-file-name") ||
    request.headers.has("x-filename")
  ) {
    return false;
  }
  if (hasSuspiciousRawPath(request.url)) return false;
  try {
    const url = new URL(request.url);
    if (url.search) return false;
    if (nonStaticPathRe.test(url.pathname)) return false;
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
  /^(?:_ga(?:_.*)?|_gid|_gat(?:_.*)?|_gcl_.*|_fbp|_fbc|_tt_.*|_uetsid|_uetvid|_clck|_clsk|_hj.*|ph_.*|mp_.*|ajs_.*|amplitude_.*|_dd_s|fs_uid|intercom-.*|crisp-client.*|hubspotutk|__hs.*|_pin_unauth|_rdt_uuid|_scid|__cf_bm|cf_clearance|_cfuvid|optanon.*|cookieconsent|euconsent.*|__stripe_mid|__stripe_sid|theme|next[-_]theme|color[-_]scheme|(?:chakra-ui-)?color[-_]?mode|mantine-color-scheme|sidebar[:_-]state|locale|lang|tz|timezone|next_locale|i18next|(?:__(?:secure|host)-)?(?:better-auth\.session_data|(?:next-auth|authjs)\.(?:csrf-token|callback-url|pkce\.code_verifier|state|nonce)|xsrf-token|csrf[-_]?token|csrftoken|_csrf|g_state|g_csrf_token))$/i;

function decodeBase64UrlUtf8(segment: string): string | undefined {
  if (!segment || segment.length > 8_192) return undefined;
  try {
    const normalized = segment
      .replace(/=+$/, "")
      .replace(/-/g, "+")
      .replace(/_/g, "/");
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

function extractJwtPrincipal(
  payloadSegment: string,
): { readonly kind: "sub" | "anon"; readonly material?: string | undefined } | undefined {
  const decoded = decodeBase64UrlUtf8(payloadSegment);
  if (!decoded) return undefined;
  try {
    const parsed = JSON.parse(decoded.replace(/^\uFEFF/, "")) as Record<string, unknown>;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return undefined;
    }
    const isAnonymousGuest =
      parsed.anon === true ||
      parsed.is_anonymous === true ||
      parsed.isAnonymous === true ||
      parsed.anonymous === true ||
      (typeof parsed.email === "string" && /@anon\.invalid$/i.test(parsed.email.trim()));
    const iss = typeof parsed.iss === "string" ? parsed.iss.trim() : "";
    let material: string | undefined;
    for (const key of JWT_PRINCIPAL_CLAIMS) {
      const val = parsed[key];
      if (typeof val === "string" && val.trim().length > 0) {
        material = `${iss}\0${key}=${val.trim()}`;
        break;
      }
      if (typeof val === "number" && Number.isFinite(val)) {
        material = `${iss}\0${key}=${val}`;
        break;
      }
    }
    if (isAnonymousGuest) {
      return { kind: "anon", material };
    }
    if (material) {
      return { kind: "sub", material };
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
 * revealing any claim values. Anonymous guest JWTs (`anon`, `is_anonymous`,
 * `isAnonymous`, `anonymous`, or `*@anon.invalid`) emit `.anon.<hex>` so
 * Lookout Edge keeps guest sessions distinct from signed-in accounts.
 */
function redactAuthorization(raw: string): string {
  const trimmed = raw.trim();
  const digest = sha256Hex(trimmed, 16);
  const bearerMatch = /^bearer\s+([A-Za-z0-9_-]{2,2048}={0,2})\.([A-Za-z0-9_-]*={0,2})\.([A-Za-z0-9_-]*={0,2})$/i.exec(
    trimmed,
  );
  if (bearerMatch?.[1]) {
    const headerSeg = bearerMatch[1].replace(/=+$/, "");
    const payloadSeg = bearerMatch[2] ?? "";
    const sigSeg = bearerMatch[3] ?? "";
    if (sigSeg.length === 0) {
      return `Bearer ${headerSeg}.redacted.`;
    }
    if (payloadSeg.length > 0) {
      const principal = extractJwtPrincipal(payloadSeg);
      if (principal) {
        const tag = principal.kind;
        const hash = principal.material ? sha256Hex(principal.material, 16) : digest;
        return `Bearer ${headerSeg}.${tag}.${hash}`;
      }
    }
    return `Bearer ${headerSeg}.redacted.${digest}`;
  }
  const malformed = findMalformedAuthHeaderJwt(trimmed, false);
  if (malformed) {
    return `Bearer ${malformed.headerSeg}.redacted.${malformed.hasSig ? digest : ""}`;
  }
  return `Redacted ${digest}`;
}

function matchesConfiguredCookie(
  name: string,
  authCookies: readonly string[],
): boolean {
  for (const pattern of authCookies) {
    if (pattern.endsWith("*")) {
      const prefix = pattern.slice(0, -1);
      if (prefix && name.startsWith(prefix)) return true;
    } else if (name === pattern) {
      return true;
    }
  }
  return false;
}

/**
 * Redacts customer session cookies locally. Only Lookout's optional `_pk_bt`
 * continuity token passes through; application session cookies are collapsed
 * into a single one-way SHA-256 fingerprint while common analytics, CDN, and
 * UI preference cookies are ignored. When `authCookies` is configured, ONLY
 * matching cookie names (preserving exact case and `*` chunk prefixes) are
 * hashed into the session fingerprint.
 */
function redactCookie(
  raw: string,
  authCookies?: readonly string[],
): string | undefined {
  let continuity: string | undefined;
  const appPairs: string[] = [];
  const hasExplicitAuthCookies = Boolean(authCookies && authCookies.length > 0);

  for (const part of raw.split(";")) {
    const trimmed = part.trim();
    if (!trimmed) continue;
    if (trimmed.startsWith(`${CONTINUITY_COOKIE}=`)) {
      continuity = trimmed;
      continue;
    }
    const eq = trimmed.indexOf("=");
    const name = eq >= 0 ? trimmed.slice(0, eq).trim() : trimmed;
    if (!name) continue;
    if (hasExplicitAuthCookies) {
      if (!matchesConfiguredCookie(name, authCookies!)) continue;
    } else if (nonSessionCookieRe.test(name)) {
      continue;
    }
    appPairs.push(trimmed);
  }

  const out: string[] = [];
  if (continuity) out.push(continuity);
  if (appPairs.length > 0) {
    appPairs.sort();
    out.push(`_lk_session=${sha256Hex(appPairs.join(";"), 16)}`);
  }
  const malformedJwt = findMalformedCookieJwt(raw);
  if (malformedJwt) {
    const safeHeader =
      malformedJwt.headerSeg.length >= 14
        ? malformedJwt.headerSeg
        : FAIL_CLOSED_JWT_INFO.headerSeg;
    out.push(
      `_lk_jwt=${safeHeader}.e30.${malformedJwt.hasSig ? "redacted" : ""}`,
    );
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

export interface SanitizeHeaderOptions {
  readonly authCookies?: readonly string[] | undefined;
  readonly authHeaders?: ReadonlySet<string> | undefined;
}

export function buildSanitizedHeaders(
  headers: Headers,
  trustProxy: boolean,
  options?: SanitizeHeaderOptions,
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
    const safeCookie = redactCookie(cookie, options?.authCookies);
    if (safeCookie) out["cookie"] = safeCookie;
  }

  const apiKey = headers.get("x-api-key");
  if (apiKey) {
    out["x-api-key"] = `redacted:${sha256Hex(apiKey.trim(), 16)}`;
  }

  for (const jwtHdrName of ["x-auth-token", "x-session-token"] as const) {
    const rawVal = headers.get(jwtHdrName);
    if (!rawVal) continue;
    const malformed = findMalformedAuthHeaderJwt(rawVal, false);
    if (malformed) {
      const digest = sha256Hex(rawVal.trim(), 16);
      const safeHeader =
        malformed.headerSeg.length >= 14
          ? malformed.headerSeg
          : FAIL_CLOSED_JWT_INFO.headerSeg;
      out[jwtHdrName] = `${safeHeader}.redacted.${malformed.hasSig ? digest : ""}`;
    }
  }

  if (!out["authorization"] && !out["x-api-key"] && !out["cookie"]) {
    let staticPairs: string[] | undefined;
    let sigNames: string[] | undefined;
    const explicitAuthHeaders = options?.authHeaders;
    for (const [rawName, rawVal] of headers.entries()) {
      const val = rawVal.trim();
      if (!val) continue;
      const name = rawName.toLowerCase();
      if (explicitAuthHeaders?.has(name) || customStaticAuthHeaderRe.test(name)) {
        if (!staticPairs) staticPairs = [];
        if (staticPairs.length < 8) staticPairs.push(`${name}=${val}`);
      } else if (customWebhookSigHeaderRe.test(name)) {
        if (!sigNames) sigNames = [];
        if (sigNames.length < 8) sigNames.push(name);
      }
    }
    if (staticPairs && staticPairs.length > 0) {
      staticPairs.sort();
      out["x-lookout-custom-auth"] = `key:${sha256Hex(staticPairs.join("\0"), 16)}`;
    } else if (sigNames && sigNames.length > 0) {
      sigNames.sort();
      out["x-lookout-custom-auth"] = `sig:${sha256Hex(sigNames.join(","), 16)}`;
    }
  }

  return out;
}

/**
 * Extracts generic opaque and structured numeric resource IDs from a bounded
 * JSON/HTML response locally so raw customer response bodies never leave the
 * customer's server.
 */
export function extractOpaqueIds(text: string): string[] {
  const found = new Set<string>();
  for (const match of text.matchAll(opaqueIdRe)) {
    found.add(match[0].toLowerCase());
    if (found.size >= 64) return [...found];
  }
  for (const match of text.matchAll(jsonNumericIdRe)) {
    const id = match[1] ?? match[2];
    if (id) found.add(id);
    if (found.size >= 64) return [...found];
  }
  for (const match of text.matchAll(jsonHexIdRe)) {
    const key = match[1];
    const id = match[2];
    if (key && id && !sensitiveEntityIdKeyRe.test(key)) {
      found.add(id.toLowerCase());
    }
    if (found.size >= 64) return [...found];
  }
  for (const match of text.matchAll(linkNumericIdRe)) {
    const id = match[1];
    if (id) found.add(id);
    if (found.size >= 64) return [...found];
  }
  return [...found];
}
