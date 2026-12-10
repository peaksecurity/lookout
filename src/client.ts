import {
  authKeyFromSanitizedHeaders,
  createLocalGateState,
  isCleanBrowserWithFetchMeta,
  isCleanPublicBrowserHeaders,
  normalizeLocalPath,
  screenAndExtractBody,
  screenHeadersAndQuery,
} from "./gate";
import { sha256Hex } from "./hash";
import type {
  ClientCapabilities,
  EvaluateWireRequest,
  EvaluateWireResponse,
  LeaseDirective,
  LocalIdHint,
  LookoutRequestMeta,
  ObserveDirective,
  ObserveWireRequest,
  SyncWireRequest,
  SyncWireResponse,
} from "./protocol";
import {
  buildSafeScriptComment,
  buildSanitizedHeaders,
  CONTINUITY_COOKIE,
  extractOpaqueIds,
  hasLeaseDisqualifyingHeaders,
  isCorsPreflightRequest,
  isStaticMediaRequest,
  sanitizeBodyForWire,
  sanitizeUrlForWire,
} from "./redact";

export const DEFAULT_ENDPOINT = "https://edge.lookout.peaksecurity.us";

export interface LookoutConfig {
  /** Tenant API key issued by Lookout (e.g. `lk_live_...`). */
  readonly apiKey: string;
  /** Lookout Edge API base URL. Defaults to Peak's global edge endpoint. */
  readonly endpoint?: string | undefined;
  /** Fail-open timeout for `/v1/evaluate` in milliseconds. Default: 100. */
  readonly timeoutMs?: number | undefined;
  /** Timeout for background `/v1/observe` calls in milliseconds. Default: 1500. */
  readonly observeTimeoutMs?: number | undefined;
  /** Consecutive engine errors before temporary fail-open circuit opens. Default: 5. */
  readonly circuitBreakerThreshold?: number | undefined;
  /** Cooldown before retrying after circuit opens, in milliseconds. Default: 15000. */
  readonly circuitBreakerCooldownMs?: number | undefined;
  /** Forward `x-forwarded-for` / `x-real-ip` when behind a trusted proxy. Default: false. */
  readonly trustProxy?: boolean | undefined;
  /** Max request body bytes inspected on non-GET API calls. Default: 32768. */
  readonly maxInspectBodyBytes?: number | undefined;
  /**
   * Inspect sanitized non-GET JSON/form request bodies. Default: true.
   * Passwords, tokens, payment card fields, OTPs, and contact PII are always
   * scrubbed locally before transmission. Set `false` for zero request-body egress.
   */
  readonly inspectBodies?: boolean | undefined;
  /** Optional extra JSON/form body field names to scrub locally before transmission. */
  readonly redactBodyFields?: readonly string[] | undefined;
  /**
   * Opt-in: append non-executable validated route comments to `.js` bundles for
   * flagged automated clients. Default: false (customer `.js` files are never altered).
   */
  readonly augmentScannerBundles?: boolean | undefined;
  /** Optional path prefixes to bypass locally without calling Lookout. */
  readonly skipPaths?: readonly string[] | undefined;
  /** Enable server-governed local fast-path leases and template caching. Default: true. */
  readonly localCache?: boolean | undefined;
  /** Instant local kill switch. Set `false` or return `false` to pass all traffic through. */
  readonly enabled?: boolean | (() => boolean) | undefined;
  /** Custom Fetch implementation (e.g. Cloudflare Service Binding or test harness). */
  readonly fetch?: ((input: string | URL | Request, init?: RequestInit) => Promise<Response>) | undefined;
  /** Optional hook notified when the SDK fails open on a transport error. */
  readonly onError?: ((error: unknown) => void) | undefined;
}

export interface LookoutEvaluation {
  readonly action: "allow" | "respond";
  readonly decisionId?: string | undefined;
  readonly peerIp?: string | undefined;
  readonly observe?: ObserveDirective | undefined;
  readonly response?: Response | undefined;
  readonly leased?: boolean | undefined;
  readonly leaseKey?: string | undefined;
  readonly extractLocalIds?: boolean | undefined;
  readonly localAuthKey?: string | undefined;
}

export interface LookoutClient {
  evaluate(
    request: Request,
    meta?: LookoutRequestMeta,
    bodyText?: string,
  ): Promise<LookoutEvaluation>;
  observe(
    evaluation: LookoutEvaluation,
    request: Request,
    response: Response,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<Response>;
  handleFetch(
    request: Request,
    upstream: (request: Request) => Promise<Response> | Response,
    meta?: LookoutRequestMeta,
  ): Promise<Response>;
}

interface LocalLeaseEntry {
  readonly expiresAt: number;
  remainingHits: number;
  readonly peerIp?: string | undefined;
  readonly stripHeaders?: readonly string[] | undefined;
}

const MAX_LOCAL_DELAY_MS = 5_000;
const MAX_EXTRACT_BODY_BYTES = 131_072;
const MAX_LOCAL_LEASES = 2_048;
const MAX_LEASE_TTL_SEC = 60;
const MAX_LEASE_HITS = 32;
const MAX_HOT_PEER_IPS = 1_024;
const HOT_PEER_IP_TTL_MS = 60_000;
const ERROR_LEASE_COOLDOWN_MS = 30_000;
const CB_WINDOW_SIZE = 20;
const CB_MIN_SAMPLES = 10;
const CB_ERROR_RATE_THRESHOLD = 0.4;
const CB_WINDOW_IDLE_RESET_MS = 30_000;
const AUTH_ERROR_COOLDOWN_MS = 300_000;
const SYNC_INTERVAL_MS = 300_000;
const SYNC_JITTER_MS = 60_000;
const BOOTSTRAP_RETRY_MS = 30_000;
const DEFAULT_STRIP_HEADERS = ["x-lookout-assessor-token", "x-edge-assessor-token"] as const;

function sleep(ms: number, signal?: AbortSignal): Promise<void> {
  if (ms <= 0 || signal?.aborted) return Promise.resolve();
  return new Promise((resolve) => {
    const timer = setTimeout(() => {
      signal?.removeEventListener("abort", onAbort);
      resolve();
    }, ms);
    const onAbort = () => {
      clearTimeout(timer);
      resolve();
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

async function fetchWithTimeout(
  fetchImpl: (input: string | URL | Request, init?: RequestInit) => Promise<Response>,
  url: string,
  init: RequestInit,
  timeoutMs: number,
): Promise<Response> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetchImpl(url, { ...init, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

async function readStreamBounded(
  body: ReadableStream<Uint8Array>,
  maxBytes: number,
  truncate: boolean,
): Promise<string | undefined> {
  const reader = body.getReader();
  const decoder = new TextDecoder();
  let total = 0;
  let text = "";
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value || value.byteLength === 0) continue;
      const remaining = maxBytes - total;
      if (value.byteLength > remaining) {
        if (!truncate) {
          await reader.cancel().catch(() => {});
          return undefined;
        }
        text += decoder.decode(value.subarray(0, remaining), { stream: false });
        await reader.cancel().catch(() => {});
        return text;
      }
      total += value.byteLength;
      text += decoder.decode(value, { stream: true });
    }
    text += decoder.decode();
    return text;
  } catch {
    await reader.cancel().catch(() => {});
    return undefined;
  } finally {
    reader.releaseLock();
  }
}

function isInspectableContentType(request: Request): boolean {
  if (request.method === "GET" || request.method === "HEAD" || request.body === null) {
    return false;
  }
  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  return (
    contentType.includes("json") ||
    contentType.includes("x-www-form-urlencoded") ||
    contentType.includes("graphql") ||
    contentType.includes("xml") ||
    contentType.includes("text/plain")
  );
}

function buildIpLeaseKey(
  peerIp: string,
  method: string,
  url: string,
  headers: Readonly<Record<string, string>>,
): string {
  return [
    "ip",
    peerIp,
    method,
    url,
    headers["authorization"] ?? "",
    headers["cookie"] ?? "",
    headers["x-api-key"] ?? "",
    headers["user-agent"] ?? "",
    headers["origin"] ?? "",
    headers["sec-fetch-site"] ?? "",
    headers["sec-fetch-mode"] ?? "",
    headers["sec-fetch-dest"] ?? "",
  ].join("\0");
}

function buildPublicLeaseKey(
  method: string,
  url: string,
  headers: Readonly<Record<string, string>>,
): string {
  return [
    "pub",
    method,
    url,
    headers["user-agent"] ?? "",
    headers["sec-fetch-site"] ?? "",
    headers["sec-fetch-mode"] ?? "",
    headers["sec-fetch-dest"] ?? "",
    headers["sec-fetch-user"] ?? "",
  ].join("\0");
}

export function createLookoutClient(config: LookoutConfig): LookoutClient {
  if (!config.apiKey || !config.apiKey.trim()) {
    throw new Error("Lookout requires a non-empty apiKey");
  }

  const endpoint = (config.endpoint ?? DEFAULT_ENDPOINT).replace(/\/+$/, "");
  const evaluateUrl = `${endpoint}/v1/evaluate`;
  const observeUrl = `${endpoint}/v1/observe`;
  const syncUrl = `${endpoint}/v1/sync`;
  const timeoutMs = config.timeoutMs ?? 100;
  const observeTimeoutMs = config.observeTimeoutMs ?? 1_500;
  const cbThreshold = config.circuitBreakerThreshold ?? 5;
  const cbCooldownMs = config.circuitBreakerCooldownMs ?? 15_000;
  const trustProxy = config.trustProxy ?? false;
  const maxInspectBodyBytes = config.maxInspectBodyBytes ?? 32_768;
  const inspectBodiesEnabled = config.inspectBodies ?? true;
  const redactBodyFields = config.redactBodyFields;
  const augmentScannerBundles = config.augmentScannerBundles ?? false;
  const skipPaths = config.skipPaths ?? [];
  const localCacheEnabled = config.localCache ?? true;
  const fetchImpl = config.fetch ?? ((input, init) => fetch(input, init));
  const authHeader = `Bearer ${config.apiKey.trim()}`;
  const capabilities: ClientCapabilities = {
    conditionalObserve: true,
    localLease: localCacheEnabled,
    ...(localCacheEnabled ? { templateLease: true, localIdTracking: true } : {}),
    ...(augmentScannerBundles ? { scriptHints: true } : {}),
  };

  // Brownout-aware circuit breaker: trips on consecutive errors OR >=40% failure
  // rate across recent samples, and recovers via a single half-open probe so a
  // high-RPS Worker never stampedes a recovering backend.
  let consecutiveFailures = 0;
  let circuitOpenUntil = 0;
  let halfOpenInFlight = false;
  let lastOutcomeAt = 0;
  const recentOutcomes: boolean[] = [];
  let recentFailureCount = 0;

  // Bounded server-governed local fast-path leases + template gate + hot-IP table.
  const leaseCache = new Map<string, LocalLeaseEntry>();
  const peerLeaseKeys = new Map<string, Set<string>>();
  const hotPeerIps = new Map<string, number>();
  const gate = createLocalGateState();
  let pendingLocalAllows = 0;
  let lastSyncAt = 0;
  let syncInFlight = false;
  let hasCompletedSync = false;
  const syncJitterMs = Math.floor(Math.random() * SYNC_JITTER_MS);

  function isEnabled(): boolean {
    if (typeof config.enabled === "function") return config.enabled();
    return config.enabled ?? true;
  }

  function matchesSkipPath(urlString: string): boolean {
    if (skipPaths.length === 0) return false;
    try {
      const { pathname } = new URL(urlString);
      return skipPaths.some((prefix) => pathname.startsWith(prefix));
    } catch {
      return false;
    }
  }

  function resetOutcomeWindow(): void {
    recentOutcomes.length = 0;
    recentFailureCount = 0;
  }

  function pushOutcome(ok: boolean, now: number): void {
    if (now - lastOutcomeAt > CB_WINDOW_IDLE_RESET_MS) {
      resetOutcomeWindow();
    }
    lastOutcomeAt = now;
    if (recentOutcomes.length >= CB_WINDOW_SIZE) {
      const evicted = recentOutcomes.shift();
      if (evicted === false) recentFailureCount -= 1;
    }
    recentOutcomes.push(ok);
    if (!ok) recentFailureCount += 1;
  }

  function openCircuit(now: number, cooldownMs = cbCooldownMs): void {
    circuitOpenUntil = now + cooldownMs;
    halfOpenInFlight = false;
    consecutiveFailures = 0;
    resetOutcomeWindow();
  }

  function recordAuthFailure(error: unknown): void {
    openCircuit(Date.now(), Math.max(cbCooldownMs, AUTH_ERROR_COOLDOWN_MS));
    config.onError?.(error);
  }

  function recordFailure(error: unknown, isHalfOpenProbe: boolean): void {
    const now = Date.now();
    consecutiveFailures += 1;
    pushOutcome(false, now);
    if (
      isHalfOpenProbe ||
      consecutiveFailures >= cbThreshold ||
      (recentOutcomes.length >= CB_MIN_SAMPLES &&
        recentFailureCount / recentOutcomes.length >= CB_ERROR_RATE_THRESHOLD)
    ) {
      openCircuit(now);
    }
    config.onError?.(error);
  }

  function recordSuccess(isHalfOpenProbe: boolean): void {
    const now = Date.now();
    consecutiveFailures = 0;
    if (isHalfOpenProbe) {
      circuitOpenUntil = 0;
      halfOpenInFlight = false;
      resetOutcomeWindow();
    }
    pushOutcome(true, now);
  }

  function deleteLease(key: string): void {
    const entry = leaseCache.get(key);
    if (!entry) return;
    leaseCache.delete(key);
    if (entry.peerIp) {
      const set = peerLeaseKeys.get(entry.peerIp);
      if (set) {
        set.delete(key);
        if (set.size === 0) peerLeaseKeys.delete(entry.peerIp);
      }
    }
  }

  function isPeerHot(peerIp: string | undefined, now: number): boolean {
    if (!peerIp) return false;
    if (gate.isSyncedHotIp(peerIp)) return true;
    const until = hotPeerIps.get(peerIp);
    if (until === undefined) return false;
    if (now >= until) {
      hotPeerIps.delete(peerIp);
      return false;
    }
    return true;
  }

  function markPeerHot(
    peerIp: string | undefined,
    now: number,
    ttlMs = HOT_PEER_IP_TTL_MS,
  ): void {
    if (!peerIp) return;
    gate.evictPeerIp(peerIp);
    const keys = peerLeaseKeys.get(peerIp);
    if (keys) {
      for (const key of keys) {
        leaseCache.delete(key);
      }
      peerLeaseKeys.delete(peerIp);
    }
    if (!hotPeerIps.has(peerIp) && hotPeerIps.size >= MAX_HOT_PEER_IPS) {
      const oldest = hotPeerIps.keys().next().value;
      if (oldest !== undefined) hotPeerIps.delete(oldest);
    }
    const existing = hotPeerIps.get(peerIp) ?? 0;
    hotPeerIps.set(peerIp, Math.max(existing, now + ttlMs));
  }

  function tryConsumeLease(key: string, now: number): LocalLeaseEntry | undefined {
    const entry = leaseCache.get(key);
    if (!entry) return undefined;
    if (now >= entry.expiresAt || entry.remainingHits <= 0) {
      deleteLease(key);
      return undefined;
    }
    entry.remainingHits -= 1;
    if (entry.remainingHits <= 0) {
      deleteLease(key);
    }
    return entry;
  }

  function storeLease(
    key: string,
    lease: LeaseDirective,
    peerIp: string | undefined,
    stripHeaders: readonly string[] | undefined,
    now: number,
  ): void {
    const ttlSec = Math.max(0, Math.min(lease.ttlSec || 0, MAX_LEASE_TTL_SEC));
    const maxHits = Math.max(0, Math.min(lease.maxHits || 0, MAX_LEASE_HITS));
    if (ttlSec <= 0 || maxHits <= 0) return;

    if (leaseCache.has(key)) {
      deleteLease(key);
    } else if (leaseCache.size >= MAX_LOCAL_LEASES) {
      const oldest = leaseCache.keys().next().value;
      if (oldest !== undefined) deleteLease(oldest);
    }

    const boundPeer = lease.scope === "ip_route" ? peerIp : undefined;
    leaseCache.set(key, {
      expiresAt: now + ttlSec * 1_000,
      remainingHits: maxHits,
      peerIp: boundPeer,
      stripHeaders,
    });
    if (boundPeer) {
      let set = peerLeaseKeys.get(boundPeer);
      if (!set) {
        set = new Set();
        peerLeaseKeys.set(boundPeer, set);
      }
      set.add(key);
    }
  }

  function maybeScheduleSync(
    now: number,
    waitUntil?: (promise: Promise<unknown>) => void,
    forceBootstrap = false,
  ): void {
    const intervalMs =
      hasCompletedSync && gate.hasTemplates()
        ? SYNC_INTERVAL_MS + syncJitterMs
        : BOOTSTRAP_RETRY_MS;
    if (
      !localCacheEnabled ||
      syncInFlight ||
      circuitOpenUntil > now ||
      (!forceBootstrap &&
        (pendingLocalAllows <= 0 || now - lastSyncAt < intervalMs))
    ) {
      return;
    }
    const batchAllows = pendingLocalAllows;
    pendingLocalAllows = 0;
    lastSyncAt = now;
    syncInFlight = true;

    const syncTask = (async () => {
      try {
        const reqBody: SyncWireRequest = {
          v: 1,
          localAllows: batchAllows,
          knownPolicyVersion: gate.knownPolicyVersion(),
        };
        const res = await fetchWithTimeout(
          fetchImpl,
          syncUrl,
          {
            method: "POST",
            headers: {
              "content-type": "application/json",
              authorization: authHeader,
            },
            body: JSON.stringify(reqBody),
          },
          observeTimeoutMs,
        );
        if (res.status === 401 || res.status === 403) {
          recordAuthFailure(new Error(`Lookout sync HTTP ${res.status}`));
        } else if (res.ok) {
          const data = (await res.json()) as SyncWireResponse;
          if (data && data.v === 1 && typeof data.policyVersion === "number") {
            hasCompletedSync = true;
            gate.applySync(
              data.policyVersion,
              data.hotIpHashes,
              data.templates,
              data.trustedUaHashes,
              Date.now(),
            );
          }
        }
      } catch {
        // Sync is best-effort and never impacts customer traffic.
      } finally {
        syncInFlight = false;
      }
    })();

    if (waitUntil) {
      waitUntil(syncTask);
    } else {
      void syncTask;
    }
  }

  async function evaluate(
    request: Request,
    meta: LookoutRequestMeta = {},
    bodyText?: string,
  ): Promise<LookoutEvaluation> {
    if (!isEnabled()) return { action: "allow" };
    if (
      isCorsPreflightRequest(request) ||
      isStaticMediaRequest(request) ||
      matchesSkipPath(request.url)
    ) {
      return { action: "allow" };
    }

    const now = Date.now();
    const method = request.method.toUpperCase();
    const isReadMethod = method === "GET" || method === "HEAD";
    const peerIp = meta.peerIp?.trim() || undefined;
    const peerHot = isPeerHot(peerIp, now);
    const disqualifyingHeaders = hasLeaseDisqualifyingHeaders(request.headers);
    const leaseEligible = localCacheEnabled && isReadMethod && !disqualifyingHeaders && !peerHot;

    const sanitizedHeaders = buildSanitizedHeaders(request.headers, trustProxy);
    const authKey = authKeyFromSanitizedHeaders(sanitizedHeaders);
    const uaHash = sha256Hex(sanitizedHeaders["user-agent"] ?? "", 12);

    let ipLeaseKey: string | undefined;
    let publicLeaseKey: string | undefined;

    if (leaseEligible) {
      if (peerIp) {
        ipLeaseKey = buildIpLeaseKey(peerIp, method, request.url, sanitizedHeaders);
        const hit = tryConsumeLease(ipLeaseKey, now);
        if (hit) {
          pendingLocalAllows += 1;
          return {
            action: "allow",
            peerIp,
            observe: hit.stripHeaders
              ? { report: false, stripHeaders: hit.stripHeaders }
              : { report: false },
            leased: true,
            leaseKey: ipLeaseKey,
            localAuthKey: authKey,
          };
        }
      }
      if (!request.url.includes("?")) {
        publicLeaseKey = buildPublicLeaseKey(method, request.url, sanitizedHeaders);
        const hit = tryConsumeLease(publicLeaseKey, now);
        if (hit) {
          pendingLocalAllows += 1;
          return {
            action: "allow",
            peerIp,
            observe: hit.stripHeaders
              ? { report: false, stripHeaders: hit.stripHeaders }
              : { report: false },
            leased: true,
            leaseKey: publicLeaseKey,
            localAuthKey: authKey,
          };
        }
      }
    }

    // Read inspectable request body once (shared by local template pre-screen and remote fallback).
    let rawBody: string | undefined = bodyText;
    let bodyReadAttempted = bodyText !== undefined;
    let bodyWasTruncated = false;
    const ensureRawBody = async (): Promise<string | undefined> => {
      if (bodyReadAttempted) return rawBody;
      bodyReadAttempted = true;
      if (inspectBodiesEnabled && isInspectableContentType(request)) {
        try {
          const rawLen = request.headers.get("content-length");
          const declaredLen = rawLen !== null ? Number(rawLen) : Number.NaN;
          const declaredOverLimit =
            Number.isFinite(declaredLen) && declaredLen > maxInspectBodyBytes;
          const clonedBody = request.clone().body;
          if (clonedBody) {
            const read = await readStreamBounded(
              clonedBody,
              maxInspectBodyBytes + 1,
              true,
            );
            if (read !== undefined) {
              if (declaredOverLimit || read.length > maxInspectBodyBytes) {
                bodyWasTruncated = true;
                rawBody = read.slice(0, maxInspectBodyBytes);
              } else {
                rawBody = read;
              }
            }
          }
        } catch {
          rawBody = undefined;
        }
      }
      return rawBody;
    };

    // Server-governed route-template lease gate: handles parameterized GETs,
    // authenticated API mutations, and telemetry POSTs locally in <0.1ms once
    // the server has vetted the client and learned the route template.
    let localIdHint: LocalIdHint | undefined;
    let requestIdsForRecord: readonly string[] = [];
    const norm = localCacheEnabled ? normalizeLocalPath(request.url) : undefined;

    if (localCacheEnabled && norm && !norm.anomalous) {
      const matchedPolicy = !peerHot && !disqualifyingHeaders
        ? gate.matchTemplatePolicy(method, norm.host, norm.template, now)
        : undefined;

      const protocolClean =
        !meta.transport ||
        (meta.transport.httpProtocol !== "HTTP/1.0" &&
          meta.transport.tlsVersion !== "TLSv1" &&
          meta.transport.tlsVersion !== "TLSv1.1");
      const botScore = meta.transport?.botScore;
      const isDeterministicBot =
        botScore === 1 &&
        !meta.transport?.verifiedBot &&
        !meta.transport?.corporateProxy;
      const browserTransportClean =
        protocolClean &&
        (botScore === undefined ||
          botScore >= 25 ||
          Boolean(meta.transport?.verifiedBot) ||
          Boolean(meta.transport?.corporateProxy));
      const authTransportClean = protocolClean && !isDeterministicBot;

      const browserDirectEligible =
        matchedPolicy !== undefined &&
        browserTransportClean &&
        ((matchedPolicy.scope === "public" && isCleanPublicBrowserHeaders(request.headers)) ||
          ((matchedPolicy.scope === "browser" || matchedPolicy.scope === "auth") &&
            isCleanBrowserWithFetchMeta(request.headers)));

      const trustedNativeEligible =
        matchedPolicy !== undefined &&
        authTransportClean &&
        gate.isTrustedUa(request.headers.get("user-agent")) &&
        ((matchedPolicy.scope === "auth" && authKey !== "anon") ||
          ((matchedPolicy.scope === "public" || !matchedPolicy.requireAuth) &&
            (isReadMethod || matchedPolicy.inspectBody === "none")));

      const hasClientLease =
        matchedPolicy !== undefined &&
        (browserDirectEligible ||
          trustedNativeEligible ||
          (authTransportClean &&
            peerIp !== undefined &&
            gate.peekClientLease(peerIp, authKey, uaHash, now) !== undefined));

      let bodyIds: readonly string[] = [];
      let bodyHasBoundary = false;
      let bodyClean = true;
      if (!isReadMethod && (matchedPolicy !== undefined || inspectBodiesEnabled)) {
        const read = await ensureRawBody();
        const screen = screenAndExtractBody(
          request,
          read,
          matchedPolicy?.inspectBody ?? "screen",
          {
            isAuthenticated: authKey !== "anon",
            truncated: bodyWasTruncated,
          },
        );
        bodyClean = screen.clean;
        bodyIds = screen.bodyIds;
        bodyHasBoundary = screen.hasBoundaryId;
      }

      const allIds =
        bodyIds.length > 0 ? [...norm.objectIds, ...bodyIds] : norm.objectIds;
      requestIdsForRecord = allIds;
      const hasBoundary = norm.hasBoundaryId || bodyHasBoundary;
      const idCheckMode = matchedPolicy?.checkIds ?? "strict";
      const allowPublicHighEntropy =
        matchedPolicy !== undefined &&
        !matchedPolicy.requireAuth &&
        matchedPolicy.scope === "public";
      const idEval = gate.evaluateLocalIds(
        peerIp,
        authKey,
        allIds,
        hasBoundary,
        idCheckMode,
        now,
        allowPublicHighEntropy,
      );
      localIdHint = idEval.hint;

      if (
        matchedPolicy &&
        hasClientLease &&
        (!matchedPolicy.requireAuth || authKey !== "anon") &&
        bodyClean &&
        idEval.allowLocal &&
        screenHeadersAndQuery(request, request.url) &&
        (!peerIp || gate.checkIpRate(peerIp, matchedPolicy.maxRpmPerIp, now, authKey)) &&
        (isReadMethod ||
          !peerIp ||
          matchedPolicy.inspectBody === "none" ||
          gate.checkMutationBurst(peerIp, method, norm.path, rawBody, now))
      ) {
        if (
          browserDirectEligible ||
          trustedNativeEligible ||
          (peerIp !== undefined && gate.consumeClientLease(peerIp, authKey, uaHash, now))
        ) {
          if (allIds.length > 0 && authKey !== "anon") {
            gate.recordAccessedIds(peerIp, authKey, allIds, now);
          }
          pendingLocalAllows += 1;
          return {
            action: "allow",
            peerIp,
            observe: { report: false, stripHeaders: DEFAULT_STRIP_HEADERS },
            leased: true,
            extractLocalIds: matchedPolicy.extractIds,
            localAuthKey: authKey,
          };
        }
      }
    }

    let isHalfOpenProbe = false;
    if (circuitOpenUntil > 0) {
      if (now < circuitOpenUntil || halfOpenInFlight) {
        return { action: "allow" };
      }
      halfOpenInFlight = true;
      isHalfOpenProbe = true;
    }

    let body: string | undefined;
    if (inspectBodiesEnabled) {
      const read = await ensureRawBody();
      if (read !== undefined && !bodyWasTruncated) {
        body = sanitizeBodyForWire(request, read, redactBodyFields);
      }
    }

    const sanitizedUrl = sanitizeUrlForWire(request.url);
    const payload: EvaluateWireRequest = {
      v: 1,
      method,
      url: sanitizedUrl,
      headers: sanitizedHeaders,
      ...(peerIp ? { peerIp } : {}),
      ...(meta.transport ? { transport: meta.transport } : {}),
      ...(body !== undefined ? { body } : {}),
      ...(localIdHint ? { localIdHint } : {}),
      capabilities,
    };

    let wire: EvaluateWireResponse;
    try {
      const res = await fetchWithTimeout(
        fetchImpl,
        evaluateUrl,
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            authorization: authHeader,
          },
          body: JSON.stringify(payload),
        },
        timeoutMs,
      );
      if (res.status === 401 || res.status === 403) {
        recordAuthFailure(new Error(`Lookout evaluate HTTP ${res.status}`));
        return { action: "allow" };
      }
      if (!res.ok) {
        recordFailure(new Error(`Lookout evaluate HTTP ${res.status}`), isHalfOpenProbe);
        return { action: "allow" };
      }
      wire = (await res.json()) as EvaluateWireResponse;
      recordSuccess(isHalfOpenProbe);
    } catch (error) {
      recordFailure(error, isHalfOpenProbe);
      return { action: "allow" };
    }

    if (wire.action === "respond") {
      markPeerHot(peerIp, Date.now());
      const delayMs = Math.max(0, Math.min(wire.delayMs || 0, MAX_LOCAL_DELAY_MS));
      if (delayMs > 0) {
        await sleep(delayMs, request.signal);
      }
      const safeHeaders = new Headers();
      for (const [k, v] of Object.entries(wire.headers ?? {})) {
        const lower = k.toLowerCase();
        if (lower === "set-cookie") continue;
        safeHeaders.set(k, v);
      }
      safeHeaders.set("x-content-type-options", "nosniff");
      const ct = (safeHeaders.get("content-type") ?? "").toLowerCase();
      if (
        ct.includes("javascript") ||
        ct.includes("ecmascript") ||
        ct.includes("svg")
      ) {
        safeHeaders.set("content-type", "text/plain; charset=utf-8");
      } else if (ct.includes("html") || ct.includes("xml")) {
        safeHeaders.set(
          "content-security-policy",
          "sandbox; default-src 'none'; script-src 'none'",
        );
      }
      const response = new Response(wire.body, {
        status: wire.status,
        headers: safeHeaders,
      });
      return {
        action: "respond",
        decisionId: wire.decisionId,
        peerIp,
        response,
      };
    }

    const postNow = Date.now();
    if (wire.invalidatePeerIp) {
      markPeerHot(peerIp, postNow);
    } else if (localCacheEnabled) {
      if (wire.lease && leaseEligible) {
        if (wire.lease.scope === "ip_route" && ipLeaseKey) {
          storeLease(
            ipLeaseKey,
            wire.lease,
            peerIp,
            wire.observe?.stripHeaders,
            postNow,
          );
        } else if (wire.lease.scope === "public_route" && publicLeaseKey) {
          storeLease(
            publicLeaseKey,
            wire.lease,
            undefined,
            wire.observe?.stripHeaders,
            postNow,
          );
        }
      }
      if (wire.clientLease && peerIp && !disqualifyingHeaders) {
        gate.storeClientLease(peerIp, authKey, uaHash, wire.clientLease, postNow);
      }
      if (wire.templatePolicy) {
        gate.storeTemplatePolicy(wire.templatePolicy, postNow);
      }
      if (wire.trustedUaHash) {
        gate.storeTrustedUaHash(wire.trustedUaHash);
      }
      if (requestIdsForRecord.length > 0 && authKey !== "anon") {
        gate.recordAccessedIds(peerIp, authKey, requestIdsForRecord, postNow);
      }
      if (
        lastSyncAt === 0 ||
        ((!hasCompletedSync || !gate.hasTemplates()) && postNow - lastSyncAt >= BOOTSTRAP_RETRY_MS)
      ) {
        maybeScheduleSync(postNow, meta.waitUntil, true);
      }
    }

    return {
      action: "allow",
      decisionId: wire.decisionId,
      peerIp,
      observe: wire.observe,
      localAuthKey: authKey,
    };
  }

  async function observe(
    evaluation: LookoutEvaluation,
    _request: Request,
    response: Response,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<Response> {
    const isWebSocketUpgrade = response.status === 101;
    const contentType = response.headers.get("content-type") ?? "";
    const lowerCt = contentType.toLowerCase();

    if (evaluation.leased) {
      const now = Date.now();
      if (response.status >= 400) {
        if (evaluation.leaseKey) deleteLease(evaluation.leaseKey);
        markPeerHot(evaluation.peerIp, now, ERROR_LEASE_COOLDOWN_MS);
        return response;
      }

      const canLocalExtract =
        !isWebSocketUpgrade &&
        localCacheEnabled &&
        Boolean(evaluation.extractLocalIds) &&
        evaluation.peerIp !== undefined &&
        response.body !== null &&
        response.status >= 200 &&
        response.status < 300 &&
        (lowerCt.includes("application/json") || lowerCt.includes("text/html"));

      if (canLocalExtract) {
        const rawLen = response.headers.get("content-length");
        const contentLen = rawLen !== null ? Number(rawLen) : Number.NaN;
        if (!Number.isFinite(contentLen) || contentLen <= MAX_EXTRACT_BODY_BYTES) {
          try {
            const clonedBody = response.clone().body;
            if (clonedBody) {
              const localTask = (async () => {
                const text = await readStreamBounded(
                  clonedBody,
                  MAX_EXTRACT_BODY_BYTES,
                  true,
                );
                if (text) {
                  const ids = extractOpaqueIds(text);
                  if (ids.length > 0) {
                    gate.recordSeenIds(
                      evaluation.peerIp,
                      evaluation.localAuthKey ?? "anon",
                      ids,
                      Date.now(),
                    );
                  }
                }
              })().catch(() => {});
              if (waitUntil) waitUntil(localTask);
              else void localTask;
            }
          } catch {
            // Never affect customer traffic.
          }
        }
      }

      maybeScheduleSync(now, waitUntil);
      return response;
    }

    if (evaluation.action !== "allow" || !evaluation.decisionId) {
      return response;
    }

    const decisionId = evaluation.decisionId;
    const directive = evaluation.observe;

    const alwaysReport = directive?.report !== false;
    const reportBecauseError =
      !alwaysReport && Boolean(directive?.reportOnError) && response.status >= 400;
    const canExtractIds =
      !isWebSocketUpgrade &&
      Boolean(directive?.extractIds) &&
      response.body !== null &&
      response.status >= 200 &&
      response.status < 300 &&
      (lowerCt.includes("application/json") || lowerCt.includes("text/html"));
    const reportOnlyIfIds =
      !alwaysReport && !reportBecauseError && Boolean(directive?.reportOnIds) && canExtractIds;
    const localOnlyExtractIds =
      localCacheEnabled &&
      !alwaysReport &&
      !reportBecauseError &&
      !reportOnlyIfIds &&
      canExtractIds;

    if (alwaysReport || reportBecauseError || reportOnlyIfIds || localOnlyExtractIds) {
      // Tee the response stream synchronously before returning it to the caller,
      // then read at most MAX_EXTRACT_BODY_BYTES asynchronously inside waitUntil
      // so streamed SSR HTML and chunked JSON incur zero TTFB buffering.
      let clonedBody: ReadableStream<Uint8Array> | null = null;
      if (canExtractIds) {
        const rawLen = response.headers.get("content-length");
        const contentLen = rawLen !== null ? Number(rawLen) : Number.NaN;
        if (!Number.isFinite(contentLen) || contentLen <= MAX_EXTRACT_BODY_BYTES) {
          try {
            clonedBody = response.clone().body;
          } catch {
            clonedBody = null;
          }
        }
      }

      if (alwaysReport || reportBecauseError || clonedBody !== null) {
        const reportTask = (async () => {
          let seenIds: string[] | undefined;
          if (clonedBody) {
            const text = await readStreamBounded(
              clonedBody,
              MAX_EXTRACT_BODY_BYTES,
              true,
            );
            if (text) {
              const ids = extractOpaqueIds(text);
              if (ids.length > 0) {
                seenIds = ids;
                if (localCacheEnabled && evaluation.peerIp) {
                  gate.recordSeenIds(
                    evaluation.peerIp,
                    evaluation.localAuthKey ?? "anon",
                    ids,
                    Date.now(),
                  );
                }
              }
            }
          }
          if (localOnlyExtractIds) {
            return;
          }
          if (reportOnlyIfIds && (!seenIds || seenIds.length === 0)) {
            return;
          }
          const payload: ObserveWireRequest = {
            v: 1,
            decisionId,
            ...(evaluation.peerIp ? { peerIp: evaluation.peerIp } : {}),
            status: response.status,
            ...(contentType ? { contentType } : {}),
            ...(seenIds ? { seenIds } : {}),
          };
          await fetchWithTimeout(
            fetchImpl,
            observeUrl,
            {
              method: "POST",
              headers: {
                "content-type": "application/json",
                authorization: authHeader,
              },
              body: JSON.stringify(payload),
            },
            observeTimeoutMs,
          );
        })().catch(() => {
          // Observation is best-effort and never affects customer traffic.
        });

        if (waitUntil) {
          waitUntil(reportTask);
        } else {
          void reportTask;
        }
      }
    }

    // Never clone, wrap, or alter WebSocket 101 Switching Protocols responses.
    if (isWebSocketUpgrade) {
      return response;
    }

    if (
      augmentScannerBundles &&
      directive?.scriptHints &&
      response.status === 200 &&
      (lowerCt.includes("javascript") || lowerCt.includes("ecmascript"))
    ) {
      const safeComment = buildSafeScriptComment(directive.scriptHints);
      if (safeComment) {
        try {
          const original = await response.text();
          const headers = new Headers(response.headers);
          headers.delete("content-length");
          headers.delete("content-encoding");
          headers.delete("etag");
          headers.delete("last-modified");
          headers.set("cache-control", "private, no-store");
          return new Response(`${original}${safeComment}`, {
            status: response.status,
            statusText: response.statusText,
            headers,
          });
        } catch {
          return response;
        }
      }
    }

    if (
      directive?.setCookie &&
      directive.setCookie.startsWith(`${CONTINUITY_COOKIE}=`) &&
      !/[\r\n]/.test(directive.setCookie) &&
      response.status >= 200 &&
      response.status < 300 &&
      lowerCt.includes("text/html")
    ) {
      const headers = new Headers(response.headers);
      headers.append("set-cookie", directive.setCookie);
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    }

    return response;
  }

  async function handleFetch(
    request: Request,
    upstream: (request: Request) => Promise<Response> | Response,
    meta: LookoutRequestMeta = {},
  ): Promise<Response> {
    const evaluation = await evaluate(request, meta);
    if (evaluation.response) {
      return evaluation.response;
    }

    let forwardRequest = request;
    const stripHeaders = evaluation.observe?.stripHeaders;
    if (stripHeaders && stripHeaders.length > 0) {
      let needsStrip = false;
      for (const name of stripHeaders) {
        if (request.headers.has(name)) {
          needsStrip = true;
          break;
        }
      }
      if (needsStrip) {
        const headers = new Headers(request.headers);
        for (const name of stripHeaders) headers.delete(name);
        forwardRequest = new Request(request, { headers });
      }
    }

    const upstreamResponse = await upstream(forwardRequest);
    return observe(evaluation, request, upstreamResponse, meta.waitUntil);
  }

  return {
    evaluate,
    observe,
    handleFetch,
  };
}

export function resolveClient(
  clientOrConfig: LookoutClient | LookoutConfig,
): LookoutClient {
  return "handleFetch" in clientOrConfig
    ? clientOrConfig
    : createLookoutClient(clientOrConfig);
}
