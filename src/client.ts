import {
  authKeyFromSanitizedHeaders,
  createLocalGateState,
  isCleanBrowserWithFetchMeta,
  isCleanPublicBrowserHeaders,
  isCleanPublicMediaHeaders,
  isForgedSyntheticBrowserUa,
  isSharedSyntheticProxyIp,
  isUnambiguousAttackPath,
  normalizeLocalPath,
  screenAndExtractBody,
  screenHeadersAndQuery,
} from "./gate";
import { sha256Hex } from "./hash";
import { createRequestSampler, type RequestSampling } from "./sampling";
import type {
  ClientCapabilities,
  EvaluateWireRequest,
  EvaluateWireResponse,
  LeaseDirective,
  LocalIdHint,
  LocalMissReason,
  LookoutAlertEvent,
  LookoutRequestMeta,
  ObserveDirective,
  ObserveWireRequest,
  SyncWireRequest,
  SyncWireResponse,
  TemplatePolicyDirective,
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
  type SanitizeHeaderOptions,
} from "./redact";

export const DEFAULT_ENDPOINT = "https://edge.lookout.peaksecurity.us";

export interface LookoutConfig {
  /** Tenant API key issued by Lookout (e.g. `lk_live_...`). */
  readonly apiKey: string;
  /** Lookout Edge API base URL. Defaults to Peak's global edge endpoint. */
  readonly endpoint?: string | undefined;
  /** Fail-open timeout for `/v1/evaluate` in milliseconds. Default: 500. */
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
  /**
   * Optional exact session cookie names (or `prefix*` for chunked cookies).
   * When omitted, Lookout automatically hashes session cookies while ignoring
   * common analytics, consent, and UI preference cookies.
   */
  readonly authCookies?: readonly string[] | undefined;
  /** Optional custom authentication header names (e.g. `["x-hq-key"]`) hashed locally. */
  readonly authHeaders?: readonly string[] | undefined;
  /**
   * Optional path prefixes where authenticated users legitimately submit code,
   * HTML, SQL, or shell prose (e.g. `["/v1/chat", "/v1/speech/tts"]`).
   */
  readonly prosePaths?: readonly string[] | undefined;
  /** Enable server-governed local fast-path leases and template caching. Default: true. */
  readonly localCache?: boolean | undefined;
  /** Share synced policy snapshots across isolates in the same edge PoP via Cache API when available. Default: true. */
  readonly edgeCache?: boolean | undefined;
  /** Instant local kill switch. Set `false` or return `false` to pass all traffic through. */
  readonly enabled?: boolean | (() => boolean) | undefined;
  /** Custom Fetch implementation (e.g. Cloudflare Service Binding or test harness). */
  readonly fetch?: ((input: string | URL | Request, init?: RequestInit) => Promise<Response>) | undefined;
  /** Origin request metadata. Defaults to local logging at rate 1. Set rate 0 to disable. */
  readonly requestSampling?: RequestSampling | undefined;
  /** Optional hook notified asynchronously (deduped per peer IP) on canary traps and high-confidence blocks. */
  readonly onAlert?: ((event: LookoutAlertEvent) => void | Promise<void>) | undefined;
  /** Optional Slack/webhook URL notified asynchronously (deduped per peer IP) on canary traps and high-confidence blocks. */
  readonly alertWebhookUrl?: string | undefined;
  /** Optional hook notified when the SDK fails open on a transport error. */
  readonly onError?: ((error: unknown) => void) | undefined;
  /** @internal Adapter-supplied observation capabilities. */
  readonly _adapterCapabilities?: {
    readonly observeStatus?: boolean | undefined;
    readonly observeBody?: boolean | undefined;
  } | undefined;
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
  readonly reportOn4xx?: boolean | undefined;
  readonly localAuthKey?: string | undefined;
  readonly pendingAccessedIds?: readonly string[] | undefined;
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

interface EdgeCacheLike {
  match(request: Request): Promise<Response | undefined>;
  put(request: Request, response: Response): Promise<void>;
  delete(request: Request): Promise<boolean>;
}

interface EdgeCacheStorageLike {
  readonly default?: EdgeCacheLike | undefined;
  open?(cacheName: string): Promise<EdgeCacheLike>;
}

interface CachedEdgePolicy {
  readonly v: 1;
  readonly fetchedAt: number;
  readonly ttlSec: number;
  readonly policyVersion: number;
  readonly mode?: "observe" | "enforce" | undefined;
  readonly hotIpHashes?: readonly string[] | undefined;
  readonly templates?: readonly TemplatePolicyDirective[] | undefined;
  readonly trustedUaHashes?: readonly string[] | undefined;
}

const MAX_LOCAL_DELAY_MS = 5_000;
const MAX_EXTRACT_BODY_BYTES = 131_072;
const MAX_MULTIPART_PREFIX_BYTES = 4_096;
const MAX_LOCAL_LEASES = 2_048;
const MAX_LEASE_TTL_SEC = 60;
const MAX_LEASE_HITS = 32;
const MAX_HOT_PEER_IPS = 1_024;
const HOT_PEER_IP_TTL_MS = 60_000;
const ERROR_LEASE_COOLDOWN_MS = 30_000;
const AUTH_ERROR_LEASE_COOLDOWN_MS = 120_000;
const CB_WINDOW_SIZE = 20;
const CB_MIN_SAMPLES = 10;
const CB_ERROR_RATE_THRESHOLD = 0.4;
const CB_WINDOW_IDLE_RESET_MS = 30_000;
const AUTH_ERROR_COOLDOWN_MS = 300_000;
const SYNC_INTERVAL_MS = 600_000;
const HOT_SYNC_INTERVAL_MS = 300_000;
const SYNC_JITTER_MS = 60_000;
const EDGE_CACHE_READ_MS = 120_000;
const EDGE_CACHE_JITTER_MS = 15_000;
const EDGE_CACHE_QUIET_TTL_SEC = 600;
const EDGE_CACHE_HOT_TTL_SEC = 300;
const EDGE_CACHE_WRITE_THROTTLE_MS = 15_000;
const EDGE_CACHE_NAME = "lookout:policy:v1";
const BOOTSTRAP_RETRY_MS = 30_000;
const TELEMETRY_FLUSH_ALLOWS = 500;
const NO_TPL_HEAL_THRESHOLD = 12;
const NO_TPL_HEAL_COOLDOWN_MS = 30_000;
const NO_TPL_FULL_RESYNC_COOLDOWN_MS = 300_000;
const MAX_CACHED_EDGE_TEMPLATES = 2_048;
const ALERT_DEDUPE_TTL_MS = 900_000;
const MAX_ALERT_DEDUPE = 512;
const DEFAULT_STRIP_HEADERS = ["x-lookout-assessor-token", "x-edge-assessor-token"] as const;

function originFromUrl(rawUrl: string): string | undefined {
  const m = /^(https?:\/\/[^/?#]+)/i.exec(rawUrl);
  return m?.[1];
}

function pathnameFromUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).pathname;
  } catch {
    return "/";
  }
}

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

function extractMultipartSafeText(prefix: string): string | undefined {
  if (!prefix) return undefined;
  const parts: string[] = [];
  const headerMatches = prefix.matchAll(/content-disposition\s*:[^\r\n]{1,512}/gi);
  for (const match of headerMatches) {
    const line = match[0];
    if (/filename\*?=/i.test(line)) {
      parts.push(line);
      continue;
    }
    if (match.index !== undefined) {
      const after = prefix.slice(match.index + line.length, match.index + line.length + 1024);
      const sep = after.indexOf("\r\n\r\n");
      const sepLen = sep >= 0 ? 4 : 2;
      const altSep = sep >= 0 ? sep : after.indexOf("\n\n");
      if (altSep >= 0) {
        const val = after.slice(altSep + sepLen).split(/\r?\n--/, 1)[0]?.trim() ?? "";
        parts.push(val ? `${line}\n${val}` : line);
      } else {
        parts.push(line);
      }
    }
  }
  return parts.length > 0 ? parts.join("\n") : undefined;
}

function isInspectableContentType(request: Request, maxInspectBodyBytes: number): boolean {
  if (request.method === "GET" || request.method === "HEAD" || request.body === null) {
    return false;
  }
  const contentType = (request.headers.get("content-type") ?? "").trim().toLowerCase();
  if (
    contentType.includes("json") ||
    contentType.includes("x-www-form-urlencoded") ||
    contentType.includes("graphql") ||
    contentType.includes("xml") ||
    contentType.includes("text/plain")
  ) {
    return true;
  }
  if (contentType === "") {
    const rawLen = request.headers.get("content-length");
    if (rawLen === null) return true;
    const declaredLen = Number(rawLen);
    return Number.isFinite(declaredLen) && declaredLen >= 0 && declaredLen <= maxInspectBodyBytes;
  }
  return false;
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
    headers["x-lookout-custom-auth"] ?? "",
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
  const timeoutMs = config.timeoutMs ?? 500;
  const observeTimeoutMs = config.observeTimeoutMs ?? 1_500;
  const cbThreshold = config.circuitBreakerThreshold ?? 5;
  const cbCooldownMs = config.circuitBreakerCooldownMs ?? 15_000;
  const trustProxy = config.trustProxy ?? false;
  const maxInspectBodyBytes = config.maxInspectBodyBytes ?? 32_768;
  const inspectBodiesEnabled = config.inspectBodies ?? true;
  const redactBodyFields = config.redactBodyFields;
  const augmentScannerBundles = config.augmentScannerBundles ?? false;
  const skipPaths = config.skipPaths ?? [];
  const prosePaths = config.prosePaths ?? [];
  const sanitizeHeaderOptions: SanitizeHeaderOptions | undefined =
    (config.authCookies && config.authCookies.length > 0) ||
    (config.authHeaders && config.authHeaders.length > 0)
      ? {
          authCookies: config.authCookies,
          authHeaders:
            config.authHeaders && config.authHeaders.length > 0
              ? new Set(config.authHeaders.map((h) => h.trim().toLowerCase()).filter(Boolean))
              : undefined,
        }
      : undefined;
  const sampleRequest = createRequestSampler(config.requestSampling);
  const localCacheEnabled = config.localCache ?? true;
  const edgeCacheEnabled = config.edgeCache ?? true;
  const fetchImpl = config.fetch ?? ((input, init) => fetch(input, init));
  const authHeader = `Bearer ${config.apiKey.trim()}`;
  const policyCacheKey = sha256Hex(`lookout:policy:v1:${endpoint}:${config.apiKey.trim()}`, 24);
  const adapterCaps = config._adapterCapabilities;
  const capabilities: ClientCapabilities = {
    conditionalObserve: true,
    localLease: localCacheEnabled,
    ...(localCacheEnabled ? { templateLease: true, localIdTracking: true } : {}),
    ...(augmentScannerBundles ? { scriptHints: true } : {}),
    ...(adapterCaps?.observeStatus !== undefined
      ? { observeStatus: adapterCaps.observeStatus }
      : {}),
    ...(adapterCaps?.observeBody !== undefined
      ? { observeBody: adapterCaps.observeBody }
      : {}),
  };

  // Brownout-aware circuit breaker: trips on consecutive errors OR >=40% failure
  // rate across recent samples, and recovers via a single half-open probe so a
  // high-RPS Worker never stampedes a recovering backend.
  let consecutiveFailures = 0;
  let circuitOpenUntil = 0;
  let authCircuitOpenUntil = 0;
  let halfOpenInFlight = false;
  let lastOutcomeAt = 0;
  const recentOutcomes: boolean[] = [];
  let recentFailureCount = 0;

  // Bounded server-governed local fast-path leases + template gate + hot-IP table.
  const leaseCache = new Map<string, LocalLeaseEntry>();
  const peerLeaseKeys = new Map<string, Set<string>>();
  const hotPeerIps = new Map<string, number>();
  const gate = createLocalGateState();
  const recentAlerts = new Map<string, number>();
  let pendingLocalAllows = 0;
  let lastSyncAt = 0;
  let lastRemoteSyncAt = 0;
  let syncInFlight = false;
  let hasCompletedSync = false;
  let lastOrigin: string | undefined;
  let lastEdgeHydrateMissAt = 0;
  let edgeHydrateInFlight = 0;
  let knownMode: "observe" | "enforce" | undefined;
  let lastEdgeWriteAt = 0;
  let noTplMisses = 0;
  let lastNoTplHealAt = 0;
  let lastFullResyncAt = 0;
  const syncJitterMs = Math.floor(Math.random() * SYNC_JITTER_MS);
  const edgeReadJitterMs = Math.floor(Math.random() * EDGE_CACHE_JITTER_MS);

  function getEdgeCacheStorage(): EdgeCacheStorageLike | undefined {
    if (!edgeCacheEnabled || !localCacheEnabled) return undefined;
    const maybe = (globalThis as { caches?: EdgeCacheStorageLike }).caches;
    if (!maybe || (!maybe.default && typeof maybe.open !== "function")) return undefined;
    return maybe;
  }

  /**
   * Resolves the edge Cache handle strictly inside the calling request's async
   * context. Never caches a `Promise` or `Cache` handle across requests so
   * edge runtimes with strict per-request I/O isolation (e.g. Cloudflare
   * Workers `workerd`) never encounter cross-request promise resolution errors.
   */
  async function resolveEdgeCache(): Promise<EdgeCacheLike | undefined> {
    const storage = getEdgeCacheStorage();
    if (!storage) return undefined;
    if (storage.default) return storage.default;
    if (typeof storage.open === "function") {
      return storage.open(EDGE_CACHE_NAME).catch(() => undefined);
    }
    return undefined;
  }

  function policyCacheRequest(origin: string): Request {
    return new Request(`${origin}/__lk_policy_v1/${policyCacheKey}`, {
      method: "GET",
    });
  }

  async function readEdgePolicyCache(origin: string): Promise<CachedEdgePolicy | undefined> {
    try {
      const cache = await resolveEdgeCache();
      if (!cache) return undefined;
      const hit = await cache.match(policyCacheRequest(origin));
      if (!hit || !hit.ok) return undefined;
      const data = (await hit.json()) as CachedEdgePolicy;
      if (!data || data.v !== 1 || typeof data.policyVersion !== "number") return undefined;
      return data;
    } catch {
      return undefined;
    }
  }

  async function writeEdgePolicyCache(
    origin: string,
    snapshot: CachedEdgePolicy,
  ): Promise<void> {
    if (
      (!snapshot.templates || snapshot.templates.length === 0) &&
      (!snapshot.trustedUaHashes || snapshot.trustedUaHashes.length === 0) &&
      !snapshot.mode
    ) {
      return;
    }
    try {
      const cache = await resolveEdgeCache();
      if (!cache) return;
      const ttl = Math.max(1, Math.min(snapshot.ttlSec || EDGE_CACHE_QUIET_TTL_SEC, 600));
      const res = new Response(JSON.stringify(snapshot), {
        status: 200,
        headers: {
          "content-type": "application/json; charset=utf-8",
          "cache-control": `public, max-age=${ttl}`,
        },
      });
      await cache.put(policyCacheRequest(origin), res);
      lastEdgeHydrateMissAt = 0;
    } catch {
      // Edge cache writes are best-effort and never impact customer traffic.
    }
  }

  async function mergeAndWriteEdgePolicyCache(
    origin: string,
    snapshot: CachedEdgePolicy,
    now: number,
    authoritativeHotIps = false,
  ): Promise<void> {
    try {
      const existing = await readEdgePolicyCache(origin);
      const existingValid =
        existing !== undefined &&
        now - existing.fetchedAt < Math.max(1, existing.ttlSec || EDGE_CACHE_QUIET_TTL_SEC) * 1_000;
      const mergedTemplatesMap = new Map<string, TemplatePolicyDirective>();
      if (existingValid && existing.templates) {
        for (const tpl of existing.templates) {
          if (!tpl.method || !tpl.template) continue;
          const k = `${tpl.method.toUpperCase()} ${(tpl.host ?? "").toLowerCase()}${tpl.template}`;
          mergedTemplatesMap.set(k, tpl);
        }
      }
      if (snapshot.templates) {
        for (const tpl of snapshot.templates) {
          if (!tpl.method || !tpl.template) continue;
          const k = `${tpl.method.toUpperCase()} ${(tpl.host ?? "").toLowerCase()}${tpl.template}`;
          if (mergedTemplatesMap.has(k)) mergedTemplatesMap.delete(k);
          mergedTemplatesMap.set(k, tpl);
        }
      }
      let mergedTemplates = [...mergedTemplatesMap.values()];
      if (mergedTemplates.length > MAX_CACHED_EDGE_TEMPLATES) {
        mergedTemplates = mergedTemplates.slice(-MAX_CACHED_EDGE_TEMPLATES);
      }

      const mergedTrustedUas = new Set<string>();
      if (existingValid && existing.trustedUaHashes) {
        for (const h of existing.trustedUaHashes) {
          if (h && mergedTrustedUas.size < 256) mergedTrustedUas.add(h);
        }
      }
      if (snapshot.trustedUaHashes) {
        for (const h of snapshot.trustedUaHashes) {
          if (h && mergedTrustedUas.size < 256) mergedTrustedUas.add(h);
        }
      }

      let mergedHotIps: readonly string[] | undefined;
      if (authoritativeHotIps) {
        mergedHotIps = snapshot.hotIpHashes ?? [];
      } else {
        const hotSet = new Set<string>(existingValid ? (existing.hotIpHashes ?? []) : []);
        for (const h of snapshot.hotIpHashes ?? []) hotSet.add(h);
        mergedHotIps = [...hotSet].slice(-512);
      }

      const mergedVersion = Math.max(
        existingValid ? existing.policyVersion : 0,
        snapshot.policyVersion,
      );

      if (existingValid && (existing.templates?.length || existing.trustedUaHashes?.length)) {
        gate.applySync(
          mergedVersion,
          undefined,
          existing.templates,
          existing.trustedUaHashes,
          now,
        );
      }

      const mergedMode = snapshot.mode ?? (existingValid ? existing.mode : undefined) ?? knownMode;

      await writeEdgePolicyCache(origin, {
        v: 1,
        fetchedAt: now,
        ttlSec:
          mergedHotIps && mergedHotIps.length > 0
            ? EDGE_CACHE_HOT_TTL_SEC
            : snapshot.ttlSec || EDGE_CACHE_QUIET_TTL_SEC,
        policyVersion: mergedVersion,
        ...(mergedMode ? { mode: mergedMode } : {}),
        hotIpHashes: mergedHotIps,
        templates: mergedTemplates,
        trustedUaHashes: [...mergedTrustedUas],
      });
    } catch {
      // Edge cache merges are best-effort and never impact customer traffic.
    }
  }

  async function deleteEdgePolicyCache(origin: string): Promise<void> {
    try {
      const cache = await resolveEdgeCache();
      if (!cache) return;
      await cache.delete(policyCacheRequest(origin));
    } catch {
      // Best-effort invalidation.
    }
  }

  async function propagateHotIpToEdgeCache(
    origin: string,
    peerIp: string | undefined,
    now: number,
  ): Promise<void> {
    if (isSharedSyntheticProxyIp(peerIp)) return;
    const alreadySynced = gate.isSyncedHotIp(peerIp);
    const ipHash = gate.addSyncedHotIp(peerIp);
    if (!ipHash) {
      if (hasCompletedSync) {
        await deleteEdgePolicyCache(origin);
      }
      return;
    }
    if (alreadySynced) return;
    try {
      const existing = await readEdgePolicyCache(origin);
      const templates =
        existing?.templates && existing.templates.length > 0
          ? existing.templates
          : gate.exportTemplates(now);
      const trustedUaHashes =
        existing?.trustedUaHashes && existing.trustedUaHashes.length > 0
          ? existing.trustedUaHashes
          : gate.exportTrustedUaHashes();
      const effectiveMode = knownMode ?? existing?.mode;
      if (templates.length === 0 && trustedUaHashes.length === 0 && !effectiveMode) {
        if (existing) {
          await deleteEdgePolicyCache(origin);
        }
        return;
      }
      const mergedHot = new Set<string>(existing?.hotIpHashes ?? gate.exportSyncedHotIpHashes());
      mergedHot.add(ipHash);
      const hotList = [...mergedHot].slice(-512);
      await writeEdgePolicyCache(origin, {
        v: 1,
        fetchedAt: now,
        ttlSec: EDGE_CACHE_HOT_TTL_SEC,
        policyVersion: existing?.policyVersion ?? (gate.knownPolicyVersion() || 1),
        ...(effectiveMode ? { mode: effectiveMode } : {}),
        hotIpHashes: hotList,
        templates,
        trustedUaHashes,
      });
    } catch {
      if (hasCompletedSync) {
        await deleteEdgePolicyCache(origin);
      }
    }
  }

  function tryApplyEdgePolicy(cached: CachedEdgePolicy | undefined, now: number): boolean {
    if (!cached) return false;
    const ttlMs = Math.max(1, cached.ttlSec || EDGE_CACHE_QUIET_TTL_SEC) * 1_000;
    if (now - cached.fetchedAt >= ttlMs) return false;
    if (cached.mode === "enforce" || cached.mode === "observe") {
      knownMode = cached.mode;
    }
    if (
      (!cached.templates || cached.templates.length === 0) &&
      (!cached.trustedUaHashes || cached.trustedUaHashes.length === 0)
    ) {
      if (cached.hotIpHashes && cached.hotIpHashes.length > 0) {
        gate.applySync(cached.policyVersion, cached.hotIpHashes, undefined, undefined, now);
      }
      return false;
    }
    hasCompletedSync = true;
    gate.applySync(
      cached.policyVersion,
      cached.hotIpHashes,
      cached.templates,
      cached.trustedUaHashes,
      now,
    );
    return true;
  }

  async function hydrateFromEdgeCache(origin: string, now: number): Promise<boolean> {
    if (!getEdgeCacheStorage()) return false;
    if (hasCompletedSync) return true;
    if (now - lastEdgeHydrateMissAt < BOOTSTRAP_RETRY_MS) return false;
    if (edgeHydrateInFlight >= 12) return false;
    edgeHydrateInFlight += 1;
    try {
      const cached = await readEdgePolicyCache(origin);
      const curNow = Date.now();
      if (!tryApplyEdgePolicy(cached, curNow)) {
        lastEdgeHydrateMissAt = curNow;
        return false;
      }
      lastSyncAt = curNow;
      if (lastRemoteSyncAt === 0) lastRemoteSyncAt = curNow;
      return true;
    } catch {
      lastEdgeHydrateMissAt = Date.now();
      return false;
    } finally {
      edgeHydrateInFlight = Math.max(0, edgeHydrateInFlight - 1);
    }
  }

  function scheduleTask(
    task: Promise<unknown>,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): void {
    if (waitUntil) {
      waitUntil(task);
    } else {
      void task;
    }
  }

  function isEnabled(): boolean {
    if (typeof config.enabled === "function") return config.enabled();
    return config.enabled ?? true;
  }

  function matchesProsePath(pathname: string): boolean {
    if (prosePaths.length === 0) return false;
    return prosePaths.some((prefix) => pathname.startsWith(prefix));
  }

  function dispatchAlertIfNeeded(
    peerIp: string | undefined,
    method: string,
    path: string,
    status: number,
    alert: { readonly severity: "high" | "critical"; readonly kind: "canary" | "probe" | "attack" },
    now: number,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): void {
    if (!config.onAlert && !config.alertWebhookUrl) return;
    const dedupeKey = `${peerIp ?? "anon"}:${alert.kind}`;
    const prevAt = recentAlerts.get(dedupeKey);
    if (prevAt !== undefined && now - prevAt < ALERT_DEDUPE_TTL_MS) return;
    if (recentAlerts.size >= MAX_ALERT_DEDUPE) {
      const oldest = recentAlerts.keys().next().value;
      if (oldest !== undefined) recentAlerts.delete(oldest);
    }
    recentAlerts.set(dedupeKey, now);

    const event: LookoutAlertEvent = {
      severity: alert.severity,
      kind: alert.kind,
      method,
      path,
      status,
      timestamp: new Date(now).toISOString(),
    };
    const task = (async () => {
      if (config.onAlert) {
        try {
          await config.onAlert(event);
        } catch {
          // Alert callbacks must never impact customer traffic.
        }
      }
      if (config.alertWebhookUrl) {
        try {
          await fetchWithTimeout(
            fetchImpl,
            config.alertWebhookUrl,
            {
              method: "POST",
              headers: { "content-type": "application/json" },
              body: JSON.stringify({
                text: `[Lookout ${event.severity.toUpperCase()}] ${event.kind} blocked: ${event.method} ${event.path} (${event.status})`,
                ...event,
              }),
            },
            observeTimeoutMs,
          );
        } catch {
          // Webhook delivery is best-effort.
        }
      }
    })();
    scheduleTask(task, waitUntil);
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
    const now = Date.now();
    const cooldownMs = Math.max(cbCooldownMs, AUTH_ERROR_COOLDOWN_MS);
    authCircuitOpenUntil = now + cooldownMs;
    openCircuit(now, cooldownMs);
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
    authCircuitOpenUntil = 0;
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
    if (!peerIp || isSharedSyntheticProxyIp(peerIp)) return false;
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
    if (!peerIp || isSharedSyntheticProxyIp(peerIp)) return;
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
    requestOrigin?: string,
    forceFullRemote = false,
  ): void {
    if (requestOrigin) lastOrigin = requestOrigin;
    const effectiveOrigin = requestOrigin ?? lastOrigin;
    const useEdgeCache = Boolean(effectiveOrigin && getEdgeCacheStorage());
    const remoteIntervalMs =
      (gate.hasSyncedHotIps() ? HOT_SYNC_INTERVAL_MS : SYNC_INTERVAL_MS) + syncJitterMs;
    const needsTelemetryFlush =
      hasCompletedSync &&
      pendingLocalAllows > 0 &&
      (pendingLocalAllows >= TELEMETRY_FLUSH_ALLOWS ||
        now - lastRemoteSyncAt >= remoteIntervalMs);
    const intervalMs =
      hasCompletedSync && gate.hasTemplates()
        ? useEdgeCache
          ? EDGE_CACHE_READ_MS + edgeReadJitterMs
          : remoteIntervalMs
        : BOOTSTRAP_RETRY_MS;
    if (
      !localCacheEnabled ||
      syncInFlight ||
      circuitOpenUntil > now ||
      (!forceBootstrap &&
        !forceFullRemote &&
        !needsTelemetryFlush &&
        (pendingLocalAllows <= 0 || now - lastSyncAt < intervalMs))
    ) {
      return;
    }
    lastSyncAt = now;
    syncInFlight = true;

    const syncTask = (async () => {
      try {
        if (
          useEdgeCache &&
          effectiveOrigin &&
          !needsTelemetryFlush &&
          !forceFullRemote &&
          (!forceBootstrap || hasCompletedSync)
        ) {
          const cached = await readEdgePolicyCache(effectiveOrigin);
          if (tryApplyEdgePolicy(cached, Date.now())) {
            return;
          }
        }

        const batchAllows = pendingLocalAllows;
        pendingLocalAllows = 0;
        lastRemoteSyncAt = Date.now();
        if (forceFullRemote) lastFullResyncAt = lastRemoteSyncAt;
        const reqBody: SyncWireRequest = {
          v: 1,
          localAllows: batchAllows,
          knownPolicyVersion: forceFullRemote ? 0 : gate.knownPolicyVersion(),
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
            const appliedAt = Date.now();
            hasCompletedSync = true;
            if (data.mode === "enforce" || data.mode === "observe") {
              knownMode = data.mode;
            }
            if (data.templates && data.templates.length > 0) {
              noTplMisses = 0;
            }
            gate.applySync(
              data.policyVersion,
              data.hotIpHashes,
              data.templates,
              data.trustedUaHashes,
              appliedAt,
            );
            if (useEdgeCache && effectiveOrigin) {
              const hotHashes = data.hotIpHashes ?? [];
              const ttlSec =
                hotHashes.length > 0 ? EDGE_CACHE_HOT_TTL_SEC : EDGE_CACHE_QUIET_TTL_SEC;
              const templates = data.templates ?? gate.exportTemplates(appliedAt);
              const trustedUas = data.trustedUaHashes ?? gate.exportTrustedUaHashes();
              await mergeAndWriteEdgePolicyCache(
                effectiveOrigin,
                {
                  v: 1,
                  fetchedAt: appliedAt,
                  ttlSec,
                  policyVersion: data.policyVersion,
                  ...(knownMode ? { mode: knownMode } : {}),
                  hotIpHashes: hotHashes,
                  templates,
                  trustedUaHashes: trustedUas,
                },
                appliedAt,
                true,
              );
            }
          }
        }
      } catch {
        // Sync is best-effort and never impacts customer traffic.
      } finally {
        syncInFlight = false;
      }
    })();

    scheduleTask(syncTask, waitUntil);
  }

  async function evaluate(
    request: Request,
    meta: LookoutRequestMeta = {},
    bodyText?: string,
  ): Promise<LookoutEvaluation> {
    if (!isEnabled()) return { action: "allow" };
    const now = Date.now();
    if (authCircuitOpenUntil > 0 && now < authCircuitOpenUntil) {
      return { action: "allow" };
    }
    if (
      isCorsPreflightRequest(request, trustProxy) ||
      isStaticMediaRequest(request, trustProxy) ||
      matchesSkipPath(request.url) ||
      pathnameFromUrl(request.url).startsWith("/__lk_policy_v1/")
    ) {
      return { action: "allow" };
    }

    const requestOrigin = originFromUrl(request.url);
    if (requestOrigin) lastOrigin = requestOrigin;
    const method = request.method.toUpperCase();
    const isReadMethod = method === "GET" || method === "HEAD";
    const peerIp = meta.peerIp?.trim() || undefined;
    const isHardProbe = isUnambiguousAttackPath(request.url);
    const norm = localCacheEnabled ? normalizeLocalPath(request.url) : undefined;
    const disqualifyingHeaders = hasLeaseDisqualifyingHeaders(request.headers, trustProxy);
    const preHydrateHot = isPeerHot(peerIp, now);
    if (
      localCacheEnabled &&
      edgeCacheEnabled &&
      !hasCompletedSync &&
      requestOrigin &&
      ((!norm?.anomalous && !preHydrateHot && !disqualifyingHeaders) ||
        (knownMode === undefined && edgeHydrateInFlight === 0))
    ) {
      await hydrateFromEdgeCache(requestOrigin, now);
    }
    const peerHot = isPeerHot(peerIp, now);
    const leaseEligible = localCacheEnabled && isReadMethod && !disqualifyingHeaders && !peerHot;

    const sanitizedHeaders = buildSanitizedHeaders(
      request.headers,
      trustProxy,
      sanitizeHeaderOptions,
    );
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
      if (inspectBodiesEnabled && request.method !== "GET" && request.method !== "HEAD" && request.body !== null) {
        const reqCtLower = (request.headers.get("content-type") ?? "").toLowerCase();
        if (reqCtLower.includes("multipart")) {
          try {
            const clonedBody = request.clone().body;
            if (clonedBody) {
              const prefix = await readStreamBounded(
                clonedBody,
                MAX_MULTIPART_PREFIX_BYTES,
                true,
              );
              if (prefix !== undefined) {
                rawBody = extractMultipartSafeText(prefix);
              }
            }
          } catch {
            rawBody = undefined;
          }
          return rawBody;
        }
      }
      if (inspectBodiesEnabled && isInspectableContentType(request, maxInspectBodyBytes)) {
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
    let localMissReason: LocalMissReason | undefined = localCacheEnabled
      ? undefined
      : "disabled";

    if (localCacheEnabled && (!norm || norm.anomalous)) {
      localMissReason = "anom";
    } else if (localCacheEnabled && norm && !norm.anomalous) {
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
        (authKey !== "anon" ? authTransportClean : browserTransportClean) &&
        ((matchedPolicy.scope === "public" && isCleanPublicBrowserHeaders(request.headers)) ||
          ((matchedPolicy.scope === "browser" || matchedPolicy.scope === "auth") &&
            isCleanBrowserWithFetchMeta(request.headers, authKey !== "anon")));

      const rawUa = request.headers.get("user-agent") ?? "";
      const isMozillaUa = /^mozilla\/\d+\.\d+/i.test(rawUa.trim());
      const trustedNativeEligible =
        matchedPolicy !== undefined &&
        authTransportClean &&
        !isForgedSyntheticBrowserUa(rawUa) &&
        gate.isTrustedUa(rawUa) &&
        (!isMozillaUa ||
          (Boolean(request.headers.get("accept-language")) &&
            (authKey !== "anon" || matchedPolicy.scope === "public"))) &&
        ((matchedPolicy.scope === "auth" && (authKey !== "anon" || !matchedPolicy.requireAuth)) ||
          ((matchedPolicy.scope === "public" || !matchedPolicy.requireAuth) &&
            (isReadMethod || matchedPolicy.inspectBody === "none")));

      const emptyUaPublicReadEligible =
        matchedPolicy !== undefined &&
        matchedPolicy.scope === "public" &&
        !matchedPolicy.requireAuth &&
        matchedPolicy.checkIds === "none" &&
        isReadMethod &&
        authTransportClean &&
        rawUa.trim() === "";

      const mediaReadEligible =
        matchedPolicy !== undefined &&
        matchedPolicy.scope === "public" &&
        !matchedPolicy.requireAuth &&
        matchedPolicy.checkIds === "media" &&
        isReadMethod &&
        authTransportClean &&
        isCleanPublicMediaHeaders(request.headers);

      const verifiedBotEligible =
        matchedPolicy !== undefined &&
        matchedPolicy.scope === "public" &&
        !matchedPolicy.requireAuth &&
        isReadMethod &&
        protocolClean &&
        Boolean(meta.transport?.verifiedBot);

      const hasClientLease =
        matchedPolicy !== undefined &&
        (browserDirectEligible ||
          trustedNativeEligible ||
          emptyUaPublicReadEligible ||
          mediaReadEligible ||
          verifiedBotEligible ||
          (authTransportClean &&
            peerIp !== undefined &&
            gate.peekClientLease(peerIp, authKey, uaHash, now) !== undefined));

      let bodyIds: readonly string[] = [];
      let bodyHasBoundary = false;
      let bodyClean = true;
      let bodyHadProseMatch = false;
      let bodyForBurst: string | undefined = rawBody;
      if (!isReadMethod && (matchedPolicy !== undefined || inspectBodiesEnabled)) {
        const reqCt = (request.headers.get("content-type") ?? "").toLowerCase();
        let bodyForScreen: string | undefined;
        if (
          matchedPolicy !== undefined &&
          reqCt.includes("multipart") &&
          authKey !== "anon" &&
          request.body !== null
        ) {
          try {
            const clonedBody = request.clone().body;
            if (clonedBody) {
              bodyForScreen = await readStreamBounded(
                clonedBody,
                MAX_MULTIPART_PREFIX_BYTES,
                true,
              );
            }
          } catch {
            bodyForScreen = undefined;
          }
        } else {
          bodyForScreen = await ensureRawBody();
        }
        bodyForBurst = bodyForScreen;
        const screen = screenAndExtractBody(
          request,
          bodyForScreen,
          matchedPolicy?.inspectBody ?? "screen",
          {
            isAuthenticated: authKey !== "anon",
            truncated: bodyWasTruncated,
            isProseRoute: matchesProsePath(norm.path),
            requestHost: norm.host,
          },
        );
        bodyClean = screen.clean;
        bodyIds = screen.bodyIds;
        bodyHasBoundary = screen.hasBoundaryId;
        bodyHadProseMatch = Boolean(screen.hadProseMatch);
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
        norm.template,
      );
      localIdHint = idEval.hint;

      const directEligible =
        browserDirectEligible ||
        trustedNativeEligible ||
        emptyUaPublicReadEligible ||
        mediaReadEligible ||
        verifiedBotEligible;
      const effectiveMaxRpm =
        matchedPolicy !== undefined &&
        emptyUaPublicReadEligible &&
        !browserDirectEligible &&
        !trustedNativeEligible &&
        !verifiedBotEligible
          ? Math.min(matchedPolicy.maxRpmPerIp, 30)
          : matchedPolicy?.maxRpmPerIp ?? 0;

      if (!matchedPolicy) {
        if (peerHot) localMissReason = "hot";
        else if (disqualifyingHeaders) localMissReason = "hdr";
        else if (!hasCompletedSync && !gate.hasTemplates()) localMissReason = "cold";
        else localMissReason = "no_tpl";
      } else if (matchedPolicy.requireAuth && authKey === "anon") {
        localMissReason = "auth";
      } else if (!hasClientLease) {
        localMissReason = "client";
      } else if (!bodyClean) {
        localMissReason = "body";
      } else if (!idEval.allowLocal) {
        localMissReason = "id";
      } else if (!screenHeadersAndQuery(request, request.url, trustProxy)) {
        localMissReason = "hdr";
      } else if (peerIp && !gate.checkIpRate(peerIp, effectiveMaxRpm, now, authKey, uaHash)) {
        localMissReason = "rate";
      } else if (
        !isReadMethod &&
        peerIp &&
        matchedPolicy.inspectBody !== "none" &&
        !gate.checkMutationBurst(peerIp, method, norm.path, bodyForBurst, now)
      ) {
        localMissReason = "burst";
      } else if (bodyHadProseMatch && !gate.checkProseBurst(peerIp, authKey, now)) {
        localMissReason = "prose";
      } else if (
        directEligible ||
        (peerIp !== undefined && gate.consumeClientLease(peerIp, authKey, uaHash, now))
      ) {
        pendingLocalAllows += 1;
        return {
          action: "allow",
          peerIp,
          observe: { report: false, stripHeaders: DEFAULT_STRIP_HEADERS },
          leased: true,
          extractLocalIds: matchedPolicy.extractIds,
          reportOn4xx: matchedPolicy.reportOn4xx,
          localAuthKey: authKey,
          ...(allIds.length > 0 && authKey !== "anon"
            ? { pendingAccessedIds: allIds }
            : {}),
        };
      } else {
        localMissReason = "client";
      }
    }

    const fallbackEvaluation = (): LookoutEvaluation => {
      if (isHardProbe && knownMode === "enforce" && authCircuitOpenUntil === 0) {
        const failNow = Date.now();
        markPeerHot(peerIp, failNow);
        return {
          action: "respond",
          decisionId: "lk_local_failclosed",
          peerIp,
          response: new Response("Forbidden", {
            status: 403,
            headers: {
              "content-type": "text/plain; charset=utf-8",
              "x-content-type-options": "nosniff",
              "cache-control": "no-store",
            },
          }),
        };
      }
      return { action: "allow" };
    };

    const suppressCircuitPoison = isHardProbe || peerHot;
    let isHalfOpenProbe = false;
    if (circuitOpenUntil > 0) {
      if (now < circuitOpenUntil || halfOpenInFlight) {
        return fallbackEvaluation();
      }
      halfOpenInFlight = true;
      isHalfOpenProbe = true;
    }

    let body: string | undefined;
    if (inspectBodiesEnabled) {
      const read = await ensureRawBody();
      if (read !== undefined) {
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
      ...(localMissReason ? { localMissReason } : {}),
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
        const err = new Error(`Lookout evaluate HTTP ${res.status}`);
        if (suppressCircuitPoison && !isHalfOpenProbe) {
          config.onError?.(err);
        } else {
          recordFailure(err, isHalfOpenProbe);
        }
        return fallbackEvaluation();
      }
      wire = (await res.json()) as EvaluateWireResponse;
      recordSuccess(isHalfOpenProbe);
    } catch (error) {
      if (suppressCircuitPoison && !isHalfOpenProbe) {
        config.onError?.(error);
      } else {
        recordFailure(error, isHalfOpenProbe);
      }
      return fallbackEvaluation();
    }

    if (wire.action === "respond") {
      knownMode = "enforce";
      const respNow = Date.now();
      const wasHot = isPeerHot(peerIp, respNow);
      markPeerHot(peerIp, respNow);
      if (!wasHot && requestOrigin && getEdgeCacheStorage()) {
        scheduleTask(propagateHotIpToEdgeCache(requestOrigin, peerIp, respNow), meta.waitUntil);
      }
      if (wire.alert) {
        dispatchAlertIfNeeded(
          peerIp,
          method,
          pathnameFromUrl(request.url),
          wire.status,
          wire.alert,
          respNow,
          meta.waitUntil,
        );
      }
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
    if (wire.mode === "enforce" || wire.mode === "observe") {
      knownMode = wire.mode;
    }
    if (wire.invalidatePeerIp) {
      const wasHot = isPeerHot(peerIp, postNow);
      markPeerHot(peerIp, postNow);
      if (!wasHot && requestOrigin && getEdgeCacheStorage()) {
        scheduleTask(propagateHotIpToEdgeCache(requestOrigin, peerIp, postNow), meta.waitUntil);
      }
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
      let catalogGrew = false;
      if (wire.templatePolicy) {
        if (gate.storeTemplatePolicy(wire.templatePolicy, postNow)) {
          catalogGrew = true;
        }
      }
      if (wire.trustedUaHash) {
        if (gate.storeTrustedUaHash(wire.trustedUaHash)) {
          catalogGrew = true;
        }
      }
      if (
        lastSyncAt === 0 ||
        ((!hasCompletedSync || !gate.hasTemplates()) && postNow - lastSyncAt >= BOOTSTRAP_RETRY_MS)
      ) {
        maybeScheduleSync(postNow, meta.waitUntil, true, requestOrigin);
      } else if (
        catalogGrew &&
        hasCompletedSync &&
        requestOrigin &&
        getEdgeCacheStorage() &&
        postNow - lastEdgeWriteAt >= EDGE_CACHE_WRITE_THROTTLE_MS
      ) {
        lastEdgeWriteAt = postNow;
        const hotHashes = gate.exportSyncedHotIpHashes();
        scheduleTask(
          mergeAndWriteEdgePolicyCache(
            requestOrigin,
            {
              v: 1,
              fetchedAt: postNow,
              ttlSec: hotHashes.length > 0 ? EDGE_CACHE_HOT_TTL_SEC : EDGE_CACHE_QUIET_TTL_SEC,
              policyVersion: gate.knownPolicyVersion() || 1,
              ...(knownMode ? { mode: knownMode } : {}),
              hotIpHashes: hotHashes,
              templates: gate.exportTemplates(postNow),
              trustedUaHashes: gate.exportTrustedUaHashes(),
            },
            postNow,
            false,
          ),
          meta.waitUntil,
        );
      }
      if (localMissReason === "no_tpl") {
        noTplMisses += 1;
        if (
          hasCompletedSync &&
          noTplMisses >= NO_TPL_HEAL_THRESHOLD &&
          postNow - lastNoTplHealAt >= NO_TPL_HEAL_COOLDOWN_MS
        ) {
          lastNoTplHealAt = postNow;
          noTplMisses = 0;
          const healOrigin = requestOrigin ?? lastOrigin;
          if (healOrigin && getEdgeCacheStorage()) {
            const beforeCount = gate.templateCount();
            scheduleTask(
              (async () => {
                const cached = await readEdgePolicyCache(healOrigin);
                const healNow = Date.now();
                tryApplyEdgePolicy(cached, healNow);
                if (
                  gate.templateCount() <= beforeCount &&
                  healNow - lastFullResyncAt >= NO_TPL_FULL_RESYNC_COOLDOWN_MS
                ) {
                  maybeScheduleSync(healNow, undefined, false, healOrigin, true);
                }
              })().catch(() => {}),
              meta.waitUntil,
            );
          } else if (postNow - lastFullResyncAt >= NO_TPL_FULL_RESYNC_COOLDOWN_MS) {
            maybeScheduleSync(postNow, meta.waitUntil, false, healOrigin, true);
          }
        }
      }
    }

    return {
      action: "allow",
      decisionId: wire.decisionId,
      peerIp,
      observe: wire.observe,
      ...(wire.templatePolicy?.reportOn4xx ? { reportOn4xx: true } : {}),
      localAuthKey: authKey,
      ...(requestIdsForRecord.length > 0 && authKey !== "anon"
        ? { pendingAccessedIds: requestIdsForRecord }
        : {}),
    };
  }

  async function observe(
    evaluation: LookoutEvaluation,
    _request: Request,
    response: Response,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<Response> {
    sampleRequest?.(_request, evaluation, response.status, waitUntil);
    const isWebSocketUpgrade = response.status === 101;
    const contentType = response.headers.get("content-type") ?? "";
    const lowerCt = contentType.toLowerCase();

    if (
      localCacheEnabled &&
      response.status >= 200 &&
      response.status < 400 &&
      evaluation.pendingAccessedIds &&
      evaluation.pendingAccessedIds.length > 0 &&
      evaluation.localAuthKey &&
      evaluation.localAuthKey !== "anon"
    ) {
      gate.recordAccessedIds(
        evaluation.peerIp,
        evaluation.localAuthKey,
        evaluation.pendingAccessedIds,
        Date.now(),
      );
    }

    if (evaluation.leased) {
      const now = Date.now();
      const reqOrigin = originFromUrl(_request.url);
      if (response.status >= 400) {
        const reqMethod = _request.method.toUpperCase();
        const isRead = reqMethod === "GET" || reqMethod === "HEAD";
        if (evaluation.leaseKey && !(isRead && response.status === 401)) {
          deleteLease(evaluation.leaseKey);
        }
        const errDecision = gate.recordLocalError(
          evaluation.peerIp,
          reqMethod,
          pathnameFromUrl(_request.url),
          response.status,
          Boolean(evaluation.reportOn4xx),
          now,
        );
        if (errDecision.markHot) {
          const wasHot = isPeerHot(evaluation.peerIp, now);
          markPeerHot(
            evaluation.peerIp,
            now,
            evaluation.reportOn4xx ? AUTH_ERROR_LEASE_COOLDOWN_MS : ERROR_LEASE_COOLDOWN_MS,
          );
          if (!wasHot && errDecision.reportToEdge && reqOrigin && getEdgeCacheStorage()) {
            scheduleTask(propagateHotIpToEdgeCache(reqOrigin, evaluation.peerIp, now), waitUntil);
          }
        }
        if (
          errDecision.reportToEdge &&
          evaluation.peerIp &&
          circuitOpenUntil <= now
        ) {
          const payload: ObserveWireRequest = {
            v: 1,
            decisionId: "leased_error",
            peerIp: evaluation.peerIp,
            status: response.status,
            ...(contentType ? { contentType } : {}),
            leasedError: {
              method: reqMethod,
              url: sanitizeUrlForWire(_request.url),
              headers: buildSanitizedHeaders(_request.headers, trustProxy, sanitizeHeaderOptions),
            },
          };
          const errTask = fetchWithTimeout(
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
          ).catch(() => {});
          scheduleTask(errTask, waitUntil);
        }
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
              scheduleTask(localTask, waitUntil);
            }
          } catch {
            // Never affect customer traffic.
          }
        }
      }

      maybeScheduleSync(now, waitUntil, false, reqOrigin);
      return response;
    }

    if (evaluation.action !== "allow" || !evaluation.decisionId) {
      return response;
    }

    const decisionId = evaluation.decisionId;
    const directive = evaluation.observe;

    const alwaysReport = directive?.report !== false;
    const isClient4xx = response.status >= 400 && response.status < 500;
    const reqMethod = _request.method.toUpperCase();
    const isReadReq = reqMethod === "GET" || reqMethod === "HEAD";
    let reportBecauseError = !alwaysReport && Boolean(directive?.reportOnError) && isClient4xx;
    if (reportBecauseError && evaluation.peerIp) {
      const errDec = gate.recordLocalError(
        evaluation.peerIp,
        reqMethod,
        pathnameFromUrl(_request.url),
        response.status,
        Boolean(evaluation.reportOn4xx),
        Date.now(),
      );
      reportBecauseError =
        errDec.reportToEdge ||
        (isReadReq && response.status === 401 && errDec.read401Count >= 4);
    }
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
  defaultCapabilities?: {
    readonly observeStatus?: boolean | undefined;
    readonly observeBody?: boolean | undefined;
  },
): LookoutClient {
  if ("handleFetch" in clientOrConfig) {
    return clientOrConfig;
  }
  if (defaultCapabilities && !clientOrConfig._adapterCapabilities) {
    return createLookoutClient({
      ...clientOrConfig,
      _adapterCapabilities: defaultCapabilities,
    });
  }
  return createLookoutClient(clientOrConfig);
}
