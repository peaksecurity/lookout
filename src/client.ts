import type {
  EvaluateWireRequest,
  EvaluateWireResponse,
  LookoutRequestMeta,
  ObserveDirective,
  ObserveWireRequest,
} from "./protocol";
import {
  buildSanitizedHeaders,
  extractOpaqueIds,
  isStaticMediaRequest,
} from "./redact";

export const DEFAULT_ENDPOINT = "https://edge.lookout.peaksecurity.us";

export interface LookoutConfig {
  /** Tenant API key issued by Lookout (e.g. `lk_live_...`). */
  readonly apiKey: string;
  /** Lookout Edge API base URL. Defaults to Peak's global edge endpoint. */
  readonly endpoint?: string | undefined;
  /** Fail-open timeout for `/v1/evaluate` in milliseconds. Default: 150. */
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
  /** Optional path prefixes to bypass locally without calling Lookout. */
  readonly skipPaths?: readonly string[] | undefined;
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

const MAX_LOCAL_DELAY_MS = 5_000;
const MAX_EXTRACT_BODY_BYTES = 131_072;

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

function isInspectableBody(request: Request, maxBytes: number): boolean {
  if (request.method === "GET" || request.method === "HEAD" || request.body === null) {
    return false;
  }
  const contentType = (request.headers.get("content-type") ?? "").toLowerCase();
  const inspectable =
    contentType.includes("json") ||
    contentType.includes("x-www-form-urlencoded") ||
    contentType.includes("graphql") ||
    contentType.includes("xml") ||
    contentType.includes("text/plain");
  if (!inspectable) return false;
  const rawLen = request.headers.get("content-length");
  if (rawLen === null) return true;
  const contentLength = Number(rawLen);
  return !Number.isFinite(contentLength) || contentLength <= maxBytes;
}

export function createLookoutClient(config: LookoutConfig): LookoutClient {
  if (!config.apiKey || !config.apiKey.trim()) {
    throw new Error("Lookout requires a non-empty apiKey");
  }

  const endpoint = (config.endpoint ?? DEFAULT_ENDPOINT).replace(/\/+$/, "");
  const evaluateUrl = `${endpoint}/v1/evaluate`;
  const observeUrl = `${endpoint}/v1/observe`;
  const timeoutMs = config.timeoutMs ?? 150;
  const observeTimeoutMs = config.observeTimeoutMs ?? 1_500;
  const cbThreshold = config.circuitBreakerThreshold ?? 5;
  const cbCooldownMs = config.circuitBreakerCooldownMs ?? 15_000;
  const trustProxy = config.trustProxy ?? false;
  const maxInspectBodyBytes = config.maxInspectBodyBytes ?? 32_768;
  const skipPaths = config.skipPaths ?? [];
  const fetchImpl = config.fetch ?? ((input, init) => fetch(input, init));
  const authHeader = `Bearer ${config.apiKey.trim()}`;

  let consecutiveFailures = 0;
  let circuitOpenUntil = 0;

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

  function recordFailure(error: unknown): void {
    consecutiveFailures += 1;
    if (consecutiveFailures >= cbThreshold) {
      circuitOpenUntil = Date.now() + cbCooldownMs;
    }
    config.onError?.(error);
  }

  function recordSuccess(): void {
    consecutiveFailures = 0;
    circuitOpenUntil = 0;
  }

  async function evaluate(
    request: Request,
    meta: LookoutRequestMeta = {},
    bodyText?: string,
  ): Promise<LookoutEvaluation> {
    if (!isEnabled()) return { action: "allow" };
    if (isStaticMediaRequest(request) || matchesSkipPath(request.url)) {
      return { action: "allow" };
    }
    if (circuitOpenUntil > Date.now()) {
      return { action: "allow" };
    }

    let body = bodyText;
    if (body === undefined && isInspectableBody(request, maxInspectBodyBytes)) {
      try {
        const clonedBody = request.clone().body;
        if (clonedBody) {
          body = await readStreamBounded(clonedBody, maxInspectBodyBytes, false);
        }
      } catch {
        body = undefined;
      }
    }

    const payload: EvaluateWireRequest = {
      v: 1,
      method: request.method,
      url: request.url,
      headers: buildSanitizedHeaders(request.headers, trustProxy),
      ...(meta.peerIp ? { peerIp: meta.peerIp } : {}),
      ...(meta.transport ? { transport: meta.transport } : {}),
      ...(body !== undefined ? { body } : {}),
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
      if (!res.ok) {
        recordFailure(new Error(`Lookout evaluate HTTP ${res.status}`));
        return { action: "allow" };
      }
      wire = (await res.json()) as EvaluateWireResponse;
      recordSuccess();
    } catch (error) {
      recordFailure(error);
      return { action: "allow" };
    }

    if (wire.action === "respond") {
      const delayMs = Math.max(0, Math.min(wire.delayMs || 0, MAX_LOCAL_DELAY_MS));
      if (delayMs > 0) {
        await sleep(delayMs, request.signal);
      }
      const response = new Response(wire.body, {
        status: wire.status,
        headers: wire.headers,
      });
      return {
        action: "respond",
        decisionId: wire.decisionId,
        peerIp: meta.peerIp,
        response,
      };
    }

    return {
      action: "allow",
      decisionId: wire.decisionId,
      peerIp: meta.peerIp,
      observe: wire.observe,
    };
  }

  async function observe(
    evaluation: LookoutEvaluation,
    _request: Request,
    response: Response,
    waitUntil?: (promise: Promise<unknown>) => void,
  ): Promise<Response> {
    if (evaluation.action !== "allow" || !evaluation.decisionId) {
      return response;
    }

    const decisionId = evaluation.decisionId;
    const directive = evaluation.observe;
    const isWebSocketUpgrade = response.status === 101;
    const contentType = response.headers.get("content-type") ?? "";
    const lowerCt = contentType.toLowerCase();

    if (directive?.report !== false) {
      // Tee the response stream synchronously before returning it to the caller,
      // then read at most MAX_EXTRACT_BODY_BYTES asynchronously inside waitUntil
      // so streamed SSR HTML and chunked JSON incur zero TTFB buffering.
      let clonedBody: ReadableStream<Uint8Array> | null = null;
      if (
        !isWebSocketUpgrade &&
        directive?.extractIds &&
        response.body !== null &&
        response.status >= 200 &&
        response.status < 300 &&
        (lowerCt.includes("application/json") || lowerCt.includes("text/html"))
      ) {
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
            if (ids.length > 0) seenIds = ids;
          }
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

    // Never clone, wrap, or alter WebSocket 101 Switching Protocols responses.
    if (isWebSocketUpgrade) {
      return response;
    }

    if (
      directive?.scriptSuffix &&
      response.status === 200 &&
      (lowerCt.includes("javascript") || lowerCt.includes("ecmascript"))
    ) {
      try {
        const original = await response.text();
        const headers = new Headers(response.headers);
        headers.delete("content-length");
        headers.delete("content-encoding");
        headers.delete("etag");
        headers.delete("last-modified");
        headers.set("cache-control", "private, no-store");
        return new Response(`${original}${directive.scriptSuffix}`, {
          status: response.status,
          statusText: response.statusText,
          headers,
        });
      } catch {
        return response;
      }
    }

    if (
      directive?.setCookie &&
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
