/**
 * Wire protocol types for @peaksec/lookout.
 */

export interface LookoutTransport {
  readonly httpProtocol?: string | undefined;
  readonly tlsVersion?: string | undefined;
  readonly asn?: number | undefined;
  readonly botScore?: number | undefined;
  readonly verifiedBot?: boolean | undefined;
  readonly corporateProxy?: boolean | undefined;
  readonly ja4?: string | undefined;
}

export interface LookoutRequestMeta {
  /** Direct connection peer IP from the runtime or platform edge header. */
  readonly peerIp?: string | undefined;
  /** Optional edge transport metadata (e.g. Cloudflare `request.cf`). */
  readonly transport?: LookoutTransport | undefined;
  /** Optional platform waitUntil hook for zero-latency background observation. */
  readonly waitUntil?: ((promise: Promise<unknown>) => void) | undefined;
}

export interface ClientCapabilities {
  /** SDK supports conditional `reportOnError` / `reportOnIds` observation directives. */
  readonly conditionalObserve?: boolean | undefined;
  /** SDK supports server-issued short-TTL local fast-path leases and IP invalidation. */
  readonly localLease?: boolean | undefined;
  /** SDK supports server-issued session leases and learned route-template policies. */
  readonly templateLease?: boolean | undefined;
  /** SDK tracks observed resource IDs locally in isolate RAM to skip benign 2xx observes. */
  readonly localIdTracking?: boolean | undefined;
  /** Opt-in: customer enabled non-executable comment hints on automated JS bundle fetches. */
  readonly scriptHints?: boolean | undefined;
  /** True when the active adapter can report origin HTTP status codes after the handler runs. */
  readonly observeStatus?: boolean | undefined;
  /** True when the active adapter can inspect origin response bodies locally for seen resource IDs. */
  readonly observeBody?: boolean | undefined;
}

export interface LocalIdHint {
  /** True when the SDK confirmed this session previously received the requested IDs in a 2xx response. */
  readonly seenBySelf?: boolean | undefined;
  /** True when another authenticated session on this IP previously received or accessed the requested ID. */
  readonly crossSession?: boolean | undefined;
  /** True when the SDK observed differing stable JWT subject fingerprints on this IP for the requested ID. */
  readonly diffSub?: boolean | undefined;
  /** True when an authenticated session on this IP previously accessed the requested ID and this call is anonymous. */
  readonly authStrip?: boolean | undefined;
}

export type LocalMissReason =
  | "disabled"
  | "cold"
  | "hot"
  | "anom"
  | "no_tpl"
  | "hdr"
  | "client"
  | "auth"
  | "body"
  | "id"
  | "rate"
  | "burst"
  | "prose";

export interface LookoutAlertDirective {
  readonly severity: "high" | "critical";
  readonly kind: "canary" | "probe" | "attack";
}

export interface LookoutAlertEvent extends LookoutAlertDirective {
  readonly method: string;
  readonly path: string;
  readonly status: number;
  readonly timestamp: string;
}

export interface ScriptHintsDirective {
  /** Strictly path-only route hints rendered locally as a non-executable JS comment. */
  readonly paths: readonly string[];
  /** Optional relative sourceMap comment path rendered locally as `//# sourceMappingURL=...`. */
  readonly sourceMap?: string | undefined;
}

export interface EvaluateWireRequest {
  readonly v: 1;
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly peerIp?: string | undefined;
  readonly transport?: LookoutTransport | undefined;
  readonly body?: string | undefined;
  readonly localIdHint?: LocalIdHint | undefined;
  readonly capabilities?: ClientCapabilities | undefined;
  /** Compact diagnostic tag explaining why the request escalated past the local gate. */
  readonly localMissReason?: LocalMissReason | undefined;
}

export interface LeaseDirective {
  /** Seconds the SDK may allow matching clean GET/HEAD requests locally. */
  readonly ttlSec: number;
  /** Max local allows before re-validating with Lookout Edge. */
  readonly maxHits: number;
  /** Scope of the local lease: per-client IP + auth + route, or public route for non-hot IPs. */
  readonly scope: "ip_route" | "public_route";
}

export interface ClientLeaseDirective {
  /** Seconds a vetted client `(peerIp, auth, ua)` may use server-approved route template policies locally. */
  readonly ttlSec: number;
  /** Max local requests before refreshing the client lease with Lookout Edge. */
  readonly maxHits: number;
}

export interface TemplatePolicyDirective {
  /** Uppercase HTTP method (e.g. `GET`, `POST`). */
  readonly method: string;
  /** Normalized path template (e.g. `/v1/items/{id}`, `/v1/events`). */
  readonly template: string;
  /** Optional lowercase hostname scope. */
  readonly host?: string | undefined;
  /**
   * `public`: clean non-hot browsers on public reads (zero per-user warmup);
   * `browser`: clean non-hot browsers with Fetch Metadata (zero per-user warmup, respects `requireAuth`);
   * `auth`: clean non-hot authenticated browsers or server-vetted non-browser client families (zero per-user warmup, requires auth);
   * `client`: requires an active server-vetted `ClientLeaseDirective`.
   */
  readonly scope: "public" | "browser" | "auth" | "client";
  /** When true, anonymous callers may not take this local template policy. */
  readonly requireAuth: boolean;
  /** Body pre-screen mode for non-GET/HEAD requests. */
  readonly inspectBody: "none" | "screen";
  /** Local object-ID validation mode for parameterized routes. */
  readonly checkIds: "none" | "media" | "strict";
  /** When true, extract resource IDs from 2xx JSON/HTML responses into local isolate memory. */
  readonly extractIds: boolean;
  /** Max local requests per minute per peer IP before escalating to Lookout Edge. */
  readonly maxRpmPerIp: number;
  /** Seconds this route template policy remains valid locally. */
  readonly ttlSec: number;
  /** When true, any 4xx response on a locally allowed request is reported asynchronously. */
  readonly reportOn4xx?: boolean | undefined;
}

export interface ObserveDirective {
  /** When true, SDK reports post-response metadata asynchronously. */
  readonly report?: boolean | undefined;
  /** When `report` is false, still report `/v1/observe` on 4xx/5xx upstream statuses. */
  readonly reportOnError?: boolean | undefined;
  /** When `report` is false, still report `/v1/observe` if opaque IDs are extracted. */
  readonly reportOnIds?: boolean | undefined;
  /** When true, SDK extracts opaque/numeric resource ID shapes locally (never sending response body text). */
  readonly extractIds?: boolean | undefined;
  /** Optional validated route hints rendered locally as non-executable JS comments (only when opted in). */
  readonly scriptHints?: ScriptHintsDirective | undefined;
  /** Optional Set-Cookie header value when browser continuity is enabled. */
  readonly setCookie?: string | undefined;
  /** Header names to strip before forwarding to the customer's application. */
  readonly stripHeaders?: readonly string[] | undefined;
}

export type EvaluateWireResponse =
  | {
      readonly v: 1;
      readonly decisionId: string;
      readonly action: "allow";
      readonly mode?: "observe" | "enforce" | undefined;
      readonly observe?: ObserveDirective | undefined;
      /** Optional short-TTL local fast-path lease issued by Lookout Edge. */
      readonly lease?: LeaseDirective | undefined;
      /** Optional session-scoped client lease valid across approved route templates. */
      readonly clientLease?: ClientLeaseDirective | undefined;
      /** Optional server-verified clean route template policy. */
      readonly templatePolicy?: TemplatePolicyDirective | undefined;
      /** Optional server-vetted non-browser client UA-family digest. */
      readonly trustedUaHash?: string | undefined;
      /** When true, immediately evict all local leases for this client IP. */
      readonly invalidatePeerIp?: boolean | undefined;
    }
  | {
      readonly v: 1;
      readonly decisionId: string;
      readonly action: "respond";
      /** Bounded local delay applied by the SDK before sending the response. */
      readonly delayMs: number;
      readonly status: number;
      readonly headers: Readonly<Record<string, string>>;
      readonly body: string;
      /** Optional high-signal alert metadata for client-side `onAlert` / webhook callbacks. */
      readonly alert?: LookoutAlertDirective | undefined;
    };

export interface LeasedErrorContext {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
}

export interface ObserveWireRequest {
  readonly v: 1;
  readonly decisionId: string;
  readonly peerIp?: string | undefined;
  readonly status: number;
  readonly contentType?: string | undefined;
  readonly seenIds?: readonly string[] | undefined;
  /** Present when reporting a 4xx security error from a locally leased request. */
  readonly leasedError?: LeasedErrorContext | undefined;
}

export interface SyncWireRequest {
  readonly v: 1;
  readonly localAllows: number;
  readonly knownPolicyVersion?: number | undefined;
}

export interface SyncWireResponse {
  readonly v: 1;
  readonly policyVersion: number;
  readonly mode?: "observe" | "enforce" | undefined;
  readonly hotIpHashes?: readonly string[] | undefined;
  readonly templates?: readonly TemplatePolicyDirective[] | undefined;
  readonly trustedUaHashes?: readonly string[] | undefined;
}
