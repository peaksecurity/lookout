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
  /** Opt-in: customer enabled non-executable comment hints on automated JS bundle fetches. */
  readonly scriptHints?: boolean | undefined;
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
  readonly capabilities?: ClientCapabilities | undefined;
}

export interface LeaseDirective {
  /** Seconds the SDK may allow matching clean GET/HEAD requests locally. */
  readonly ttlSec: number;
  /** Max local allows before re-validating with Lookout Edge. */
  readonly maxHits: number;
  /** Scope of the local lease: per-client IP + auth + route, or public route for non-hot IPs. */
  readonly scope: "ip_route" | "public_route";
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
      readonly observe?: ObserveDirective | undefined;
      /** Optional short-TTL local fast-path lease issued by Lookout Edge. */
      readonly lease?: LeaseDirective | undefined;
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
    };

export interface ObserveWireRequest {
  readonly v: 1;
  readonly decisionId: string;
  readonly peerIp?: string | undefined;
  readonly status: number;
  readonly contentType?: string | undefined;
  readonly seenIds?: readonly string[] | undefined;
}
