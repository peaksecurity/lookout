/**
 * Public wire contract between @peak/lookout and the hosted Lookout Edge API.
 * Contains zero detection heuristics, weights, or deception templates.
 */

export interface LookoutTransport {
  readonly httpProtocol?: string | undefined;
  readonly tlsVersion?: string | undefined;
  readonly asn?: number | undefined;
  readonly botScore?: number | undefined;
  readonly verifiedBot?: boolean | undefined;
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

export interface EvaluateWireRequest {
  readonly v: 1;
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
  readonly peerIp?: string | undefined;
  readonly transport?: LookoutTransport | undefined;
  readonly body?: string | undefined;
}

export interface ObserveDirective {
  /** When true, SDK reports post-response metadata asynchronously. */
  readonly report?: boolean | undefined;
  /** When true, SDK extracts opaque ID shapes locally (never sending body text). */
  readonly extractIds?: boolean | undefined;
  /** Optional script trailer provided by the server for flagged JS fetches. */
  readonly scriptSuffix?: string | undefined;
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
