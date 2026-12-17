import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutRequestMeta, LookoutTransport } from "../protocol";

export interface CloudflareBotManagement {
  readonly score?: number | undefined;
  readonly verifiedBot?: boolean | undefined;
  readonly corporateProxy?: boolean | undefined;
  readonly ja4?: string | undefined;
}

export interface CloudflareCfProperties {
  readonly httpProtocol?: string | undefined;
  readonly tlsVersion?: string | undefined;
  readonly asn?: number | undefined;
  readonly botManagement?: CloudflareBotManagement | undefined;
}

export interface CloudflareRequest extends Request {
  readonly cf?: CloudflareCfProperties | undefined;
}

export interface CloudflareExecutionContext {
  waitUntil?(promise: Promise<unknown>): void;
}

export type CloudflareFetchHandler<Env = unknown, Ctx = CloudflareExecutionContext> = (
  request: Request,
  env: Env,
  ctx: Ctx,
) => Promise<Response> | Response;

export interface CloudflareAdapterOptions {
  readonly peerIp?: ((request: Request) => string | undefined) | undefined;
  readonly transport?: ((request: Request) => LookoutTransport | undefined) | undefined;
}

export function extractCloudflareTransport(
  request: Request,
): LookoutTransport | undefined {
  const cf = (request as CloudflareRequest).cf;
  if (!cf || typeof cf !== "object") return undefined;
  const httpProtocol = typeof cf.httpProtocol === "string" ? cf.httpProtocol : undefined;
  const tlsVersion = typeof cf.tlsVersion === "string" ? cf.tlsVersion : undefined;
  const asn = typeof cf.asn === "number" ? cf.asn : undefined;
  const botScore = typeof cf.botManagement?.score === "number" ? cf.botManagement.score : undefined;
  const verifiedBot =
    typeof cf.botManagement?.verifiedBot === "boolean"
      ? cf.botManagement.verifiedBot
      : undefined;
  const corporateProxy =
    typeof cf.botManagement?.corporateProxy === "boolean"
      ? cf.botManagement.corporateProxy
      : undefined;
  const ja4 = typeof cf.botManagement?.ja4 === "string" ? cf.botManagement.ja4 : undefined;

  if (
    httpProtocol === undefined &&
    tlsVersion === undefined &&
    asn === undefined &&
    botScore === undefined &&
    verifiedBot === undefined &&
    corporateProxy === undefined &&
    ja4 === undefined
  ) {
    return undefined;
  }
  return { httpProtocol, tlsVersion, asn, botScore, verifiedBot, corporateProxy, ja4 };
}

/**
 * Cloudflare Workers adapter. Automatically extracts `cf-connecting-ip`,
 * `request.cf` transport signals, and uses `ctx.waitUntil` for zero-latency
 * post-response observation.
 */
export function lookout<Env = unknown, Ctx extends CloudflareExecutionContext = CloudflareExecutionContext>(
  clientOrConfig: LookoutClient | LookoutConfig | ((env: Env) => LookoutClient | LookoutConfig),
  handler: CloudflareFetchHandler<Env, Ctx>,
  options: CloudflareAdapterOptions = {},
): CloudflareFetchHandler<Env, Ctx> {
  let cachedClient: LookoutClient | undefined;

  return (request: Request, env: Env, ctx: Ctx) => {
    if (!cachedClient) {
      const resolved =
        typeof clientOrConfig === "function" ? clientOrConfig(env) : clientOrConfig;
      cachedClient = resolveClient(resolved, {
        observeStatus: true,
        observeBody: true,
      });
    }

    const waitUntil =
      ctx && typeof ctx.waitUntil === "function"
        ? (p: Promise<unknown>) => ctx.waitUntil?.(p)
        : undefined;

    const meta: LookoutRequestMeta = {
      peerIp: options.peerIp
        ? options.peerIp(request)
        : request.headers.get("cf-connecting-ip") ?? undefined,
      transport: options.transport
        ? options.transport(request)
        : extractCloudflareTransport(request),
      waitUntil,
    };

    return cachedClient.handleFetch(
      request,
      (req) => handler(req, env, ctx),
      meta,
    );
  };
}
