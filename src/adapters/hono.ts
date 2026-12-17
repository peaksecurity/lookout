import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutRequestMeta, LookoutTransport } from "../protocol";
import {
  extractCloudflareTransport,
  type CloudflareRequest,
} from "./cloudflare";

export interface HonoLikeContext<Env = unknown> {
  readonly req: { readonly raw: Request };
  res: Response;
  readonly env?: Env | undefined;
  readonly executionCtx?: { waitUntil?(promise: Promise<unknown>): void } | undefined;
}

export type HonoNext = () => Promise<void>;

export type HonoMiddleware<Env = unknown> = (
  context: HonoLikeContext<Env>,
  next: HonoNext,
) => Promise<Response | void>;

export interface HonoAdapterOptions<Env = unknown> {
  readonly peerIp?: ((context: HonoLikeContext<Env>) => string | undefined) | undefined;
  readonly transport?: ((context: HonoLikeContext<Env>) => LookoutTransport | undefined) | undefined;
}

function defaultHonoPeerIp(request: Request, trustProxy: boolean): string | undefined {
  const hasCf = Boolean((request as CloudflareRequest).cf);
  if (hasCf || trustProxy) {
    const cfIp = request.headers.get("cf-connecting-ip");
    if (cfIp) return cfIp;
  }
  if (trustProxy) {
    const xff = request.headers.get("x-forwarded-for")?.split(",")[0]?.trim();
    if (xff) return xff;
    const realIp = request.headers.get("x-real-ip")?.trim();
    if (realIp) return realIp;
  }
  return undefined;
}

/**
 * Zero-dependency Hono middleware adapter.
 *
 * Accepts a `LookoutClient`, `LookoutConfig`, or `(env) => LookoutConfig`
 * factory (recommended on Cloudflare Workers so the client is cached per isolate).
 */
export function lookout<Env = unknown>(
  clientOrConfig:
    | LookoutClient
    | LookoutConfig
    | ((env: Env) => LookoutClient | LookoutConfig),
  options: HonoAdapterOptions<Env> = {},
): HonoMiddleware<Env> {
  let cachedClient: LookoutClient | undefined;
  let trustProxy =
    typeof clientOrConfig !== "function" && !("handleFetch" in clientOrConfig)
      ? Boolean(clientOrConfig.trustProxy)
      : false;

  return async (context, next) => {
    if (!cachedClient) {
      const resolved =
        typeof clientOrConfig === "function"
          ? clientOrConfig(context.env as Env)
          : clientOrConfig;
      if (!("handleFetch" in resolved)) {
        trustProxy = Boolean(resolved.trustProxy);
      }
      cachedClient = resolveClient(resolved, {
        observeStatus: true,
        observeBody: true,
      });
    }

    const execCtx = context.executionCtx;
    const waitUntil =
      execCtx && typeof execCtx.waitUntil === "function"
        ? (p: Promise<unknown>) => execCtx.waitUntil?.(p)
        : undefined;

    const meta: LookoutRequestMeta = {
      peerIp: options.peerIp
        ? options.peerIp(context)
        : defaultHonoPeerIp(context.req.raw, trustProxy),
      transport: options.transport
        ? options.transport(context)
        : extractCloudflareTransport(context.req.raw),
      waitUntil,
    };

    const response = await cachedClient.handleFetch(
      context.req.raw,
      async () => {
        await next();
        return context.res;
      },
      meta,
    );
    context.res = response;
    return response;
  };
}
