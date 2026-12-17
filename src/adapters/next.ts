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

export interface NextFetchEventLike {
  waitUntil?(promise: Promise<unknown>): void;
}

export interface NextAdapterOptions {
  readonly peerIp?: ((request: Request) => string | undefined) | undefined;
  readonly transport?: ((request: Request) => LookoutTransport | undefined) | undefined;
}

export type NextMiddleware = (
  request: Request,
  event?: NextFetchEventLike,
) => Promise<Response>;

export type NextRouteHandler<Ctx = unknown> = (
  request: Request,
  context: Ctx,
) => Promise<Response> | Response;

function nextPass(setCookie?: string): Response {
  const headers = new Headers({ "x-middleware-next": "1" });
  if (setCookie) headers.append("set-cookie", setCookie);
  return new Response(null, { headers });
}

function defaultPeerIp(request: Request, trustProxy: boolean): string | undefined {
  const req = request as CloudflareRequest & { readonly ip?: unknown };
  if (typeof req.ip === "string" && req.ip) return req.ip;
  if (req.cf) {
    const cfIp = request.headers.get("cf-connecting-ip");
    if (cfIp) return cfIp;
  }
  const onVercel =
    typeof process !== "undefined" &&
    Boolean(process.env?.VERCEL || process.env?.VERCEL_ENV);
  if (onVercel) {
    const vercelIp = request.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim();
    if (vercelIp) return vercelIp;
  }
  if (trustProxy) {
    return (
      request.headers.get("cf-connecting-ip") ??
      request.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim() ??
      request.headers.get("x-forwarded-for")?.split(",")[0]?.trim() ??
      request.headers.get("x-real-ip") ??
      undefined
    );
  }
  return undefined;
}

/**
 * Zero-dependency Next.js Edge Middleware adapter.
 *
 * ```ts
 * // middleware.ts
 * import { lookout } from "@peaksec/lookout/next";
 * export const middleware = lookout({ apiKey: process.env.LOOKOUT_API_KEY! });
 * ```
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
  options: NextAdapterOptions = {},
): NextMiddleware {
  const trustProxy =
    !("handleFetch" in clientOrConfig) && Boolean(clientOrConfig.trustProxy);
  const client = resolveClient(clientOrConfig, {
    observeStatus: false,
    observeBody: false,
  });

  return async (
    request: Request,
    event?: NextFetchEventLike,
  ): Promise<Response> => {
    const waitUntil =
      event && typeof event.waitUntil === "function"
        ? (p: Promise<unknown>) => event.waitUntil?.(p)
        : undefined;

    const meta: LookoutRequestMeta = {
      peerIp: options.peerIp
        ? options.peerIp(request)
        : defaultPeerIp(request, trustProxy),
      transport: options.transport
        ? options.transport(request)
        : extractCloudflareTransport(request),
      waitUntil,
    };

    const evaluation = await client.evaluate(request, meta);
    if (evaluation.response) {
      return evaluation.response;
    }

    return nextPass(evaluation.observe?.setCookie);
  };
}

/**
 * Wraps a Next.js App Router Route Handler (`GET`, `POST`, etc.) with full
 * post-response status and resource-ID observation (recommended for sensitive
 * API routes when paired with or instead of Edge Middleware).
 */
export function lookoutRoute<Ctx = unknown>(
  clientOrConfig: LookoutClient | LookoutConfig,
  handler: NextRouteHandler<Ctx>,
  options: NextAdapterOptions = {},
): NextRouteHandler<Ctx> {
  const trustProxy =
    !("handleFetch" in clientOrConfig) && Boolean(clientOrConfig.trustProxy);
  const client = resolveClient(clientOrConfig, {
    observeStatus: true,
    observeBody: true,
  });

  return (request: Request, context: Ctx) => {
    const meta: LookoutRequestMeta = {
      peerIp: options.peerIp
        ? options.peerIp(request)
        : defaultPeerIp(request, trustProxy),
      transport: options.transport
        ? options.transport(request)
        : extractCloudflareTransport(request),
    };
    return client.handleFetch(request, (req) => handler(req, context), meta);
  };
}
