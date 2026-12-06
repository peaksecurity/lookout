import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutRequestMeta, LookoutTransport } from "../protocol";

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

function nextPass(setCookie?: string): Response {
  const headers = new Headers({ "x-middleware-next": "1" });
  if (setCookie) headers.append("set-cookie", setCookie);
  return new Response(null, { headers });
}

function defaultPeerIp(request: Request): string | undefined {
  const req = request as Request & { readonly ip?: unknown };
  if (typeof req.ip === "string" && req.ip) return req.ip;
  return (
    request.headers.get("cf-connecting-ip") ??
    request.headers.get("x-vercel-forwarded-for")?.split(",")[0]?.trim() ??
    request.headers.get("x-real-ip") ??
    undefined
  );
}

/**
 * Zero-dependency Next.js Edge Middleware adapter.
 *
 * ```ts
 * // middleware.ts
 * import { lookout } from "@peaksecurity/lookout/next";
 * export const middleware = lookout({ apiKey: process.env.LOOKOUT_API_KEY! });
 * ```
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
  options: NextAdapterOptions = {},
): NextMiddleware {
  const client = resolveClient(clientOrConfig);

  return async (
    request: Request,
    event?: NextFetchEventLike,
  ): Promise<Response> => {
    const waitUntil =
      event && typeof event.waitUntil === "function"
        ? (p: Promise<unknown>) => event.waitUntil?.(p)
        : undefined;

    const meta: LookoutRequestMeta = {
      peerIp: (options.peerIp ?? defaultPeerIp)(request),
      transport: options.transport?.(request),
      waitUntil,
    };

    const evaluation = await client.evaluate(request, meta);
    if (evaluation.response) {
      return evaluation.response;
    }

    return nextPass(evaluation.observe?.setCookie);
  };
}
