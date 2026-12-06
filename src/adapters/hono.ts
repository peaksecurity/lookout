import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutRequestMeta, LookoutTransport } from "../protocol";

export interface HonoLikeContext {
  readonly req: { readonly raw: Request };
  res: Response;
  readonly executionCtx?: { waitUntil?(promise: Promise<unknown>): void } | undefined;
}

export type HonoNext = () => Promise<void>;

export type HonoMiddleware = (
  context: HonoLikeContext,
  next: HonoNext,
) => Promise<Response | void>;

export interface HonoAdapterOptions {
  readonly peerIp?: ((context: HonoLikeContext) => string | undefined) | undefined;
  readonly transport?: ((context: HonoLikeContext) => LookoutTransport | undefined) | undefined;
}

/**
 * Zero-dependency Hono middleware adapter.
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
  options: HonoAdapterOptions = {},
): HonoMiddleware {
  const client = resolveClient(clientOrConfig);

  return async (context, next) => {
    const execCtx = context.executionCtx;
    const waitUntil =
      execCtx && typeof execCtx.waitUntil === "function"
        ? (p: Promise<unknown>) => execCtx.waitUntil?.(p)
        : undefined;

    const meta: LookoutRequestMeta = {
      peerIp: options.peerIp
        ? options.peerIp(context)
        : context.req.raw.headers.get("cf-connecting-ip") ?? undefined,
      transport: options.transport?.(context),
      waitUntil,
    };

    const response = await client.handleFetch(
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
