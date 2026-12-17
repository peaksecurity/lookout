import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutRequestMeta, LookoutTransport } from "../protocol";

export type FetchHandler = (
  request: Request,
  ...rest: readonly unknown[]
) => Promise<Response> | Response;

export interface FetchAdapterOptions {
  readonly peerIp?: ((request: Request, ...rest: readonly unknown[]) => string | undefined) | undefined;
  readonly transport?: ((request: Request, ...rest: readonly unknown[]) => LookoutTransport | undefined) | undefined;
  readonly waitUntil?: ((promise: Promise<unknown>, ...rest: readonly unknown[]) => void) | undefined;
}

/**
 * Generic Web Fetch adapter for Bun, Deno, and WinterCG runtimes.
 */
export function lookout<H extends FetchHandler>(
  clientOrConfig: LookoutClient | LookoutConfig,
  handler: H,
  options: FetchAdapterOptions = {},
): H {
  const client = resolveClient(clientOrConfig, {
    observeStatus: true,
    observeBody: true,
  });

  const wrapped = (request: Request, ...rest: readonly unknown[]) => {
    const meta: LookoutRequestMeta = {
      peerIp: options.peerIp?.(request, ...rest),
      transport: options.transport?.(request, ...rest),
      waitUntil: options.waitUntil
        ? (p) => options.waitUntil?.(p, ...rest)
        : undefined,
    };
    return client.handleFetch(request, (req) => handler(req, ...rest), meta);
  };

  return wrapped as H;
}
