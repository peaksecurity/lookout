import type { IncomingMessage, ServerResponse } from "node:http";
import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutTransport } from "../protocol";

export type NodeRequestListener = (
  req: IncomingMessage,
  res: ServerResponse,
) => void | Promise<void>;

export interface NodeAdapterOptions {
  readonly peerIp?: ((req: IncomingMessage) => string | undefined) | undefined;
  readonly transport?:
    | ((req: IncomingMessage) => LookoutTransport | undefined)
    | undefined;
}

function buildRequestUrl(req: IncomingMessage): string {
  const proto =
    (typeof req.headers["x-forwarded-proto"] === "string"
      ? req.headers["x-forwarded-proto"].split(",")[0]?.trim()
      : undefined) || "http";
  const host = req.headers.host || "localhost";
  const path = req.url || "/";
  return `${proto}://${host}${path.startsWith("/") ? path : `/${path}`}`;
}

function toHeaders(req: IncomingMessage): Headers {
  const headers = new Headers();
  for (const [key, val] of Object.entries(req.headers)) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) headers.append(key, item);
    } else {
      headers.set(key, val);
    }
  }
  return headers;
}

function defaultNodePeerIp(
  req: IncomingMessage,
  trustProxy: boolean,
): string | undefined {
  if (trustProxy) {
    const xff = req.headers["x-forwarded-for"];
    if (typeof xff === "string") {
      const first = xff.split(",")[0]?.trim();
      if (first) return first;
    }
    const realIp = req.headers["x-real-ip"];
    if (typeof realIp === "string" && realIp.trim()) return realIp.trim();
  }
  return req.socket.remoteAddress;
}

async function writeWebResponse(
  webRes: Response,
  res: ServerResponse,
): Promise<void> {
  res.statusCode = webRes.status;
  for (const [key, value] of webRes.headers.entries()) {
    res.setHeader(key, value);
  }
  const bytes = new Uint8Array(await webRes.arrayBuffer());
  res.end(bytes);
}

/**
 * Zero-dependency Node `http.createServer` wrapper.
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
  next: NodeRequestListener,
  options: NodeAdapterOptions = {},
): NodeRequestListener {
  const trustProxy =
    !("handleFetch" in clientOrConfig) && Boolean(clientOrConfig.trustProxy);
  const client = resolveClient(clientOrConfig, {
    observeStatus: true,
    observeBody: false,
  });

  return async (req: IncomingMessage, res: ServerResponse) => {
    const request = new Request(buildRequestUrl(req), {
      method: req.method || "GET",
      headers: toHeaders(req),
    });
    const peerIp = options.peerIp
      ? options.peerIp(req)
      : defaultNodePeerIp(req, trustProxy);

    const evaluation = await client.evaluate(request, {
      peerIp,
      transport: options.transport?.(req),
    });
    if (evaluation.response) {
      await writeWebResponse(evaluation.response, res);
      return;
    }

    const strip = evaluation.observe?.stripHeaders;
    if (strip) {
      for (const h of strip) delete req.headers[h.toLowerCase()];
    }

    res.once("finish", () => {
      const ct = res.getHeader("content-type");
      const headers = new Headers();
      if (typeof ct === "string") headers.set("content-type", ct);
      void client.observe(
        evaluation,
        request,
        new Response(null, { status: res.statusCode, headers }),
      );
    });

    await next(req, res);
  };
}
