import type { IncomingMessage, ServerResponse } from "node:http";
import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";
import type { LookoutTransport } from "../protocol";

export interface ExpressLikeRequest extends IncomingMessage {
  readonly originalUrl?: string;
  readonly ip?: string;
  readonly body?: unknown;
}

export interface ExpressLikeResponse extends ServerResponse {
  status?(code: number): this;
  setHeader(name: string, value: number | string | readonly string[]): this;
}

export type ExpressNext = (err?: unknown) => void;

export type ExpressMiddleware = (
  req: ExpressLikeRequest,
  res: ExpressLikeResponse,
  next: ExpressNext,
) => void;

export interface ExpressAdapterOptions {
  readonly peerIp?: ((req: ExpressLikeRequest) => string | undefined) | undefined;
  readonly transport?:
    | ((req: ExpressLikeRequest) => LookoutTransport | undefined)
    | undefined;
}

function buildUrl(req: ExpressLikeRequest): string {
  const proto =
    (typeof req.headers["x-forwarded-proto"] === "string"
      ? req.headers["x-forwarded-proto"].split(",")[0]?.trim()
      : undefined) || "http";
  const host = req.headers.host || "localhost";
  const rawPath = req.originalUrl || req.url || "/";
  return `${proto}://${host}${rawPath.startsWith("/") ? rawPath : `/${rawPath}`}`;
}

function toHeaders(req: ExpressLikeRequest): Headers {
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

function serializeParsedBody(body: unknown): string | undefined {
  if (body === undefined || body === null) return undefined;
  if (typeof body === "string") return body;
  if (body instanceof Uint8Array) return new TextDecoder().decode(body);
  try {
    return JSON.stringify(body);
  } catch {
    return undefined;
  }
}

function defaultExpressPeerIp(
  req: ExpressLikeRequest,
  trustProxy: boolean,
): string | undefined {
  if (trustProxy) {
    if (req.ip) return req.ip;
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

/**
 * Zero-dependency Express / Connect middleware adapter.
 * Mount after `express.json()` so parsed JSON bodies are inspected.
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
  options: ExpressAdapterOptions = {},
): ExpressMiddleware {
  const trustProxy =
    !("handleFetch" in clientOrConfig) && Boolean(clientOrConfig.trustProxy);
  const client = resolveClient(clientOrConfig, {
    observeStatus: true,
    observeBody: false,
  });

  return (req, res, next) => {
    const request = new Request(buildUrl(req), {
      method: req.method || "GET",
      headers: toHeaders(req),
    });
    const bodyText = serializeParsedBody(req.body);
    const peerIp = options.peerIp
      ? options.peerIp(req)
      : defaultExpressPeerIp(req, trustProxy);

    void client
      .evaluate(
        request,
        { peerIp, transport: options.transport?.(req) },
        bodyText,
      )
      .then(async (evaluation) => {
        if (evaluation.response) {
          res.statusCode = evaluation.response.status;
          for (const [k, v] of evaluation.response.headers.entries()) {
            res.setHeader(k, v);
          }
          const bytes = new Uint8Array(await evaluation.response.arrayBuffer());
          res.end(bytes);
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
        next();
      })
      .catch(next);
  };
}
