import type { IncomingMessage, ServerResponse } from "node:http";
import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";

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

/**
 * Zero-dependency Express / Connect middleware adapter.
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
): ExpressMiddleware {
  const client = resolveClient(clientOrConfig);

  return (req, res, next) => {
    const request = new Request(buildUrl(req), {
      method: req.method || "GET",
      headers: toHeaders(req),
    });
    const bodyText = serializeParsedBody(req.body);

    void client
      .evaluate(request, { peerIp: req.socket.remoteAddress }, bodyText)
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
