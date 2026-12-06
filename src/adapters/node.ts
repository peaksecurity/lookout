import type { IncomingMessage, ServerResponse } from "node:http";
import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
} from "../client";

export type NodeRequestListener = (
  req: IncomingMessage,
  res: ServerResponse,
) => void | Promise<void>;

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
): NodeRequestListener {
  const client = resolveClient(clientOrConfig);

  return async (req: IncomingMessage, res: ServerResponse) => {
    const request = new Request(buildRequestUrl(req), {
      method: req.method || "GET",
      headers: toHeaders(req),
    });

    const evaluation = await client.evaluate(request, {
      peerIp: req.socket.remoteAddress,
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
