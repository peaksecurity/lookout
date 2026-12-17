import {
  resolveClient,
  type LookoutClient,
  type LookoutConfig,
  type LookoutEvaluation,
} from "../client";
import type { LookoutTransport } from "../protocol";

export interface FastifyLikeRequest {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string | readonly string[] | undefined>>;
  readonly protocol?: string | undefined;
  readonly hostname?: string | undefined;
  readonly ip?: string | undefined;
  readonly body?: unknown;
  readonly socket?: { readonly remoteAddress?: string | undefined } | undefined;
}

export interface FastifyLikeReply {
  readonly statusCode: number;
  code(statusCode: number): FastifyLikeReply;
  header(name: string, value: string): FastifyLikeReply;
  getHeader?(name: string): string | number | string[] | undefined;
  send(payload?: unknown): unknown;
}

export interface FastifyLikeInstance {
  addHook(
    name: "onRequest" | "preHandler",
    hook: (request: FastifyLikeRequest, reply: FastifyLikeReply) => Promise<unknown>,
  ): unknown;
  addHook(
    name: "onResponse",
    hook: (request: FastifyLikeRequest, reply: FastifyLikeReply) => Promise<void>,
  ): unknown;
}

export interface FastifyAdapterOptions {
  readonly peerIp?: ((request: FastifyLikeRequest) => string | undefined) | undefined;
  readonly transport?:
    | ((request: FastifyLikeRequest) => LookoutTransport | undefined)
    | undefined;
}

export type FastifyPlugin = ((instance: FastifyLikeInstance) => Promise<void>) & {
  [key: symbol]: unknown;
};

function buildUrl(req: FastifyLikeRequest): string {
  const proto = req.protocol || "http";
  const hostHeader = req.headers.host;
  const host =
    req.hostname ||
    (typeof hostHeader === "string" ? hostHeader : undefined) ||
    "localhost";
  const path = req.url || "/";
  return `${proto}://${host}${path.startsWith("/") ? path : `/${path}`}`;
}

function toHeaders(req: FastifyLikeRequest): Headers {
  const headers = new Headers();
  for (const [key, val] of Object.entries(req.headers)) {
    if (val === undefined) continue;
    if (Array.isArray(val)) {
      for (const item of val) headers.append(key, item);
    } else if (typeof val === "string") {
      headers.set(key, val);
    }
  }
  return headers;
}

function serializeBody(body: unknown): string | undefined {
  if (body === undefined || body === null) return undefined;
  if (typeof body === "string") return body;
  if (body instanceof Uint8Array) return new TextDecoder().decode(body);
  try {
    return JSON.stringify(body);
  } catch {
    return undefined;
  }
}

function defaultFastifyPeerIp(
  req: FastifyLikeRequest,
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
  return req.socket?.remoteAddress ?? req.ip;
}

function isBodyBearingMethod(method: string): boolean {
  const m = method.toUpperCase();
  return m !== "GET" && m !== "HEAD" && m !== "OPTIONS";
}

/**
 * Zero-dependency Fastify plugin adapter. Register at root scope:
 * `app.register(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }))`.
 *
 * Evaluates reads in `onRequest` and body-bearing requests in `preHandler`
 * (after Fastify's body parser populates `request.body`).
 */
export function lookout(
  clientOrConfig: LookoutClient | LookoutConfig,
  options: FastifyAdapterOptions = {},
): FastifyPlugin {
  const trustProxy =
    !("handleFetch" in clientOrConfig) && Boolean(clientOrConfig.trustProxy);
  const client = resolveClient(clientOrConfig, {
    observeStatus: true,
    observeBody: false,
  });

  const plugin = async (instance: FastifyLikeInstance) => {
    const pending = new WeakMap<
      FastifyLikeRequest,
      { readonly evaluation: LookoutEvaluation; readonly request: Request }
    >();

    const runEvaluate = async (
      req: FastifyLikeRequest,
      reply: FastifyLikeReply,
    ): Promise<unknown> => {
      if (pending.has(req)) return undefined;
      const request = new Request(buildUrl(req), {
        method: req.method || "GET",
        headers: toHeaders(req),
      });
      const peerIp = options.peerIp
        ? options.peerIp(req)
        : defaultFastifyPeerIp(req, trustProxy);
      const transport = options.transport?.(req);
      const bodyText = serializeBody(req.body);

      const evaluation = await client.evaluate(
        request,
        { peerIp, transport },
        bodyText,
      );
      if (evaluation.response) {
        reply.code(evaluation.response.status);
        for (const [key, value] of evaluation.response.headers.entries()) {
          reply.header(key, value);
        }
        const bytes = new Uint8Array(await evaluation.response.arrayBuffer());
        return reply.send(bytes);
      }
      pending.set(req, { evaluation, request });
      return undefined;
    };

    instance.addHook("onRequest", async (req, reply) => {
      if (isBodyBearingMethod(req.method || "GET")) {
        return undefined;
      }
      return runEvaluate(req, reply);
    });

    instance.addHook("preHandler", async (req, reply) => {
      if (pending.has(req)) return undefined;
      return runEvaluate(req, reply);
    });

    instance.addHook("onResponse", async (req, reply) => {
      const entry = pending.get(req);
      if (!entry) return;
      pending.delete(req);
      const ct = reply.getHeader?.("content-type");
      const headers = new Headers();
      if (typeof ct === "string") headers.set("content-type", ct);
      await client.observe(
        entry.evaluation,
        entry.request,
        new Response(null, { status: reply.statusCode, headers }),
      );
    });
  };

  return Object.assign(plugin, { [Symbol.for("skip-override")]: true });
}
