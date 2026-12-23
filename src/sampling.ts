import type { LookoutEvaluation } from "./client";
import { normalizeLocalPath } from "./gate";

export interface RequestSample {
  readonly event: "lookout_request_sample";
  readonly sampleRate: number;
  readonly minute: number;
  readonly source: "local" | "edge";
  readonly method: string;
  readonly route: string | null;
  readonly hasAuthSignal: boolean;
  readonly contentType: "json" | "form" | "multipart" | "other" | null;
  readonly declaredSizeLog2: number | null;
  readonly status: number;
}

export interface RequestSampling {
  /** Probability per allowed request with an origin response, from 0 to 1. */
  readonly rate: number;
  /** Only these application-provided path templates may appear in samples. */
  readonly routes?: readonly string[];
  /** Replaces the default local JSON log. */
  readonly write?: (sample: RequestSample) => void | Promise<void>;
}

function contentType(headers: Headers): RequestSample["contentType"] {
  const type = headers.get("content-type")?.split(";", 1)[0]?.trim().toLowerCase();
  if (!type) return null;
  if (type === "application/json" || type.endsWith("+json")) return "json";
  if (type === "application/x-www-form-urlencoded") return "form";
  if (type === "multipart/form-data") return "multipart";
  return "other";
}

function declaredSizeLog2(headers: Headers): number | null {
  const value = headers.get("content-length");
  if (!value || !/^\d+$/.test(value)) return null;
  const bytes = Number(value);
  return Number.isSafeInteger(bytes) ? Math.floor(Math.log2(1 + bytes)) : null;
}

function logSample(sample: RequestSample): void {
  console.log(JSON.stringify(sample));
}

export function createRequestSampler(
  { rate, routes, write = logSample }: RequestSampling = { rate: 1 },
) {
  if (!Number.isFinite(rate) || rate < 0 || rate > 1 || typeof write !== "function") {
    throw new TypeError("Invalid requestSampling rate or writer");
  }
  if (rate === 0) return;
  const allowed = new Set(routes);
  let warned = false;
  function reportFailure(): void {
    // Avoid logging sink errors (which can contain customer data) or flooding the host.
    if (warned) return;
    warned = true;
    console.warn("Lookout request sampling failed");
  }

  return (
    request: Request,
    evaluation: LookoutEvaluation,
    status: number,
    waitUntil?: (task: Promise<unknown>) => void,
  ): void => {
    // Exclude skipped and fail-open requests, which have no completed decision.
    if (evaluation.action !== "allow" || !(evaluation.leased || evaluation.decisionId)) return;
    if (rate < 1 && Math.random() >= rate) return;
    try {
      // Normalized paths can still contain personal data. Only emit configured templates.
      const path = allowed.size ? normalizeLocalPath(request.url) : undefined;
      const sample: RequestSample = {
        event: "lookout_request_sample",
        sampleRate: rate,
        minute: Math.floor(Date.now() / 60_000),
        source: evaluation.leased ? "local" : "edge",
        method: /^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)$/.test(request.method)
          ? request.method
          : "OTHER",
        route: path && !path.anomalous && allowed.has(path.template) ? path.template : null,
        hasAuthSignal: !!evaluation.localAuthKey && evaluation.localAuthKey !== "anon",
        contentType: contentType(request.headers),
        declaredSizeLog2: declaredSizeLog2(request.headers),
        status,
      };
      const task = write(sample);
      if (task) {
        const pending = task.catch(reportFailure);
        waitUntil?.(pending);
      }
    } catch {
      reportFailure();
    }
  };
}
