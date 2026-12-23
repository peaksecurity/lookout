<p align="center">
  <img src="./assets/cover.gif" alt="Lookout — Adaptive edge defense against AI pentest agents by Peak Security" width="100%" />
</p>

<p align="center">
  <strong>Edge defense built for autonomous AI pentest agents.</strong><br />
  Zero dependencies · Sub-5 ms edge fast path · Fail-open · Zero user impact
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#why-lookout">Why Lookout</a> &middot;
  <a href="#privacy--reliability">Privacy &amp; Reliability</a> &middot;
  <a href="#results">Results</a> &middot;
  <a href="#configuration">Configuration</a>
</p>

---

## Quickstart

```bash
npm install @peaksec/lookout
npx @peaksec/lookout init
```

Drop `lookout(...)` into your app in three lines (using a coding agent? Point it at [`AGENT_SETUP.md`](./AGENT_SETUP.md)):

### Cloudflare Workers

```ts
import { lookout } from "@peaksec/lookout/cloudflare";

export default {
  fetch: lookout(
    (env: { LOOKOUT_API_KEY: string }) => ({ apiKey: env.LOOKOUT_API_KEY }),
    appHandler,
  ),
};
```

### Next.js (`middleware.ts`)

```ts
import { lookout } from "@peaksec/lookout/next";

export const middleware = lookout({
  apiKey: process.env.LOOKOUT_API_KEY!,
});
```

<details>
<summary><strong>Express, Fastify, Hono, Node <code>http</code>, and Fetch / Bun / Deno</strong></summary>

```ts
// Express / Connect
import { lookout } from "@peaksec/lookout/express";
app.use(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));

// Fastify
import { lookout } from "@peaksec/lookout/fastify";
app.register(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));

// Hono (Cloudflare Workers or Node/Bun)
import { lookout } from "@peaksec/lookout/hono";
app.use("*", lookout((env: { LOOKOUT_API_KEY: string }) => ({ apiKey: env.LOOKOUT_API_KEY })));

// Next.js App Router API route (optional full response-body ID observation)
import { lookoutRoute } from "@peaksec/lookout/next";
export const POST = lookoutRoute({ apiKey: process.env.LOOKOUT_API_KEY! }, async (req) => ...);

// Node http
import { createServer } from "node:http";
import { lookout } from "@peaksec/lookout/node";
createServer(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }, handler)).listen(3000);

// Generic Fetch / Bun / Deno
import { lookout } from "@peaksec/lookout/fetch";
export default { fetch: lookout({ apiKey: process.env.LOOKOUT_API_KEY! }, handler) };
```

</details>

---

## Why Lookout

Traditional WAFs rely on static regex rules and IP blocks designed for legacy scanners. Autonomous AI agents read your client bundles, mimic browser headers, adapt around 403s, and chain API probes across endpoints and object IDs.

Lookout sits in front of your routes as lightweight middleware backed by Peak Security's global edge network:

```mermaid
flowchart LR
  Visitor["Visitor or AI Agent"] --> SDK["@peaksec/lookout"]
  SDK -- "Static assets (0 ms)" --> Origin["Your App"]
  SDK -- "Sanitized metadata (<5 ms fast path)" --> Edge["Lookout Edge"]
  Edge -- "Allow" --> Origin
  Edge -- "Contain & respond" --> Visitor
  Origin -- "Untouched response" --> Visitor
```

- **Zero user impact:** Real browsers, authenticated API clients, streamed SSR pages, WebSockets, and verified crawlers pass through byte-for-byte untouched — even from a shared office or carrier NAT IP actively running a scan.
- **Zero rules to write or maintain:** Lookout learns your application's normal routes, traffic patterns, and app-matched canary trap endpoints automatically, with no regex rulesets or allowlists to babysit.
- **Safe rollout with Observe mode:** Start in `observe` mode to inspect detections against live traffic without changing a single response, then switch to `enforce` by swapping your API key — no code deploy needed.

---

## Privacy & Reliability

The entire SDK lives in [`src/`](./src) with zero runtime dependencies so your team can audit every line:

- **Credentials & PII never leave your server:** `Authorization`, `Cookie`, and `x-api-key` headers are hashed locally with pure-JS SHA-256; sensitive URL query parameters (`token`, `code`, `secret`, `password`, `sig`, `reset`, `otp`, `email`, etc.) and fragments are scrubbed locally; and passwords, secrets, tokens, OTPs, payment card fields, and contact PII inside JSON/form request bodies are replaced with `[REDACTED]` before leaving your runtime. Set `inspectBodies: false` for zero request-body egress.
- **Response bodies & JS assets stay untouched:** Post-response telemetry runs asynchronously in the background (`ctx.waitUntil`) and reports only HTTP status, content type, and locally extracted resource ID shapes (UUIDs, prefixed IDs, and structured numeric IDs) — never raw response bodies. Customer `.js` files are never mutated by default (`augmentScannerBundles: false`), and even when opted in the SDK emits strictly validated non-executable comments only (never remote JS). Containment responses enforce `X-Content-Type-Options: nosniff`, strip `Set-Cookie`, and sandbox HTML responses (`Content-Security-Policy: sandbox; default-src 'none'; script-src 'none'`).
- **Streaming & WebSocket native:** Streamed SSR HTML, Server-Sent Events, and `101 Switching Protocols` WebSocket upgrades pass straight through without buffering or response wrapping.
- **Fail-open by design:** Every edge check runs under a tight timeout (`100 ms` default) with a brownout-aware circuit breaker (tripping on consecutive errors or elevated failure rates with single-probe recovery), short-TTL local fast-path leases for verified repeat reads, and an instant `enabled` kill switch. If Lookout Edge is ever unreachable, traffic flows straight to your origin.

---

## Request samples

By default the SDK emits one `lookout_request_sample` JSON line to the host application's
console for each evaluated, allowed request with an observed origin response. This includes
local cache hits and HTTP errors. An allow decision does not establish that a request was
legitimate. Skips, fail-open passes, intercepted requests and Next.js middleware without
an origin response are excluded. With the low-level client, call `observe` once per response.
Samples stay in the host's logs by default. The SDK does not upload them to Lookout.

The event contains the UTC epoch minute of observation, sample rate, local or edge source,
method category, origin status, presence of an authentication signal, content type category
and a size bucket computed as `floor(log2(1 + Content-Length))`. Missing or invalid lengths
are `null`. The sampler never reads the body or exports field names, values, raw URLs,
query strings, header values or client identifiers. Existing request inspection is separate.

Set `requestSampling: { rate: 0 }` to disable. To sample 5% and send records to your own
queue instead of the console, use this SDK configuration inside your Worker:

```ts
requestSampling: {
  rate: 0.05,
  routes: ["/cart", "/orders/{id}"],
  write: (sample) => env.REQUEST_SAMPLES.send(sample),
},
```

Only list public, static templates. A route is `null` unless its normalized path exactly
matches a configured template. Delivery is best effort. Synchronous logging and writer
work add request overhead. The SDK passes asynchronous writes to `waitUntil` where available
without waiting for delivery. Your destination controls access, retention and downstream
sampling. Budget for log volume before upgrading.

## Results

Benchmarked end-to-end across **10 live autonomous AI pentest runs** against identical vulnerable Cloudflare Workers applications (unprotected baseline vs. Lookout-protected):

| Setup | Real Vulnerabilities Exposed | Real-User Parity | Edge Fast-Path Latency |
| --- | --- | --- | --- |
| Unprotected baseline | **10 / 14** | 50 / 50 | — |
| Protected by Lookout | **0 / 14** | 50 / 50 | **2–4 ms** (edge-to-edge) |

---

## Configuration

| Option | Default | Description |
| --- | --- | --- |
| `apiKey` | *(required)* | Lookout API key (`lk_live_...`). Mode (`observe` or `enforce`) is bound to the key. |
| `endpoint` | `https://edge.lookout.peaksecurity.us` | Lookout Edge URL, or pair with `fetch` for a Cloudflare Service Binding. |
| `timeoutMs` | `500` | Fail-open timeout for edge evaluation in milliseconds. |
| `inspectBodies` | `true` | Inspect sanitized non-GET JSON/form bodies (passwords, tokens, cards, OTPs, and PII are always scrubbed locally). Set `false` for zero request-body egress. |
| `redactBodyFields` | `[]` | Additional JSON/form request body field names to scrub locally alongside the built-in credential/PII list. |
| `augmentScannerBundles` | `false` | Opt-in: append strictly validated non-executable route comments to `.js` bundles for flagged automated clients. Customer `.js` files are untouched when `false`. |
| `localCache` | `true` | Honor server-issued short-TTL local leases for verified clean reads (zero network hops; instantly evicted on error or flag). |
| `skipPaths` | `[]` | Path prefixes bypassed locally without an edge check (e.g. webhooks or `/health`). Clean static media and CORS `OPTIONS` preflights are bypassed automatically. |
| `authCookies` | — | Optional exact session cookie names (or `prefix*` for chunked cookies) when using custom session cookies alongside rotating UI cookies. |
| `authHeaders` | — | Optional custom auth header names (e.g. `["x-hq-key"]`) hashed locally before transmission. |
| `prosePaths` | — | Optional path prefixes where authenticated users submit code, HTML, SQL, or shell text (e.g. `["/v1/chat", "/v1/speech/tts"]`). |
| `alertWebhookUrl` | — | Optional Slack or webhook URL notified asynchronously (deduped per peer IP) on canary traps and high-confidence blocks. |
| `requestSampling` | `{ rate: 1 }` | [Request samples](#request-samples) for allowed traffic. Set the rate to zero to disable. |
| `onAlert` | — | Optional async callback invoked (deduped per peer IP) on canary traps and high-confidence blocks. |
| `trustProxy` | `false` | Forward `x-forwarded-for` / `x-real-ip` when deployed behind a trusted proxy. |
| `enabled` | `true` | Boolean or `() => boolean` instant kill switch. |
| `fetch` | `globalThis.fetch` | Custom `fetch` implementation (e.g. Cloudflare Service Binding). |
| `onError` | — | Optional callback invoked when the SDK fails open on a transport error. |

---

## Access & Security

Request an API key at [peaksecurity.us](https://peaksecurity.us) or email [security@peaksecurity.us](mailto:security@peaksecurity.us). See [SECURITY.md](./SECURITY.md) for responsible disclosure.

## License

MIT © [Peak Security](https://peaksecurity.us)
