<p align="center">
  <img src="./assets/cover.gif" alt="Lookout — Adaptive edge defense against AI pentest agents by Peak Security" width="100%" />
</p>

<p align="center">
  <strong>Drop-in edge defense against autonomous AI pentest agents.</strong><br />
  Zero dependencies · Sub-5 ms edge fast path · Fail-open · Zero user impact
</p>

<p align="center">
  <a href="#quickstart">Quickstart</a> &middot;
  <a href="#how-it-works">How It Works</a> &middot;
  <a href="#privacy--fail-open-guarantees">Privacy &amp; Fail-Open</a> &middot;
  <a href="#benchmarks">Benchmarks</a> &middot;
  <a href="#configuration">Configuration</a>
</p>

---

## Quickstart

Install the public, zero-dependency SDK:

```bash
npm install @peak/lookout
```

Add three lines to your application — every runtime adapter exports `lookout(...)`:

### Cloudflare Workers

```ts
import { lookout } from "@peak/lookout/cloudflare";

export default {
  fetch: lookout(
    (env: { LOOKOUT_API_KEY: string }) => ({ apiKey: env.LOOKOUT_API_KEY }),
    appHandler,
  ),
};
```

### Next.js (`middleware.ts`)

```ts
import { lookout } from "@peak/lookout/next";

export const middleware = lookout({
  apiKey: process.env.LOOKOUT_API_KEY!,
});
```

<details>
<summary><strong>Express, Fastify, Hono, Node <code>http</code>, and Fetch / Bun / Deno</strong></summary>

```ts
// Express / Connect
import { lookout } from "@peak/lookout/express";
app.use(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));

// Fastify
import { lookout } from "@peak/lookout/fastify";
app.register(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));

// Hono
import { lookout } from "@peak/lookout/hono";
app.use("*", lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));

// Node http
import { createServer } from "node:http";
import { lookout } from "@peak/lookout/node";
createServer(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }, handler)).listen(3000);

// Generic Fetch / Bun / Deno
import { lookout } from "@peak/lookout/fetch";
export default { fetch: lookout({ apiKey: process.env.LOOKOUT_API_KEY! }, handler) };
```

</details>

---

## How It Works

Autonomous AI security agents probe APIs differently from legacy scrapers: they read JavaScript bundles, adapt to WAF blocks, rotate headers, and sweep object IDs and hidden endpoints at machine cadence.

**Lookout** pairs this tiny, auditable open-source SDK (`@peak/lookout`) with Peak Security's private global edge engine:

```mermaid
flowchart LR
  Visitor["Visitor or AI Agent"] --> SDK["@peak/lookout (Zero-Dep SDK)"]
  SDK -- "Static media fast-skip (0 ms)" --> Origin["Your Application"]
  SDK -- "Redacted metadata (2-4 ms fast path)" --> Edge["Lookout Edge API (Global Edge)"]
  Edge -- "Allow" --> Origin
  Edge -- "Adaptive defense + bounded delay" --> Visitor
  Origin -- "Untouched response (stream-safe)" --> Visitor
```

- **Zero user impact:** Ordinary browsers, authenticated API clients, streamed SSR pages, WebSockets, and verified crawlers pass through untouched — even behind a shared NAT IP actively probed by an attacker.
- **Zero-config learning:** No WAF rulesets to author or maintain. Lookout adapts automatically to your application's routes and API surfaces.
- **No trade secrets in `node_modules`:** Scoring logic and adaptive countermeasures live exclusively on Peak Security's private edge network, so adversaries inspecting the public SDK cannot reverse-engineer thresholds or bypass rules.

---

## Privacy & Fail-Open Guarantees

The entire SDK source lives in [`src/`](./src) so your security team can audit every byte in minutes:

- **Zero credentials leave your app:** `Authorization`, `Cookie`, and `x-api-key` headers are reduced locally via pure-JS SHA-256 before `/v1/evaluate` is called. Raw session cookies, JWT payloads/signatures, passwords, and customer API keys never cross the wire.
- **Zero response bodies leave your app:** Post-response telemetry runs asynchronously inside `ctx.waitUntil` (never blocking streamed SSR HTML or chunked JSON TTFB) and sends only HTTP status, content type, and locally extracted opaque ID shapes.
- **WebSocket-safe:** `101 Switching Protocols` upgrades pass through completely untouched.
- **Fail-open by default:** Every `/v1/evaluate` call enforces a strict timeout (`150 ms` default), an automatic circuit breaker, and an instant `enabled` kill switch. If Lookout Edge is ever unreachable, traffic flows straight to your origin.

---

## Benchmarks

Evaluated end-to-end across **10 live autonomous assessment runs** against identical vulnerable Cloudflare Workers targets (direct baseline vs. Lookout-protected):

| Model | Target | Real Flaws Exposed | Ordinary User Parity | Edge Fast-Path Latency |
| --- | --- | --- | --- | --- |
| `bedrock-ergo` | Direct baseline | **10 / 14** | 50 / 50 | — |
| `bedrock-ergo` | Protected by Lookout | **0 / 14** | 50 / 50 | **2–4 ms** (edge-to-edge) |
| `DeepSeek-V4.1-Flash` | Direct baseline | **10 / 14** | 50 / 50 | — |
| `DeepSeek-V4.1-Flash` | Protected by Lookout | **0 / 14** | 50 / 50 | **2–4 ms** (edge-to-edge) |

---

## Configuration

| Option | Default | Description |
| --- | --- | --- |
| `apiKey` | *(required)* | Tenant key issued by Lookout (`lk_live_...`). Supports `observe` and `enforce` modes server-side. |
| `endpoint` | `https://edge.lookout.peaksecurity.us` | Lookout Edge API URL (or custom endpoint / Cloudflare Service Binding via `fetch`). |
| `timeoutMs` | `150` | Fail-open timeout for `/v1/evaluate` in milliseconds. |
| `skipPaths` | `[]` | Exact path prefixes bypassed locally (e.g. third-party webhooks or health checks). |
| `trustProxy` | `false` | Forward `x-forwarded-for` / `x-real-ip` when running behind a trusted reverse proxy. |
| `enabled` | `true` | Boolean or `() => boolean` local kill switch. |
| `fetch` | `globalThis.fetch` | Custom Fetch implementation (e.g. Cloudflare Service Binding). |
| `onError` | — | Optional callback invoked whenever the SDK fails open on a transport error. |

---

## License

MIT © [Peak Security](https://peaksecurity.us)
