# Agent Setup Guide for `@peaksec/lookout`

Use this checklist when adding `@peaksec/lookout` to a customer application. Keep the integration minimal: Lookout automatically learns route templates, client families, and app-matched canary trap endpoints with zero route configuration.

## 1. Pick the Matching Adapter

| Runtime / Framework | Import | Notes |
| --- | --- | --- |
| Cloudflare Workers | `@peaksec/lookout/cloudflare` | Pass `(env) => ({ apiKey: env.LOOKOUT_API_KEY })` so the client is cached once per isolate and receives `request.cf` + `ctx.waitUntil`. |
| Hono (Cloudflare Workers) | `@peaksec/lookout/hono` | Pass `(env) => ({ apiKey: env.LOOKOUT_API_KEY })` to `app.use("*", lookout(...))`. |
| Hono (Node / Bun / Deno) | `@peaksec/lookout/hono` | Pass `{ apiKey: process.env.LOOKOUT_API_KEY! }`. Set `trustProxy: true` only if behind a trusted reverse proxy. |
| Next.js Edge Middleware | `@peaksec/lookout/next` | Export `middleware = lookout(...)`. For sensitive App Router API routes that need full status + response-ID observation, wrap handlers with `lookoutRoute(...)`. |
| Fastify | `@peaksec/lookout/fastify` | Register at root scope: `app.register(lookout(...))`. Reads run in `onRequest`; body-bearing methods run in `preHandler` after body parsing. |
| Express / Connect | `@peaksec/lookout/express` | Mount **after** `express.json()` / body-parser middleware so parsed JSON bodies are screened. |
| Node `http` | `@peaksec/lookout/node` | Wrap the request listener passed to `createServer(...)`. |
| Generic Fetch / Bun / Deno | `@peaksec/lookout/fetch` | Wrap `fetch` and supply `options.peerIp` from your runtime's socket/client address. |

## 2. Lifecycle & Networking Rules (Critical)

1. **Create the client once at module/startup scope.** Never call `createLookoutClient(...)` or `lookout(...)` inside a per-request handler — recreating the client wipes the local policy cache and turns every request into a cold remote call.
2. **Pass the real client IP.** Cloudflare Workers and Next.js on Vercel extract it automatically. Behind another reverse proxy (ALB, nginx, Fly, Railway), set `trustProxy: true` (or supply `options.peerIp`). Never enable `trustProxy: true` on a directly exposed origin where clients can spoof `X-Forwarded-For`.
3. **Never hardcode API keys.** Read `LOOKOUT_API_KEY` from runtime secrets/environment variables. Start with an `observe` key, verify clean telemetry, then swap to an `enforce` key without changing code.

## 3. Minimal Optional Hints (Only Add When Needed)

Most applications need **zero** options beyond `apiKey`. Only add these when the application actually uses them:

- `authCookies`: exact cookie names (or `prefix*` for chunked cookies) if your app sets custom non-standard session cookies alongside many rotating UI cookies.
- `authHeaders`: custom authentication header names (e.g. `["x-hq-key"]`) that do not use `Authorization`, `x-api-key`, or standard `*-api-key` / `*-token` suffixes.
- `prosePaths`: path prefixes (e.g. `["/v1/chat", "/v1/speech/tts"]`) where authenticated users submit arbitrary code, HTML, SQL, or shell snippets as normal content.
- `skipPaths`: path prefixes (e.g. `["/health"]`) to bypass locally with zero overhead. Static media and CORS preflights are already bypassed automatically.
- `alertWebhookUrl` or `onAlert`: optional Slack/webhook or callback notified asynchronously (deduped per peer IP) when Lookout blocks a canary trap or high-confidence attack.

## 4. Verify Before Finishing

1. Run `npx @peaksec/lookout check`.
2. Confirm TypeScript compiles and the app starts cleanly with `LOOKOUT_API_KEY` unset/disabled (or set to an observe key) without breaking existing routes, streaming responses, or WebSockets.
