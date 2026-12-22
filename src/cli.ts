import { existsSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";

type Framework =
  | "cloudflare"
  | "hono-cloudflare"
  | "hono"
  | "next"
  | "fastify"
  | "express"
  | "node"
  | "fetch";

interface DetectionResult {
  readonly framework: Framework;
  readonly hasPackageInstalled: boolean;
  readonly hasEnvKey: boolean;
  readonly suggestedAuthCookies: readonly string[];
}

function readJsonSafe(path: string): Record<string, unknown> | undefined {
  if (!existsSync(path)) return undefined;
  try {
    return JSON.parse(readFileSync(path, "utf8")) as Record<string, unknown>;
  } catch {
    return undefined;
  }
}

function hasEnvKeyConfigured(cwd: string): boolean {
  if (process.env.LOOKOUT_API_KEY) return true;
  for (const name of [".env", ".env.local", ".dev.vars"]) {
    const file = join(cwd, name);
    if (!existsSync(file)) continue;
    try {
      const content = readFileSync(file, "utf8");
      if (/^\s*LOOKOUT_API_KEY\s*=\s*\S+/m.test(content)) return true;
    } catch {
      // ignore unreadable env file
    }
  }
  return false;
}

function detectProject(cwd: string): DetectionResult {
  const pkg = readJsonSafe(join(cwd, "package.json"));
  const deps: Record<string, unknown> = {
    ...(typeof pkg?.dependencies === "object" && pkg.dependencies !== null
      ? (pkg.dependencies as Record<string, unknown>)
      : {}),
    ...(typeof pkg?.devDependencies === "object" && pkg.devDependencies !== null
      ? (pkg.devDependencies as Record<string, unknown>)
      : {}),
  };

  const hasWrangler =
    existsSync(join(cwd, "wrangler.jsonc")) ||
    existsSync(join(cwd, "wrangler.json")) ||
    existsSync(join(cwd, "wrangler.toml"));
  const hasNextConfig =
    existsSync(join(cwd, "next.config.ts")) ||
    existsSync(join(cwd, "next.config.mjs")) ||
    existsSync(join(cwd, "next.config.js"));

  let framework: Framework = "fetch";
  if ("hono" in deps) {
    framework = hasWrangler ? "hono-cloudflare" : "hono";
  } else if (hasWrangler || "wrangler" in deps || "@cloudflare/workers-types" in deps) {
    framework = "cloudflare";
  } else if ("next" in deps || hasNextConfig) {
    framework = "next";
  } else if ("fastify" in deps) {
    framework = "fastify";
  } else if ("express" in deps) {
    framework = "express";
  } else if (pkg) {
    framework = "node";
  }

  const suggestedAuthCookies: string[] = [];
  if ("next-auth" in deps || "@auth/core" in deps) {
    suggestedAuthCookies.push("next-auth.session-token*", "__Secure-authjs.session-token*");
  }
  if ("better-auth" in deps) {
    suggestedAuthCookies.push("better-auth.session_token", "__Secure-better-auth.session_token");
  }
  if ("@clerk/nextjs" in deps || "@clerk/backend" in deps) {
    suggestedAuthCookies.push("__session");
  }

  return {
    framework,
    hasPackageInstalled: "@peaksec/lookout" in deps,
    hasEnvKey: hasEnvKeyConfigured(cwd),
    suggestedAuthCookies,
  };
}

function snippetFor(framework: Framework): string {
  switch (framework) {
    case "cloudflare":
      return `import { lookout } from "@peaksec/lookout/cloudflare";

export default {
  fetch: lookout(
    (env: { LOOKOUT_API_KEY: string }) => ({ apiKey: env.LOOKOUT_API_KEY }),
    appHandler,
  ),
};`;
    case "hono-cloudflare":
      return `import { lookout } from "@peaksec/lookout/hono";

app.use(
  "*",
  lookout((env: { LOOKOUT_API_KEY: string }) => ({ apiKey: env.LOOKOUT_API_KEY })),
);`;
    case "hono":
      return `import { lookout } from "@peaksec/lookout/hono";

app.use("*", lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));`;
    case "next":
      return `// middleware.ts
import { lookout } from "@peaksec/lookout/next";

export const middleware = lookout({ apiKey: process.env.LOOKOUT_API_KEY! });`;
    case "fastify":
      return `import { lookout } from "@peaksec/lookout/fastify";

app.register(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));`;
    case "express":
      return `import { lookout } from "@peaksec/lookout/express";

app.use(express.json());
app.use(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }));`;
    case "node":
      return `import { createServer } from "node:http";
import { lookout } from "@peaksec/lookout/node";

createServer(lookout({ apiKey: process.env.LOOKOUT_API_KEY! }, handler)).listen(3000);`;
    case "fetch":
      return `import { lookout } from "@peaksec/lookout/fetch";

export default {
  fetch: lookout({ apiKey: process.env.LOOKOUT_API_KEY! }, handler),
};`;
  }
}

function runInit(cwd: string): void {
  const det = detectProject(cwd);
  console.log(`Lookout setup - detected runtime: ${det.framework}`);
  console.log("");
  if (!det.hasPackageInstalled) {
    console.log("1. Install the SDK:");
    console.log("   npm install @peaksec/lookout");
    console.log("");
  }
  console.log(`${det.hasPackageInstalled ? "1" : "2"}. Add Lookout once at module/app startup (keeps local policy warm):`);
  console.log("");
  console.log(snippetFor(det.framework));
  console.log("");
  if (!det.hasEnvKey) {
    console.log(`${det.hasPackageInstalled ? "2" : "3"}. Set LOOKOUT_API_KEY in your runtime environment (start with an observe key, then swap to enforce).`);
    console.log("");
  }
  console.log("Optional hints (only add if needed - Lookout auto-learns routes and canary traps by default):");
  if (det.suggestedAuthCookies.length > 0) {
    console.log(`  - authCookies: ${JSON.stringify(det.suggestedAuthCookies)}`);
  } else {
    console.log("  - authCookies / authHeaders: only if your app uses non-standard session cookies or custom auth headers");
  }
  console.log('  - prosePaths: e.g. ["/v1/chat", "/v1/speech/tts"] if authenticated users submit code/HTML/SQL text');
  console.log("  - alertWebhookUrl / onAlert: optional Slack or webhook notifications for canary traps and blocks");
  console.log("");
  console.log("Using a coding agent? Point it at: node_modules/@peaksec/lookout/AGENT_SETUP.md");
}

function runCheck(cwd: string): void {
  const det = detectProject(cwd);
  const candidates = [
    "src/index.ts",
    "src/worker.ts",
    "src/server.ts",
    "src/app.ts",
    "middleware.ts",
    "src/middleware.ts",
    "index.ts",
    "server.ts",
    "app.ts",
  ];

  let foundImportFile: string | undefined;
  let perRequestClientWarning = false;

  for (const rel of candidates) {
    const full = join(cwd, rel);
    if (!existsSync(full)) continue;
    try {
      const content = readFileSync(full, "utf8");
      if (content.includes("@peaksec/lookout")) {
        foundImportFile = rel;
        if (
          /async\s+(?:fetch|function)\b[\s\S]{0,400}(?:createLookoutClient|lookout\s*\()/m.test(
            content,
          )
        ) {
          perRequestClientWarning = true;
        }
        break;
      }
    } catch {
      // ignore unreadable source file
    }
  }

  console.log(`Lookout check (${resolve(cwd)}):`);
  console.log(`  - Runtime detected: ${det.framework}`);
  console.log(`  - @peaksec/lookout in package.json: ${det.hasPackageInstalled ? "OK" : "MISSING"}`);
  console.log(`  - LOOKOUT_API_KEY present locally: ${det.hasEnvKey ? "OK" : "NOT SET (ensure secret is set in production)"}`);
  console.log(`  - Adapter import found: ${foundImportFile ? `OK (${foundImportFile})` : "NOT FOUND in standard entrypoints"}`);
  if (perRequestClientWarning) {
    console.log("  - WARNING: initialize lookout(...) or createLookoutClient(...) once at module scope, not inside each request.");
  }

  if (!det.hasPackageInstalled) {
    process.exitCode = 1;
  }
}

const cmd = process.argv[2] ?? "init";
const cwd = process.cwd();

if (cmd === "init") {
  runInit(cwd);
} else if (cmd === "check") {
  runCheck(cwd);
} else {
  console.log("Usage: npx @peaksec/lookout <init|check>");
  console.log("  init   Detect framework and print minimal setup snippet");
  console.log("  check  Verify @peaksec/lookout installation and lifecycle setup");
  if (cmd !== "--help" && cmd !== "-h") {
    process.exitCode = 1;
  }
}
