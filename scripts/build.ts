import { chmodSync, rmSync } from "node:fs";
import { resolve } from "node:path";

const pkgRoot = resolve(import.meta.dir, "..");
const distDir = resolve(pkgRoot, "dist");
const typesDir = resolve(pkgRoot, ".types");

rmSync(distDir, { recursive: true, force: true });
rmSync(typesDir, { recursive: true, force: true });

const entrypoints = [
  "src/index.ts",
  "src/adapters/fetch.ts",
  "src/adapters/cloudflare.ts",
  "src/adapters/next.ts",
  "src/adapters/express.ts",
  "src/adapters/fastify.ts",
  "src/adapters/hono.ts",
  "src/adapters/node.ts",
].map((rel) => resolve(pkgRoot, rel));

const result = await Bun.build({
  entrypoints,
  outdir: distDir,
  root: resolve(pkgRoot, "src"),
  format: "esm",
  target: "browser",
  splitting: true,
  minify: false,
  external: ["node:http"],
});

if (!result.success) {
  for (const log of result.logs) {
    console.error(log);
  }
  process.exit(1);
}

const cliResult = await Bun.build({
  entrypoints: [resolve(pkgRoot, "src/cli.ts")],
  outdir: distDir,
  root: resolve(pkgRoot, "src"),
  format: "esm",
  target: "node",
  splitting: false,
  minify: false,
  banner: "#!/usr/bin/env node",
});

if (!cliResult.success) {
  for (const log of cliResult.logs) {
    console.error(log);
  }
  process.exit(1);
}
chmodSync(resolve(distDir, "cli.js"), 0o755);

const tsgo = Bun.spawnSync(
  [resolve(pkgRoot, "node_modules/.bin/tsgo"), "-p", resolve(pkgRoot, "tsconfig.json")],
  { cwd: pkgRoot, stdout: "inherit", stderr: "inherit" },
);

if (tsgo.exitCode !== 0) {
  process.exit(tsgo.exitCode ?? 1);
}

console.log(
  `Built @peaksec/lookout (${result.outputs.length + cliResult.outputs.length} JS artifacts + declarations)`,
);
