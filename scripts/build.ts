import { copyFileSync, mkdirSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { dirname, join, resolve } from "node:path";

const root = resolve(dirname(new URL(import.meta.url).pathname), "..");
const artifactsDir = join(root, "deploy", "takoform-edge-v1", "artifacts");
const workerOutDir = join(artifactsDir, "worker");
const assetsOutDir = join(artifactsDir, "assets");
const migrationsOutDir = join(artifactsDir, "migrations");

// Clean application-owned output directories so no stale files survive rebuilds
rmSync(workerOutDir, { recursive: true, force: true });
rmSync(assetsOutDir, { recursive: true, force: true });
rmSync(migrationsOutDir, { recursive: true, force: true });
mkdirSync(workerOutDir, { recursive: true });
mkdirSync(assetsOutDir, { recursive: true });
mkdirSync(migrationsOutDir, { recursive: true });

// 1. Build Pure Web-Standard Worker bundle
const workerBuild = await Bun.build({
  entrypoints: [join(root, "src", "worker", "index.ts")],
  outdir: workerOutDir,
  naming: "index.mjs",
  target: "browser",
  format: "esm",
  minify: true,
});

if (!workerBuild.success) {
  for (const log of workerBuild.logs) console.error(log);
  process.exit(1);
}

const workerCode = readFileSync(join(workerOutDir, "index.mjs"), "utf8");

// Guard: Worker bundle MUST contain zero node:* or bun:* imports (including bare side-effect imports)
const forbiddenRuntimeImport =
  /(?:\bfrom\s*["'](?:node|bun):|\bimport\s*["'](?:node|bun):|\bimport\s*\(\s*["'](?:node|bun):|\brequire\s*\(\s*["'](?:node|bun):)/u;
if (forbiddenRuntimeImport.test(workerCode)) {
  console.error("ERROR: Worker bundle contains forbidden node:* or bun:* runtime import!");
  process.exit(1);
}

// 2. Build Browser Client SPA bundle
const clientBuild = await Bun.build({
  entrypoints: [join(root, "src", "client", "main.ts")],
  outdir: assetsOutDir,
  naming: "app.js",
  target: "browser",
  format: "esm",
  minify: true,
});

if (!clientBuild.success) {
  for (const log of clientBuild.logs) console.error(log);
  process.exit(1);
}

copyFileSync(join(root, "public", "index.html"), join(assetsOutDir, "index.html"));
copyFileSync(join(root, "public", "icon.svg"), join(assetsOutDir, "icon.svg"));
copyFileSync(join(root, "src", "client", "styles.css"), join(assetsOutDir, "styles.css"));

// 3. Copy all sorted SQL migrations deterministically
const migrationFiles = readdirSync(join(root, "migrations"))
  .filter((f) => f.endsWith(".sql"))
  .sort();
if (migrationFiles.length === 0) {
  console.error("ERROR: No SQL migrations found in migrations/");
  process.exit(1);
}
for (const file of migrationFiles) {
  copyFileSync(join(root, "migrations", file), join(migrationsOutDir, file));
}

console.log(
  `Built takos-links artifacts: worker=${workerCode.length} bytes (0 node:/bun: imports), assets=4 files, migrations=${migrationFiles.length} file(s)`,
);
