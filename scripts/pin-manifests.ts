/**
 * Generates immutable GitHub raw SHA-pinned manifests for Takoform Edge v1:
 *   Mode 1 (`--write-manifests <repo> <sha1>`):
 *     Writes worker-manifest.json, assets-manifest.json, schema-manifest.json referencing <sha1>.
 *   Mode 2 (`--pin-variables <repo> <sha2>`):
 *     Updates deploy/takoform-edge-v1/variables.tf defaults to point to the manifests at <sha2>
 *     with their exact SHA-256 digests.
 */
import { createHash } from "node:crypto";
import { readdirSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { dirname, join, relative, resolve } from "node:path";

const root = resolve(dirname(new URL(import.meta.url).pathname), "..");
const tfDir = join(root, "deploy", "takoform-edge-v1");
const artifactsDir = join(tfDir, "artifacts");

function sha256File(path: string): string {
  return createHash("sha256").update(readFileSync(path)).digest("hex");
}

function mediaTypeFor(path: string): string {
  if (path.endsWith(".mjs") || path.endsWith(".js")) return "application/javascript";
  if (path.endsWith(".css")) return "text/css";
  if (path.endsWith(".html")) return "text/html";
  if (path.endsWith(".svg")) return "image/svg+xml";
  if (path.endsWith(".sql")) return "application/sql";
  if (path.endsWith(".json")) return "application/json";
  return "application/octet-stream";
}

function listFilesSorted(dir: string): string[] {
  const out: string[] = [];
  const walk = (curr: string) => {
    for (const entry of readdirSync(curr).sort()) {
      const full = join(curr, entry);
      if (statSync(full).isDirectory()) walk(full);
      else out.push(full);
    }
  };
  walk(dir);
  return out;
}

const [mode, repoSlug, commitSha] = process.argv.slice(2);
if (!mode || !repoSlug || !commitSha || !/^[0-9a-f]{40}$/u.test(commitSha)) {
  console.error(
    "Usage:\n  bun scripts/pin-manifests.ts --write-manifests takos-inc/<repo> <40-hex-sha1>\n  bun scripts/pin-manifests.ts --pin-variables takos-inc/<repo> <40-hex-sha2>",
  );
  process.exit(1);
}

const rawBase = `https://raw.githubusercontent.com/${repoSlug}/${commitSha}/deploy/takoform-edge-v1/artifacts`;

if (mode === "--write-manifests") {
  const workerPath = join(artifactsDir, "worker", "index.mjs");
  const workerManifest = {
    entrypoint: "index.mjs",
    files: [
      {
        path: "index.mjs",
        url: `${rawBase}/worker/index.mjs`,
        sha256: sha256File(workerPath),
        mediaType: "application/javascript+module",
      },
    ],
  };
  writeFileSync(
    join(artifactsDir, "worker-manifest.json"),
    `${JSON.stringify(workerManifest, null, 2)}\n`,
  );

  const assetFiles = listFilesSorted(join(artifactsDir, "assets"));
  const assetsManifest = {
    files: assetFiles.map((abs) => {
      const rel = relative(join(artifactsDir, "assets"), abs).replace(/\\/gu, "/");
      return {
        path: rel,
        url: `${rawBase}/assets/${rel}`,
        sha256: sha256File(abs),
        mediaType: mediaTypeFor(rel),
      };
    }),
  };
  writeFileSync(
    join(artifactsDir, "assets-manifest.json"),
    `${JSON.stringify(assetsManifest, null, 2)}\n`,
  );

  const migrationFiles = listFilesSorted(join(artifactsDir, "migrations"));
  const schemaManifest = {
    files: migrationFiles.map((abs) => {
      const rel = relative(join(artifactsDir, "migrations"), abs).replace(/\\/gu, "/");
      return {
        path: rel,
        url: `${rawBase}/migrations/${rel}`,
        sha256: sha256File(abs),
        mediaType: "application/sql",
      };
    }),
  };
  writeFileSync(
    join(artifactsDir, "schema-manifest.json"),
    `${JSON.stringify(schemaManifest, null, 2)}\n`,
  );

  console.log(`Wrote 3 manifests pinned to ${commitSha}`);
} else if (mode === "--pin-variables") {
  const varsPath = join(tfDir, "variables.tf");
  let vars = readFileSync(varsPath, "utf8");

  const replacements: [string, string][] = [
    ["worker_manifest_url", `${rawBase}/worker-manifest.json`],
    ["worker_manifest_sha256", sha256File(join(artifactsDir, "worker-manifest.json"))],
    ["assets_manifest_url", `${rawBase}/assets-manifest.json`],
    ["assets_manifest_sha256", sha256File(join(artifactsDir, "assets-manifest.json"))],
    ["schema_manifest_url", `${rawBase}/schema-manifest.json`],
    ["schema_manifest_sha256", sha256File(join(artifactsDir, "schema-manifest.json"))],
  ];

  for (const [varName, newDefault] of replacements) {
    const re = new RegExp(
      `(variable\\s+"${varName}"\\s*\\{[\\s\\S]*?\\bdefault\\s*=\\s*)"[^"]*"`,
      "u",
    );
    if (!re.test(vars)) {
      console.error(`Could not find variable "${varName}" default in variables.tf`);
      process.exit(1);
    }
    vars = vars.replace(re, `$1"${newDefault}"`);
  }

  writeFileSync(varsPath, vars);
  console.log(`Pinned variables.tf manifest defaults to ${commitSha}`);
} else {
  console.error(`Unknown mode: ${mode}`);
  process.exit(1);
}
