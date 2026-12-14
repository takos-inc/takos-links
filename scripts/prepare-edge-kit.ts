import { existsSync } from "node:fs";
import { resolve } from "node:path";

const root = resolve(import.meta.dir, "..");
const pkgDir = resolve(root, "node_modules", "@takos-inc", "edge-kit");
const requiredSubpaths = ["index", "sqlite", "bucket", "auth", "mcp", "http", "testing"];

const missingOutput =
  existsSync(pkgDir) &&
  requiredSubpaths.some(
    (name) =>
      !existsSync(resolve(pkgDir, "dist", `${name}.js`)) ||
      !existsSync(resolve(pkgDir, "dist", `${name}.d.ts`)),
  );

if (missingOutput) {
  const tscBin = resolve(root, "node_modules", ".bin", "tsc");
  if (!existsSync(tscBin)) {
    console.error(
      "ERROR: TypeScript devDependency is required to compile @takos-inc/edge-kit from Git source. Run `bun install` (without --production).",
    );
    process.exit(1);
  }
  const buildConfig = resolve(pkgDir, "tsconfig.build.json");
  const res = Bun.spawnSync([tscBin, "-p", buildConfig], {
    cwd: root,
    stdout: "inherit",
    stderr: "inherit",
  });
  if (res.exitCode !== 0) {
    process.exit(res.exitCode);
  }
}
