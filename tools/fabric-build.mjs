// Write the source snapshot that `/_fabric/source` serves (fabric.ts) into `.fabric/`, the Worker's
// assets directory. `tools/deploy.mjs` runs this before every `wrangler dev` and `wrangler deploy`.
//
//   .fabric/manifest.json       version, commit and the SHA-256 of each file
//   .fabric/src/<sha256>.txt    file contents
//
// Plain JavaScript because the deploy build may run a Node without type stripping.
//
// Only files git tracks are included, so an ignored or
// untracked file (a `.dev.vars`, say) can't be published.

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

function git(root, args) {
  const res = spawnSync("git", args, { cwd: root, encoding: "utf8" });
  if (res.status !== 0) throw new Error(`git ${args.join(" ")} failed: ${res.stderr}`);
  return res.stdout;
}

function buildFabricSnapshot(root, outDir) {
  const commit = git(root, ["rev-parse", "HEAD"]).trim();
  const files = {};
  rmSync(outDir, { recursive: true, force: true });
  mkdirSync(join(outDir, "src"), { recursive: true });
  for (const path of git(root, ["ls-files", "-z"]).split("\0").filter(Boolean).sort()) {
    const full = join(root, path);
    const stat = lstatSync(full, { throwIfNoEntry: false });
    if (!stat?.isFile()) continue;
    const bytes = readFileSync(full);
    if (bytes.includes(0)) continue; // binary
    const hash = createHash("sha256").update(bytes).digest("hex");
    files[path] = hash;
    writeFileSync(join(outDir, "src", `${hash}.txt`), bytes);
  }
  const manifest = { version: commit.slice(0, 12), commit, files };
  writeFileSync(join(outDir, "manifest.json"), JSON.stringify(manifest));
  return manifest;
}

// Optional arguments, used by the test: the repository to read and the directory to write.
const root = resolve(process.argv[2] ?? join(dirname(fileURLToPath(import.meta.url)), ".."));
const outDir = resolve(process.argv[3] ?? join(root, ".fabric"));
const { version, files } = buildFabricSnapshot(root, outDir);
console.error(`[fabric] ${Object.keys(files).length} files at ${version}`);
