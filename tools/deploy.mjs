import { spawnSync } from "node:child_process";
import { existsSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const repoRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const COMMIT_RE = /^[0-9a-f]{7,40}$/i;

const rawMode = process.argv[2];
const hasExplicitMode = rawMode === "dev" || rawMode === "deploy";
const mode = hasExplicitMode ? rawMode : "deploy";
const extraArgs = hasExplicitMode ? process.argv.slice(3) : process.argv.slice(2);

function validCommit(raw) {
  const trimmed = raw?.trim();
  if (!trimmed || !COMMIT_RE.test(trimmed)) return null;
  return trimmed.toLowerCase();
}

function hasGitCommitVar(args) {
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a.startsWith("--var=GIT_COMMIT:")) return true;
    if (a === "--var" && typeof args[i + 1] === "string" && args[i + 1].startsWith("GIT_COMMIT:")) {
      return true;
    }
  }
  return false;
}

function resolveCommit() {
  for (const key of ["GIT_COMMIT", "WORKERS_CI_COMMIT_SHA", "GITHUB_SHA"]) {
    const fromEnv = validCommit(process.env[key]);
    if (fromEnv) return { commit: fromEnv, source: key };
  }
  const head = spawnSync("git", ["rev-parse", "HEAD"], {
    cwd: repoRoot,
    encoding: "utf8",
  });
  if (head.status === 0) {
    const fromGit = validCommit(head.stdout);
    if (fromGit) return { commit: fromGit, source: "git" };
  }
  return null;
}

const args = [...extraArgs];
if (!hasGitCommitVar(args)) {
  const resolved = resolveCommit();
  if (resolved) {
    if (mode === "deploy" && resolved.source === "git") {
      const status = spawnSync("git", ["status", "--porcelain"], {
        cwd: repoRoot,
        encoding: "utf8",
      });
      if (status.status === 0 && status.stdout.trim().length > 0) {
        console.error(
          "[deploy] WARNING: uncommitted changes in working tree; injected HEAD commit may not match local edits.",
        );
      }
    }
    args.push("--var", `GIT_COMMIT:${resolved.commit}`);
    console.error(
      `[deploy] Injecting GIT_COMMIT=${resolved.commit} (${resolved.commit.slice(0, 7)})`,
    );
  }
}

const binName = process.platform === "win32" ? "wrangler.cmd" : "wrangler";
const localWrangler = join(repoRoot, "node_modules", ".bin", binName);
const wranglerBin = existsSync(localWrangler) ? localWrangler : binName;

// Opt-in D1 migrations before a deploy. Workers Builds' default token has no D1 permission,
// so this only runs when the build sets UA_TRACER_MIGRATE=1 (and the token has D1 Edit).
// A failed migration stops the deploy: new code must not go live ahead of its schema.
// Never for a dry run or help: those must not change production's schema.
const nonDeploying = args.some(
  (a) => a === "--dry-run" || a.startsWith("--dry-run=") || a === "--help" || a === "-h",
);
if (mode === "deploy" && process.env.UA_TRACER_MIGRATE === "1" && !nonDeploying) {
  console.error("[deploy] Applying D1 migrations (UA_TRACER_MIGRATE=1)");
  const migrate = spawnSync(
    wranglerBin,
    ["d1", "migrations", "apply", "ua-tracer-db", "--remote"],
    { cwd: repoRoot, stdio: "inherit", env: { ...process.env, CI: "1" } },
  );
  if (migrate.status !== 0) {
    console.error("[deploy] D1 migrations failed; not deploying.");
    process.exit(migrate.status ?? 1);
  }
}

// The source snapshot behind /_fabric/source is the Worker's assets directory, so wrangler needs it.
const snapshot = spawnSync(process.execPath, [join(repoRoot, "tools", "fabric-build.mjs")], {
  cwd: repoRoot,
  stdio: "inherit",
});
if (snapshot.status !== 0) {
  console.error("[deploy] Could not write the Fabric source snapshot.");
  process.exit(snapshot.status ?? 1);
}

const res = spawnSync(wranglerBin, [mode, ...args], {
  cwd: repoRoot,
  stdio: "inherit",
});
if (res.error) {
  console.error(`[deploy] Failed to run wrangler: ${res.error.message}`);
  process.exit(1);
}
process.exit(res.status ?? 1);
