// One-off Deno KV exporter for migrating historical ua-tracer data to Cloudflare D1.
// Excluded from tsconfig.json (`deno check --unstable-kv tools/export-deno-kv.ts` checks it).
//
// Usage:
//   DENO_KV_ACCESS_TOKEN=<token> DENO_KV_URL=https://api.deno.com/v2/databases/<db-id>/connect \
//     deno run --allow-net --allow-env --allow-write --allow-read --unstable-kv tools/export-deno-kv.ts \
//     [--out migration-data/export] [--batch-size 500] [--resume] [--since-ts <ms>] [--kv <path>]

const PREFIXES = ["trace", "hit", "recent", "ua-agg", "probe", "botranges", "repair"] as const;
type ExportPrefix = (typeof PREFIXES)[number];

interface Checkpoint {
  startedAt: string;
  sinceTs: number | null;
  completed: ExportPrefix[];
  activePrefix: ExportPrefix | null;
  cursor: string;
  counts: Record<string, number>;
  minTs: number | null;
  maxTs: number | null;
}

function flagValue(args: string[], name: string): string | undefined {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
}

function printUsage(): void {
  console.log(
    "usage: deno run --allow-net --allow-env --allow-write --allow-read --unstable-kv tools/export-deno-kv.ts [options]\n" +
      "  --out <dir>        output directory (default: migration-data/export)\n" +
      "  --batch-size <n>   entries per KV page (10-2000, default: 500)\n" +
      "  --resume           resume an interrupted export from checkpoint.json\n" +
      "  --since-ts <ms>    only export trace/hit/recent/probe rows with ts >= since-ts (delta catch-up)\n" +
      "  --kv <urlOrPath>   override Deno.openKv path/URL (default: DENO_KV_URL env or default store)\n" +
      "  --help             print this help",
  );
}

function jsonSafe(value: unknown): string {
  return JSON.stringify(value, (_k, v) => (typeof v === "bigint" ? v.toString() : v));
}

function recordTs(prefix: ExportPrefix, value: unknown): number | null {
  if (!value || typeof value !== "object") return null;
  const ts = (value as { ts?: unknown }).ts;
  if (typeof ts === "number" && Number.isFinite(ts)) return ts;
  if (prefix === "recent") return null;
  return null;
}

async function readCheckpoint(path: string): Promise<Checkpoint | null> {
  try {
    const text = await Deno.readTextFile(path);
    return JSON.parse(text) as Checkpoint;
  } catch {
    return null;
  }
}

async function writeCheckpoint(path: string, cp: Checkpoint): Promise<void> {
  await Deno.writeTextFile(path, `${JSON.stringify(cp, null, 2)}\n`);
}

if (import.meta.main) {
  const args = Deno.args;
  if (args.includes("--help") || args.includes("-h")) {
    printUsage();
    Deno.exit(0);
  }

  const outDir = flagValue(args, "--out") ?? "migration-data/export";
  const batchRaw = Number(flagValue(args, "--batch-size") ?? "500");
  if (!Number.isInteger(batchRaw) || batchRaw < 10 || batchRaw > 2000) {
    console.error("export-deno-kv: --batch-size must be an integer between 10 and 2000");
    Deno.exit(2);
  }
  const resume = args.includes("--resume");
  const sinceRaw = flagValue(args, "--since-ts");
  const sinceTs = sinceRaw !== undefined ? Number(sinceRaw) : null;
  if (sinceTs !== null && (!Number.isFinite(sinceTs) || sinceTs < 0)) {
    console.error("export-deno-kv: --since-ts must be a non-negative epoch timestamp in ms");
    Deno.exit(2);
  }
  const kvOverride = flagValue(args, "--kv") ?? Deno.env.get("DENO_KV_URL");

  await Deno.mkdir(outDir, { recursive: true });
  const checkpointPath = `${outDir}/checkpoint.json`;
  const existing = resume ? await readCheckpoint(checkpointPath) : null;

  const cp: Checkpoint = existing ?? {
    startedAt: new Date().toISOString(),
    sinceTs,
    completed: [],
    activePrefix: null,
    cursor: "",
    counts: {},
    minTs: null,
    maxTs: null,
  };

  if (existing && sinceTs !== null && existing.sinceTs !== sinceTs) {
    console.error(
      `export-deno-kv: checkpoint sinceTs (${existing.sinceTs}) differs from --since-ts (${sinceTs})`,
    );
    Deno.exit(2);
  }

  const kv = kvOverride ? await Deno.openKv(kvOverride) : await Deno.openKv();
  const encoder = new TextEncoder();

  try {
    for (const prefix of PREFIXES) {
      if (cp.completed.includes(prefix)) {
        console.log(`[export] skipping completed prefix "${prefix}" (${cp.counts[prefix] ?? 0})`);
        continue;
      }

      const filePath = `${outDir}/${prefix}.ndjson`;
      const resumingThis = cp.activePrefix === prefix && cp.cursor.length > 0;
      let cursor = resumingThis ? cp.cursor : "";
      if (!resumingThis) {
        await Deno.writeFile(filePath, new Uint8Array(0));
        cp.counts[prefix] = 0;
      }
      cp.activePrefix = prefix;

      const file = await Deno.open(filePath, { write: true, append: true, create: true });
      try {
        console.log(`[export] streaming ["${prefix}"]${cursor ? " (resuming)" : ""}…`);
        let pageCount = 0;
        for (;;) {
          const iter = kv.list(
            { prefix: [prefix] },
            { limit: batchRaw, ...(cursor ? { cursor } : {}) },
          );
          const lines: string[] = [];
          let lastCursor = "";
          let items = 0;
          for await (const entry of iter) {
            items++;
            lastCursor = iter.cursor;
            const ts = recordTs(prefix, entry.value);
            if (ts !== null) {
              if (cp.minTs === null || ts < cp.minTs) cp.minTs = ts;
              if (cp.maxTs === null || ts > cp.maxTs) cp.maxTs = ts;
              if (
                cp.sinceTs !== null &&
                (prefix === "trace" ||
                  prefix === "hit" ||
                  prefix === "recent" ||
                  prefix === "probe") &&
                ts < cp.sinceTs
              ) {
                continue;
              }
            }
            lines.push(
              jsonSafe({
                key: entry.key,
                value: entry.value,
                versionstamp: entry.versionstamp,
              }),
            );
          }

          if (lines.length > 0) {
            await file.write(encoder.encode(`${lines.join("\n")}\n`));
            cp.counts[prefix] = (cp.counts[prefix] ?? 0) + lines.length;
          }

          pageCount++;
          if (items === 0 || !lastCursor || lastCursor === cursor) {
            break;
          }
          cursor = lastCursor;
          cp.cursor = cursor;
          await writeCheckpoint(checkpointPath, cp);
          if (pageCount % 10 === 0) {
            console.log(`  …["${prefix}"] ${cp.counts[prefix] ?? 0} rows written`);
          }
        }
      } finally {
        file.close();
      }

      cp.completed.push(prefix);
      cp.activePrefix = null;
      cp.cursor = "";
      await writeCheckpoint(checkpointPath, cp);
      console.log(`[export] finished ["${prefix}"]: ${cp.counts[prefix] ?? 0} rows`);
    }

    const summary = {
      startedAt: cp.startedAt,
      finishedAt: new Date().toISOString(),
      sinceTs: cp.sinceTs,
      counts: cp.counts,
      minTs: cp.minTs,
      maxTs: cp.maxTs,
    };
    await Deno.writeTextFile(`${outDir}/summary.json`, `${JSON.stringify(summary, null, 2)}\n`);
    console.log(`[export] complete: ${JSON.stringify(summary)}`);
  } finally {
    kv.close();
  }
}
