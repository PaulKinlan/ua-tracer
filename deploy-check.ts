// Deploy verification: is production serving a revision that carries the build field?
//
// Reads `/api/health` (`build`, populated on Cloudflare Workers from `CF_VERSION_METADATA.id`)
// to confirm from outside without credentials whether a newer deployment is serving.
//
//   node deploy-check.ts
//   node deploy-check.ts --samples 10 --interval 6 --expect <version-id>
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const DEFAULT_URL = "https://uatracer.com/api/health";
const FETCH_TIMEOUT_MS = 5000;
const MAX_SAMPLES = 30;
const MAX_INTERVAL_SECONDS = 60;
/** The total wait stays inside the fleet's R1 bound even at the maximums. */
const MAX_TOTAL_WAIT_MS = 300_000;

export const NOTE =
  "NOTE: a present build key proves the platform is serving a revision that " +
  "emits one; it does NOT name the git commit (map the version id to a commit in the Cloudflare " +
  "dashboard). An absent or null key means the revision answering predates the build field, or " +
  "CF_VERSION_METADATA is unset for it.";

export const USAGE = `usage: node deploy-check.ts [options]

  --samples N     how many times to sample /api/health (1-${MAX_SAMPLES}, default 5)
  --interval S    seconds between samples (0-${MAX_INTERVAL_SECONDS}, default 5)
  --expect ID     the build id production should have moved away from
  --url URL       endpoint to sample (default ${DEFAULT_URL})
  --help          this text

exit: 0 a build key is present  1 not confirmed (UNCHANGED / NOT-ROLLED / UNKNOWN)  2 usage`;

export type SampleReading = "present" | "null" | "absent" | "unreadable";

export type Sample = {
  at: string;
  status: number;
  build: string | null;
  reading: SampleReading;
  note?: string;
};

export type CheckVerdict = {
  code: number;
  label: "CHANGED" | "UNCHANGED" | "PRESENT" | "NOT-ROLLED" | "UNKNOWN";
  reason: string;
};

export function readHealth(status: number, body: string, at: string): Sample {
  if (status !== 200) {
    return { at, status, build: null, reading: "unreadable", note: `http ${status}` };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    return {
      at,
      status,
      build: null,
      reading: "unreadable",
      note: `body is not JSON (${body.trim().slice(0, 60) || "empty"})`,
    };
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    return { at, status, build: null, reading: "unreadable", note: "body is not a JSON object" };
  }
  const payload = parsed as Record<string, unknown>;
  if (!("build" in payload)) {
    return {
      at,
      status,
      build: null,
      reading: "absent",
      note: "the payload has no build key",
    };
  }
  const build = payload.build;
  if (build === null || build === undefined) {
    return { at, status, build: null, reading: "null", note: "build is null" };
  }
  if (typeof build !== "string" || build.length === 0) {
    return {
      at,
      status,
      build: null,
      reading: "unreadable",
      note: `build is ${JSON.stringify(build)}, not a non-empty string`,
    };
  }
  return { at, status, build, reading: "present" };
}

export function formatSample(sample: Sample, index: number, total: number): string {
  const status = sample.status === 0 ? "no-response" : `http ${sample.status}`;
  const build = sample.reading === "present" ? `build=${sample.build}` : `build=${sample.reading}`;
  const detail = sample.note ? ` (${sample.note})` : "";
  return `[${sample.at}] sample ${index}/${total} ${status} ${build}${detail}`;
}

export function verdict(samples: Sample[], expected: string | null): CheckVerdict {
  const present = samples.filter((s) => s.reading === "present");
  const latest = present[present.length - 1];
  if (latest && latest.build !== null) {
    if (expected === null) {
      return {
        code: 0,
        label: "PRESENT",
        reason:
          `a build key is present (build=${latest.build}); pass --expect <build> to tell ` +
          `CHANGED from UNCHANGED`,
      };
    }
    if (latest.build === expected) {
      return {
        code: 1,
        label: "UNCHANGED",
        reason: `the build key is still the one you asked to move away from (build=${expected})`,
      };
    }
    return {
      code: 0,
      label: "CHANGED",
      reason: `build=${latest.build}, which differs from --expect ${expected}`,
    };
  }
  const readable = samples.filter(
    (s) => s.reading === "absent" || s.reading === "null" || s.reading === "present",
  ).length;
  if (readable === 0) {
    return {
      code: 1,
      label: "UNKNOWN",
      reason:
        `none of the ${samples.length} sample(s) could be read - check the URL and the ` +
        `network; this is not evidence of an old revision`,
    };
  }
  return {
    code: 1,
    label: "NOT-ROLLED",
    reason:
      `${readable} of ${samples.length} sample(s) were readable and none carried a build ` +
      `key - the revision answering emits no build field, or the platform stopped setting it`,
  };
}

export type ParsedArgs = {
  url: string;
  samples: number;
  intervalMs: number;
  expected: string | null;
};

export type Parsed = { args: ParsedArgs } | { error: string };

export function parseArgs(argv: string[]): Parsed {
  const args: ParsedArgs = {
    url: DEFAULT_URL,
    samples: 5,
    intervalMs: 5000,
    expected: null,
  };
  for (let i = 0; i < argv.length; i++) {
    const flag = argv[i];
    const value = argv[i + 1];
    switch (flag) {
      case "--help":
      case "-h":
        return { error: USAGE };
      case "--samples": {
        if (value === undefined) return { error: "--samples needs a number" };
        const samples = Number(value);
        if (!Number.isInteger(samples) || samples < 1 || samples > MAX_SAMPLES) {
          return { error: `--samples must be an integer 1-${MAX_SAMPLES}, got ${value}` };
        }
        args.samples = samples;
        i++;
        break;
      }
      case "--interval": {
        if (value === undefined) return { error: "--interval needs a number of seconds" };
        const seconds = Number(value);
        if (!Number.isFinite(seconds) || seconds < 0 || seconds > MAX_INTERVAL_SECONDS) {
          return { error: `--interval must be seconds 0-${MAX_INTERVAL_SECONDS}, got ${value}` };
        }
        args.intervalMs = Math.round(seconds * 1000);
        i++;
        break;
      }
      case "--expect": {
        if (value === undefined || value.length === 0) {
          return { error: "--expect needs a build id" };
        }
        args.expected = value;
        i++;
        break;
      }
      case "--url": {
        if (value === undefined || value.length === 0) return { error: "--url needs a URL" };
        args.url = value;
        i++;
        break;
      }
      default:
        return { error: `unknown argument: ${flag}` };
    }
  }
  if (args.intervalMs * (args.samples - 1) > MAX_TOTAL_WAIT_MS) {
    return {
      error:
        `--samples ${args.samples} with --interval ${args.intervalMs / 1000} would wait ` +
        `${(args.intervalMs * (args.samples - 1)) / 1000}s, over the ${MAX_TOTAL_WAIT_MS / 1000}s ` +
        `ceiling`,
    };
  }
  return { args };
}

export type CheckOptions = ParsedArgs & {
  fetchImpl: (url: string, init: RequestInit) => Promise<Response>;
  sleep: (ms: number) => Promise<void>;
  now: () => Date;
  log: (line: string) => void;
};

export async function check(opts: CheckOptions): Promise<CheckVerdict> {
  const samples: Sample[] = [];
  for (let i = 1; i <= opts.samples; i++) {
    const at = opts.now().toISOString();
    let sample: Sample;
    try {
      const response = await opts.fetchImpl(opts.url, {
        headers: { accept: "application/json" },
        signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
      });
      sample = readHealth(response.status, await response.text(), at);
    } catch (err) {
      sample = {
        at,
        status: 0,
        build: null,
        reading: "unreadable",
        note: `request failed: ${err instanceof Error ? err.message : String(err)}`,
      };
    }
    samples.push(sample);
    opts.log(formatSample(sample, i, opts.samples));
    if (i < opts.samples) await opts.sleep(opts.intervalMs);
  }
  const result = verdict(samples, opts.expected);
  opts.log(`VERDICT: ${result.label} (exit ${result.code}) - ${result.reason}`);
  opts.log(NOTE);
  return result;
}

const isMainModule =
  typeof process !== "undefined" &&
  Array.isArray(process.argv) &&
  Boolean(process.argv[1]) &&
  resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMainModule) {
  const parsed = parseArgs(process.argv.slice(2));
  if ("error" in parsed) {
    console.error(`deploy-check: ${parsed.error}`);
    console.error(USAGE);
    process.exitCode = 2;
  } else {
    const result = await check({
      ...parsed.args,
      fetchImpl: fetch,
      sleep: (ms) => new Promise((resolveSleep) => setTimeout(resolveSleep, ms)),
      now: () => new Date(),
      log: (line) => console.log(line),
    });
    process.exitCode = result.code;
  }
}
