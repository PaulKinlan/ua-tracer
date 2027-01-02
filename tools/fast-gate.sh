#!/usr/bin/env bash
# Fast gate for ua-tracer: formatting + lint + typecheck, plus ONLY the test
# suites a change actually affects.
#
# The full gate (`npm run test:full`) runs every suite, whatever the delta, and
# is the merger's once-per-landing job. Implementers run `fleet-check --fast`,
# which invokes this script through CHECK_FAST_CMD.
#
# It is deterministic, hermetic for the code suites (globalThis.fetch is blocked
# in tests/testenv.ts so accidental live fetches fail closed) and never silently
# skips work: a changed path that maps to no suite exits non-zero and names the
# file, and the browser journey runs whenever the delta touches it.
#
# ONE DELIBERATE EXCEPTION (ua-tracer-09q): an EMPTY delta - a clean tree with no
# commits ahead of the base - runs every FAST suite but not the browser journey.
#
# USAGE
#   tools/fast-gate.sh                  # affected suites for the current delta
#   tools/fast-gate.sh --all-suites     # every suite, whatever the delta (used by test:full)
#   tools/fast-gate.sh --map <path>     # suites for one path (used by the mapping test)
#   tools/fast-gate.sh --dry-run        # print the resolved suite set, run nothing
#
# ENV
#   GIT_BASE   base ref for the delta (default: origin/main)
#   FAST_GATE_SKIP_BROWSER=1   announce and skip affected browser suites (CI without Chrome)
#
# EXIT
#   0 ok   1 a suite failed   2 a changed path is unmapped
#   3 usage   4 the base ref cannot be resolved
set -euo pipefail

readonly SELF="fast-gate"

# NO COLOUR IN THE GATE LOG. ~/fleet/remote/check-coverage.py parses this output.
export NO_COLOR=1

# Hermetic suites run via Vitest against in-memory SQLite D1 (`tests/testenv.ts`).
# Fixed order so two runs of the same delta are comparable.
FAST_SUITES=(
  tests/unit_format_test.ts
  tests/unit_keys_test.ts
  tests/unit_bot_test.ts
  tests/signals_test.ts
  tests/unit_views_test.ts
  tests/unit_probes_test.ts
  tests/storage_behaviour_test.ts
  tests/security_probes_test.ts
  tests/reports_test.ts
  tests/backfill_test.ts
  tests/backfill_verified_test.ts
  tests/changes_test.ts
  tests/cron_test.ts
  tests/http_test.ts
  tests/scale_and_profiles_test.ts
  tests/deploy_check_test.ts
  tests/migration_test.ts
  tests/fabric_test.ts
  tests/third_party_test.ts
  tests/platform_apis_test.ts
  tests/api_calls_test.ts
  tests/markdown_test.ts
  tests/agent_ready_test.ts
)

# Real-browser suite (headless Chrome over a loopback bridge).
BROWSER_SUITES=(tests/browser_journey_test.ts)

# Always run on every invocation, whatever the delta.
ALWAYS_SUITES=(tests/gate_mapping_test.ts tests/gate_config_test.ts)

ALL_SUITES=("${FAST_SUITES[@]}" "${BROWSER_SUITES[@]}")

usage() {
  cat >&2 <<'EOF'
usage: tools/fast-gate.sh [--all-suites | --dry-run | --map <path> | --help]

  (no args)        run fmt/lint/typecheck + the suites affected by the delta
  --all-suites     run every suite, whatever the delta (what test:full does)
  --dry-run        print the resolved suite set and exit
  --map <path>     print the suites one path maps to (exit 2 if unmapped)

env: GIT_BASE  base ref for the delta (default origin/main)
     FAST_GATE_SKIP_BROWSER=1  announce and skip affected browser suites (CI without Chrome)
exit: 0 ok  1 suite failed  2 unmapped path  3 usage  4 bad base
EOF
}

is_browser_suite() {
  local s
  for s in "${BROWSER_SUITES[@]}"; do
    [[ "$1" == "$s" ]] && return 0
  done
  return 1
}

is_always_suite() {
  local s
  for s in "${ALWAYS_SUITES[@]}"; do
    [[ "$1" == "$s" ]] && return 0
  done
  return 1
}

# map_one <path>: print the suites that path affects. 0 mapped, 2 unknown.
map_one() {
  local f="$1"
  case "$f" in
    server.ts | tests/testenv.ts)
      printf '%s\n' "${FAST_SUITES[@]}"
      ;;
    storage.ts)
      printf '%s\n' \
        tests/unit_keys_test.ts \
        tests/storage_behaviour_test.ts \
        tests/signals_test.ts \
        tests/backfill_test.ts \
        tests/backfill_verified_test.ts \
        tests/reports_test.ts \
        tests/http_test.ts
      ;;
    d1-client.ts)
      printf '%s\n' \
        tests/unit_keys_test.ts \
        tests/storage_behaviour_test.ts \
        tests/migration_test.ts
      ;;
    bot-verification.ts)
      printf '%s\n' \
        tests/unit_bot_test.ts \
        tests/signals_test.ts \
        tests/unit_format_test.ts \
        tests/backfill_verified_test.ts \
        tests/http_test.ts
      ;;
    public-ip.ts)
      printf '%s\n' \
        tests/http_test.ts \
        tests/reports_test.ts \
        tests/security_probes_test.ts \
        tests/unit_views_test.ts
      ;;
    signals.ts)
      printf '%s\n' \
        tests/signals_test.ts \
        tests/http_test.ts \
        tests/scale_and_profiles_test.ts
      ;;
    probes.ts)
      printf '%s\n' \
        tests/unit_probes_test.ts \
        tests/http_test.ts \
        tests/storage_behaviour_test.ts
      ;;
    robots-scorecard.ts)
      printf '%s\n' tests/reports_test.ts tests/http_test.ts
      ;;
    capabilities.ts)
      printf '%s\n' tests/reports_test.ts tests/http_test.ts
      ;;
    realtime.ts)
      printf '%s\n' tests/unit_views_test.ts tests/http_test.ts
      ;;
    spoof-alerts.ts)
      printf '%s\n' tests/changes_test.ts tests/cron_test.ts tests/http_test.ts
      ;;
    test-links.ts)
      printf '%s\n' tests/http_test.ts
      ;;
    rdns.ts)
      printf '%s\n' tests/unit_bot_test.ts tests/cron_test.ts tests/http_test.ts
      ;;
    fabric.ts | fabric-*.ts | tools/fabric-build.mjs)
      printf '%s\n' tests/fabric_test.ts tests/http_test.ts
      ;;
    agent-ready.ts | public-mcp.ts)
      printf '%s\n' \
        tests/agent_ready_test.ts \
        tests/fabric_test.ts \
        tests/http_test.ts
      ;;
    platform-apis.ts)
      printf '%s\n' tests/platform_apis_test.ts tests/fabric_test.ts tests/unit_probes_test.ts tests/http_test.ts
      ;;
    api-calls.ts)
      printf '%s\n' tests/api_calls_test.ts tests/fabric_test.ts tests/unit_probes_test.ts tests/http_test.ts
      ;;
    markdown.ts)
      printf '%s\n' tests/markdown_test.ts tests/reports_test.ts tests/changes_test.ts tests/http_test.ts
      ;;
    markdown-probes.ts)
      printf '%s\n' tests/markdown_test.ts tests/fabric_test.ts tests/http_test.ts
      ;;
    third-party.ts)
      printf '%s\n' tests/third_party_test.ts tests/fabric_test.ts tests/http_test.ts
      ;;
    dataset.ts)
      printf '%s\n' tests/cron_test.ts tests/http_test.ts
      ;;
    snapshots.ts)
      printf '%s\n' \
        tests/reports_test.ts \
        tests/cron_test.ts \
        tests/http_test.ts
      ;;
    security-probes.ts)
      printf '%s\n' \
        tests/security_probes_test.ts \
        tests/reports_test.ts \
        tests/cron_test.ts \
        tests/http_test.ts
      ;;
    reports.ts)
      printf '%s\n' \
        tests/reports_test.ts \
        tests/http_test.ts \
        tests/scale_and_profiles_test.ts
      ;;
    views.ts)
      printf '%s\n' \
        tests/unit_views_test.ts \
        tests/unit_format_test.ts \
        tests/reports_test.ts \
        tests/http_test.ts
      ;;
    backfill.ts)
      printf '%s\n' tests/backfill_test.ts
      ;;
    crons.ts)
      printf '%s\n' tests/cron_test.ts tests/http_test.ts tests/gate_mapping_test.ts
      ;;
    changes.ts)
      printf '%s\n' \
        tests/changes_test.ts \
        tests/cron_test.ts \
        tests/unit_views_test.ts \
        tests/http_test.ts
      ;;
    backfill-verified.ts)
      printf '%s\n' tests/backfill_verified_test.ts tests/unit_bot_test.ts tests/cron_test.ts
      ;;
    deploy-check.ts)
      printf '%s\n' tests/deploy_check_test.ts
      ;;
    migrations/*)
      printf '%s\n' \
        tests/unit_keys_test.ts \
        tests/storage_behaviour_test.ts \
        tests/security_probes_test.ts \
        tests/reports_test.ts \
        tests/migration_test.ts \
        tests/changes_test.ts
      ;;
    tools/migration-lib.ts | tools/deno-kv-to-d1.ts | tools/import-d1.ts | tools/verify-migration.ts)
      printf '%s\n' tests/migration_test.ts
      ;;
    tools/run-backfill.ts)
      printf '%s\n' tests/backfill_test.ts
      ;;
    tools/run-backfill-verified.ts)
      printf '%s\n' tests/backfill_verified_test.ts
      ;;
    tests/*.ts)
      if [[ -f "$f" ]]; then
        printf '%s\n' "$f"
      else
        printf '%s\n' tests/gate_mapping_test.ts
      fi
      ;;
    # Explicit arms ahead of tools/* for scripts that run ONLY on-demand (live targets),
    # never inside any automated gate tier.
    tools/prod-probe-loop.ts | tools/export-deno-kv.ts)
      printf '%s\n' tests/gate_mapping_test.ts
      ;;
    package.json | package-lock.json | tsconfig.json | biome.json | vitest.config.ts | \
      wrangler.jsonc | deno.json | .gitignore | LICENSE | README.md | AGENTS.md | \
      THREAT_MODEL.md | docs/* | tools/* | .github/*)
      printf '%s\n' tests/gate_mapping_test.ts
      ;;
    *)
      return 2
      ;;
  esac
}

changed_files() {
  local base="${GIT_BASE:-origin/main}"
  if ! git rev-parse --verify --quiet "${base}^{commit}" >/dev/null; then
    echo "$SELF: base ref '$base' not found (set GIT_BASE=<ref>)" >&2
    return 4
  fi
  local merge_base
  merge_base="$(git merge-base "$base" HEAD)"
  {
    git diff --name-only "$merge_base" HEAD
    git status --porcelain --untracked-files=all -z |
      while IFS= read -r -d '' entry; do printf '%s\n' "${entry:3}"; done
  } | sort -u
}

resolve_delta() {
  local files_out line
  files_out="$(changed_files)" || return $?
  local -a files=()
  if [[ -n "$files_out" ]]; then
    while IFS= read -r line; do
      [[ -n "$line" ]] && files+=("$line")
    done <<<"$files_out"
  fi
  if [[ ${#files[@]} -eq 0 ]]; then
    echo "$SELF: empty delta vs $(git rev-parse --short HEAD); running every fast suite (browser journey excluded: no browser file changed - use --all-suites for it)" >&2
    printf '%s\n' "${FAST_SUITES[@]}"
    return 0
  fi

  local -a resolved=() unknown=()
  local f out rc
  for f in "${files[@]}"; do
    rc=0
    out="$(map_one "$f")" || rc=$?
    if [[ $rc -eq 0 ]]; then
      while IFS= read -r line; do [[ -n "$line" ]] && resolved+=("$line"); done <<<"$out"
      continue
    fi
    case "$rc" in
      2) unknown+=("$f") ;;
      *)
        echo "$SELF: internal error mapping '$f' (exit $rc)" >&2
        return 4
        ;;
    esac
  done

  if [[ ${#unknown[@]} -gt 0 ]]; then
    echo "$SELF: unmapped: ${unknown[*]}" >&2
    echo "$SELF: UNMAPPED changed path(s): ${unknown[*]}" >&2
    echo "$SELF: add an arm to map_one() in $0 for each path above." >&2
    return 2
  fi
  if [[ ${#resolved[@]} -gt 0 ]]; then
    printf '%s\n' "${resolved[@]}" | sort -u
  fi
}

run_suites() {
  local -a fast=() browser=()
  local s
  for s in "$@"; do
    if is_browser_suite "$s"; then
      browser+=("$s")
      continue
    fi
    if is_always_suite "$s"; then continue; fi
    fast+=("$s")
  done

  echo "$SELF: check:all (fmt + lint + typecheck)" >&2
  npm run check:all
  echo "$SELF: gate guards (mapping + tracked check.conf)" >&2
  npm run test:guards

  local start=$SECONDS
  if [[ ${#fast[@]} -gt 0 ]]; then
    echo "$SELF: ran: ${fast[*]}" >&2
    echo "$SELF: fast suites: ${fast[*]}" >&2
    npm run test:file -- "${fast[@]}"
    echo "$SELF: ${#fast[@]} fast suite(s) in $((SECONDS - start))s" >&2
  fi
  if [[ ${#browser[@]} -gt 0 && "${FAST_GATE_SKIP_BROWSER:-0}" == "1" ]]; then
    # CI only: the journey needs a local Chrome bridge and fails headless on hosted runners.
    # Mapping and unmapped-path checks above still ran; the skip is announced, never silent.
    echo "$SELF: SKIPPED browser suites (FAST_GATE_SKIP_BROWSER=1): ${browser[*]} - run npm run test:browser locally" >&2
    if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
      echo "::warning title=Browser journey not run::${browser[*]} is affected by this change; run npm run test:browser locally."
    fi
    browser=()
  fi
  if [[ ${#browser[@]} -gt 0 ]]; then
    local browser_start=$SECONDS
    echo "$SELF: ran: ${browser[*]}" >&2
    echo "$SELF: browser suites (headless Chrome): ${browser[*]}" >&2
    npm run test:browser
    echo "$SELF: browser suite in $((SECONDS - browser_start))s" >&2
  fi
  if [[ ${#fast[@]} -eq 0 && ${#browser[@]} -eq 0 ]]; then
    echo "$SELF: nothing affected, nothing more to run" >&2
  fi
}

dry_run=0
all_suites=0
map_path=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    --help | -h)
      usage
      exit 0
      ;;
    --dry-run) dry_run=1 ;;
    --all-suites) all_suites=1 ;;
    --map)
      if [[ $# -lt 2 ]]; then
        usage
        exit 3
      fi
      map_path="$2"
      shift
      ;;
    *)
      echo "$SELF: unknown argument: $1" >&2
      usage
      exit 3
      ;;
  esac
  shift
done

cd "$(git rev-parse --show-toplevel)"

if [[ -n "$map_path" ]]; then
  set +e
  map_one "$map_path"
  exit $?
fi

if ((all_suites)); then
  if ((dry_run)); then
    printf '%s\n' "${ALWAYS_SUITES[@]}" "${ALL_SUITES[@]}" | sort -u
    exit 0
  fi
  run_suites "${ALL_SUITES[@]}"
  exit $?
fi

resolved_out="$(resolve_delta)" || exit $?
affected=()
if [[ -n "$resolved_out" ]]; then
  while IFS= read -r line; do
    [[ -n "$line" ]] && affected+=("$line")
  done <<<"$resolved_out"
fi

if ((dry_run)); then
  printf '%s\n' "${ALWAYS_SUITES[@]}" ${affected[@]+"${affected[@]}"} | sort -u
  exit 0
fi

run_suites "${ALWAYS_SUITES[@]}" ${affected[@]+"${affected[@]}"}
