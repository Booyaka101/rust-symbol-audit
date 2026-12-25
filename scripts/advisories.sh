#!/usr/bin/env bash
# advisories.sh — known-vulnerability lane (RustSec via OSV.dev).
#
# A capability audit should also say "…and this exact version has a published
# advisory." Queries OSV.dev (which mirrors the RustSec advisory DB) for the
# crate@version. NEEDS NETWORK at runtime; degrades gracefully if offline. For
# deterministic offline tests, set RSA_ADVISORY_FIXTURE to a dir containing
# "<crate>-<version>.json" (a saved OSV /v1/query response).
#
# Usage: advisories.sh <crate> <version> <out_dir>
#   Writes <out_dir>/advisory_findings.tsv (<tier>\t<kind>\t<detail>)
#          <out_dir>/advisories.json
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"

# Advisory summaries are UTF-8 prose; Windows python otherwise decodes/encodes
# cp1252 and dies writing advisory.json (Linux runners are unaffected, which is
# why this survived: the TSV is written by an earlier block, so a grep on it
# still passed). Same fix provenance.sh carries.
export PYTHONUTF8=1

CRATE="${1:?crate required}"
VERSION="${2:-}"
OUTDIR="${3:-${WORK:-/tmp/rsa}}"
mkdir -p "$OUTDIR"
TSV="$OUTDIR/advisory_findings.tsv"
JSON="$OUTDIR/advisories.json"
RAW="$OUTDIR/osv.json"
: > "$TSV"
printf 'unavailable\n' > "$OUTDIR/advisory_status.txt"

got=0
if [ -n "${RSA_ADVISORY_FIXTURE:-}" ] && [ -f "${RSA_ADVISORY_FIXTURE}/${CRATE}-${VERSION}.json" ]; then
  cp "${RSA_ADVISORY_FIXTURE}/${CRATE}-${VERSION}.json" "$RAW" && got=1
elif [ "${RSA_CHECK_ADVISORIES:-1}" = "1" ] && [ -n "$VERSION" ] && command -v curl >/dev/null 2>&1; then
  body="$(printf '{"version":"%s","package":{"ecosystem":"crates.io","name":"%s"}}' "$VERSION" "$CRATE")"
  if curl -fsS -m 20 -A "rust-symbol-audit (github action)" -H "Content-Type: application/json" \
        -X POST -d "$body" "https://api.osv.dev/v1/query" -o "$RAW" 2>/dev/null \
     && [ -s "$RAW" ]; then
    got=1
  fi
fi

if [ "$got" -ne 1 ]; then
  log "advisories: no data for $CRATE@$VERSION (offline or disabled) — skipping lane"
  printf '{"tier":"none","findings":[]}\n' > "$JSON"
  cat "$JSON"; exit 0
fi

RSA_BIN="$(rsa_bin)"
"$RSA_BIN" advisory-check "$RAW" >> "$TSV"
printf 'checked\n' > "$OUTDIR/advisory_status.txt"

overall="$(max_tier "$TSV")"
"$RSA_BIN" tsv-to-json findings "$overall" "$TSV" > "$JSON"

log "advisories: $CRATE@$VERSION tier=$overall count=$(count_lines "$TSV")"
cat "$JSON"
