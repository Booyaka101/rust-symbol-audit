#!/usr/bin/env bash
# provenance.sh — supply-chain provenance lane.
#
# The highest-signal supply-chain tells are not "new capability" but "who/where
# did this come from": a version published by a DIFFERENT account than before, a
# crate with NO declared source repository, a version that has been YANKED, a
# version crates.io no longer LISTS at all (how the registry responds to a
# malicious publish — arrayref 0.3.10 was deleted, not yanked, 2026-08-20), or a
# version published so RECENTLY it predates the window in which compromised
# releases get caught (the arrayref/internment/append-only-vec malicious
# versions were live 86-107 minutes).
# (event-stream / ua-parser-js / xz all looked like a provenance change first.)
#
# Queries the crates.io API for the crate's version metadata. NEEDS NETWORK at
# runtime; degrades gracefully (emits an "unknown" note) if offline. For
# deterministic offline tests, set RSA_CRATESIO_FIXTURE to a dir containing
# "<crate>.json" (a saved crates.io /api/v1/crates/<crate> response) or
# "<crate>.404" (sentinel simulating HTTP 404 crate not on registry).
#
# Usage: provenance.sh <crate> <old_ver> <new_ver> <out_dir>
#   Writes <out_dir>/provenance_findings.tsv (<tier>\t<kind>\t<detail>)
#          <out_dir>/provenance.json
#          <out_dir>/publish_age.txt (human age of the new version, when known)
# Env: RSA_MIN_PUBLISH_AGE_HOURS — fresh-version window, default 24; 0 keeps the
#      publish-age note but never tiers it.
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"

CRATE="${1:?crate required}"
OLDV="${2:-}"
NEWV="${3:-}"
OUTDIR="${4:-${WORK:-/tmp/rsa}}"
mkdir -p "$OUTDIR"
TSV="$OUTDIR/provenance_findings.tsv"
JSON="$OUTDIR/provenance.json"
RAW="$OUTDIR/cratesio.json"
: > "$TSV"
printf 'unavailable\n' > "$OUTDIR/provenance_status.txt"
rm -f "$OUTDIR/publish_age.txt"

# --- obtain crates.io metadata (mock, else network) ---
got=0
http_code=""
if [ -n "${RSA_CRATESIO_FIXTURE:-}" ] && [ -f "${RSA_CRATESIO_FIXTURE}/${CRATE}.404" ]; then
  http_code="404"
elif [ -n "${RSA_CRATESIO_FIXTURE:-}" ] && [ -f "${RSA_CRATESIO_FIXTURE}/${CRATE}.json" ]; then
  cp "${RSA_CRATESIO_FIXTURE}/${CRATE}.json" "$RAW" && got=1
elif [ "${RSA_CHECK_PROVENANCE:-1}" = "1" ] && command -v curl >/dev/null 2>&1; then
  http_code="$(curl -sS -m 20 -A "rust-symbol-audit (github action)" \
    -o "$RAW" -w '%{http_code}' \
    "https://crates.io/api/v1/crates/${CRATE}" 2>/dev/null || true)"
  if [ "$http_code" = "200" ] && [ -s "$RAW" ]; then
    got=1
  fi
fi

if [ "$http_code" = "404" ]; then
  rm -f "$RAW"
  log "provenance: $CRATE returned HTTP 404 from crates.io (not on registry)"
  printf 'high\tcrate-not-on-registry\tcrates.io returned HTTP 404 for crate %s — it is not listed on the public registry (removed or nonexistent)\n' "$CRATE" >> "$TSV"
  printf 'checked\n' > "$OUTDIR/provenance_status.txt"
  RSA_BIN="$(rsa_bin)"
  overall="$(max_tier "$TSV")"
  "$RSA_BIN" tsv-to-json findings "$overall" "$TSV" > "$JSON"
  cat "$JSON"; exit 0
fi

if [ "$got" -ne 1 ]; then
  log "provenance: no metadata for $CRATE (offline or disabled) — skipping lane"
  printf 'none\tprovenance-unknown\tcrates.io metadata unavailable (offline or disabled) — provenance not checked\n' >> "$TSV"
  printf '{"tier":"none","findings":[{"tier":"none","kind":"provenance-unknown","detail":"crates.io metadata unavailable"}]}\n' > "$JSON"
  cat "$JSON"; exit 0
fi

RSA_BIN="$(rsa_bin)"
"$RSA_BIN" provenance-check "$RAW" "$CRATE" "$OLDV" "$NEWV" "$OUTDIR" >> "$TSV"
printf 'checked\n' > "$OUTDIR/provenance_status.txt"

# --- overall tier + json ---
overall="$(max_tier "$TSV")"
"$RSA_BIN" tsv-to-json findings "$overall" "$TSV" > "$JSON"

log "provenance: $CRATE ${OLDV:-<new>} -> $NEWV tier=$overall findings=$(count_lines "$TSV")"
cat "$JSON"
