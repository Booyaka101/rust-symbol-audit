#!/usr/bin/env bash
# parse_lockdiff.sh — Step 1
#
# Compare Cargo.lock between the PR base commit and HEAD and emit a TSV of
# packages whose version changed (or that were newly added):
#
#     <crate_name>\t<old_version>\t<new_version>
#
# A newly-added crate has an empty old_version field.
#
# Sets GitHub Action outputs `changed` (true/false) and `count`.
# Exits 0 with `changed=false` when Cargo.lock did not change.
#
# Usage: parse_lockdiff.sh <base_sha> <head_ref> [out_tsv]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"

BASE_SHA="${1:-${BASE_SHA:-}}"
HEAD_REF="${2:-${HEAD_REF:-HEAD}}"
OUT="${3:-${LOCKDIFF_TSV:-/tmp/rsa/lockdiff.tsv}}"
OUTDIR="$(dirname "$OUT")"
SKIPPED="$OUTDIR/skipped_non_registry.tsv"
mkdir -p "$OUTDIR"
: > "$OUT"
: > "$SKIPPED"

CRATES_IO_SOURCE="registry+https://github.com/rust-lang/crates.io-index"

# The lockfile to watch. Defaults to the repo-root Cargo.lock; set MANIFEST_DIR
# (action input `manifest-dir`) to a subdirectory for monorepos / non-root
# workspaces, e.g. MANIFEST_DIR=backend -> backend/Cargo.lock.
MANIFEST_DIR="${MANIFEST_DIR:-.}"
case "$MANIFEST_DIR" in
  "" | ".") LOCKPATH="Cargo.lock" ;;
  *)        LOCKPATH="${MANIFEST_DIR%/}/Cargo.lock" ;;
esac

if [ -z "$BASE_SHA" ]; then
  log "no base SHA provided — nothing to diff"
  set_output "changed=false"; set_output "count=0"
  exit 0
fi

# The base commit may be missing from a shallow checkout; best-effort fetch.
if ! git cat-file -e "${BASE_SHA}^{commit}" 2>/dev/null; then
  git fetch --no-tags --depth=1 origin "$BASE_SHA" >/dev/null 2>&1 || true
fi
git cat-file -e "${BASE_SHA}^{commit}"
git cat-file -e "${HEAD_REF}^{commit}"

# No Cargo.lock change at all -> silent success.
if git diff --quiet "$BASE_SHA" "$HEAD_REF" -- "$LOCKPATH" 2>/dev/null; then
  log "$LOCKPATH unchanged between $BASE_SHA and $HEAD_REF"
  set_output "changed=false"; set_output "count=0"
  exit 0
fi

# Print "name<TAB>version<TAB>source" for every [[package]] block in a ref's lockfile.
# Flushes at block boundaries and EOF so `source` is captured even after `version`.
pkgmap() {
  local ref="$1"
  git cat-file -e "${ref}:${LOCKPATH}" 2>/dev/null || return 0
  git show "${ref}:${LOCKPATH}" 2>/dev/null | awk '
    function flush() {
      if (inpkg && name != "" && ver != "") {
        print name "\t" ver "\t" src
      }
      name=""; ver=""; src=""
    }
    { sub(/\r$/, "") }
    /^\[\[package\]\]/                 { flush(); inpkg=1; next }
    /^\[/ && $0 !~ /^\[\[package\]\]/  { flush(); inpkg=0; next }
    inpkg && /^name[ \t]*=[ \t]*"/ {
      line=$0; sub(/^name[ \t]*=[ \t]*"/,"",line); sub(/".*$/,"",line); name=line; next
    }
    inpkg && /^version[ \t]*=[ \t]*"/ {
      line=$0; sub(/^version[ \t]*=[ \t]*"/,"",line); sub(/".*$/,"",line); ver=line; next
    }
    inpkg && /^source[ \t]*=[ \t]*"/ {
      line=$0; sub(/^source[ \t]*=[ \t]*"/,"",line); sub(/".*$/,"",line); src=line; next
    }
    END { flush() }
  '
}

split_row() {
  local line="$1" rest
  ROW_NAME="${line%%$'\t'*}"
  rest="${line#*$'\t'}"
  ROW_VER="${rest%%$'\t'*}"
  ROW_SRC="${rest#*$'\t'}"
}

OLD_MAP="$(mktemp)"; NEW_MAP="$(mktemp)"
trap 'rm -f "$OLD_MAP" "$NEW_MAP"' EXIT
pkgmap "$BASE_SHA" | sort -u > "$OLD_MAP"
pkgmap "$HEAD_REF" | sort -u > "$NEW_MAP"

# Keep the full pre-PR package set (name<TAB>version) next to the diff. run_audit
# needs every pre-PR dependency for new-dep diffs and typosquat checks.
awk -F'\t' 'NF>=2 && $1!="" { print $1 "\t" $2 }' "$OLD_MAP" | sort -u > "$OUTDIR/base_pkgs.tsv" 2>/dev/null || true

declare -A OLDV_REG OLDV_ALL OLD_PKGS NEW_PKGS
while IFS= read -r _line || [ -n "$_line" ]; do
  [ -n "$_line" ] || continue
  split_row "$_line"
  [ -n "$ROW_NAME" ] && NEW_PKGS["$ROW_NAME@$ROW_VER@$ROW_SRC"]=1
done < "$NEW_MAP"
while IFS= read -r _line || [ -n "$_line" ]; do
  [ -n "$_line" ] || continue
  split_row "$_line"
  [ -n "$ROW_NAME" ] || continue
  OLD_PKGS["$ROW_NAME@$ROW_VER@$ROW_SRC"]=1
  # Only a removed version is a baseline. An unchanged parallel version must
  # neither become a bump nor be used as the old side of a newly-added version.
  if [ -z "${NEW_PKGS[$ROW_NAME@$ROW_VER@$ROW_SRC]:-}" ]; then
    OLDV_ALL["$ROW_NAME"]="$ROW_VER"
    [ "$ROW_SRC" = "$CRATES_IO_SOURCE" ] && OLDV_REG["$ROW_NAME"]="$ROW_VER"
  fi
done < "$OLD_MAP"

count=0
skipped=0
while IFS= read -r _line || [ -n "$_line" ]; do
  [ -n "$_line" ] || continue
  split_row "$_line"
  [ -n "$ROW_NAME" ] || continue
  [ -z "${OLD_PKGS[$ROW_NAME@$ROW_VER@$ROW_SRC]:-}" ] || continue
  if [ "$ROW_SRC" != "$CRATES_IO_SOURCE" ]; then
    old="${OLDV_ALL[$ROW_NAME]:-}"
    printf '%s\t%s\t%s\t%s\n' "$ROW_NAME" "$old" "$ROW_VER" "$ROW_SRC" >> "$SKIPPED"
    log "skipped non-crates.io package: $ROW_NAME ${old:-<new>} -> $ROW_VER (${ROW_SRC:-workspace/path})"
    skipped=$((skipped + 1))
    continue
  fi
  old="${OLDV_REG[$ROW_NAME]:-}"
  if [ -z "$old" ]; then
    printf '%s\t\t%s\n' "$ROW_NAME" "$ROW_VER" >> "$OUT"          # newly added crate
    count=$((count + 1))
  elif [ "$old" != "$ROW_VER" ]; then
    printf '%s\t%s\t%s\n' "$ROW_NAME" "$old" "$ROW_VER" >> "$OUT" # version bump
    count=$((count + 1))
  fi
done < "$NEW_MAP"

if [ "$count" -eq 0 ]; then
  if [ "$skipped" -gt 0 ]; then
    log "Cargo.lock changed only non-crates.io package(s) ($skipped skipped) — nothing to audit on crates.io"
  else
    log "Cargo.lock changed but no package versions differ (metadata only)"
  fi
  set_output "changed=false"; set_output "count=0"
  exit 0
fi

set_output "changed=true"; set_output "count=$count"
skip_note=""
[ "$skipped" -gt 0 ] && skip_note=" ($skipped non-crates.io skipped)"
log "$count changed crates.io package(s)${skip_note}"
cat "$OUT"
