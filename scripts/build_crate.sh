#!/usr/bin/env bash
# build_crate.sh — Step 2
#
# Build a single crate version in isolation (as a dependency of a throwaway
# probe library) and print the path to that dependency's compiled .rlib.
#
# On Linux, compilation runs inside the built-in Linux kernel sandbox
# (`rust-symbol-audit sandbox-trace`: Landlock + seccomp-bpf + unprivileged
# CLONE_NEWNET + canary credentials) after a separate `cargo fetch` phase that
# only downloads tarballs without executing build.rs or proc-macro code. The
# unified schema v1 JSON capability trace is written to <out_dir>/sandbox_trace.json.
#
# Usage: build_crate.sh [--sandbox | --allow-unsandboxed] [--trace-out <path>] <version> <crate_name> <out_dir>
#   Prints the .rlib path on stdout. Exits non-zero (and prints nothing on
#   stdout) if the crate could not be built or if sandboxing failed closed.
#
# Env:
#   RSA_TARGET_DIR        — shared cargo target dir across probes.
#   RSA_SANDBOX           — auto (default) | require | off
#   RSA_ALLOW_UNSANDBOXED — set to 1 as an escape hatch when sandbox is unavailable
#   RSA_SANDBOX_TIMEOUT   — per-build sandbox timeout in seconds (default 180)
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/lib.sh
. "$HERE/lib.sh"

SANDBOX_MODE="${RSA_SANDBOX:-auto}"
if [ "${RSA_ALLOW_UNSANDBOXED:-0}" = "1" ] && [ "$SANDBOX_MODE" = "auto" ]; then
  SANDBOX_MODE="off"
fi
TRACE_OUT=""

while [ $# -gt 0 ]; do
  case "$1" in
    --sandbox)
      SANDBOX_MODE="require"
      shift
      ;;
    --allow-unsandboxed)
      SANDBOX_MODE="off"
      shift
      ;;
    --trace-out)
      [ $# -ge 2 ] || { log "build_crate: --trace-out requires a path"; exit 2; }
      TRACE_OUT="$2"
      shift 2
      ;;
    --)
      shift
      break
      ;;
    -*)
      log "build_crate: unknown option '$1'"
      exit 2
      ;;
    *)
      break
      ;;
  esac
done

VERSION="${1:-}"
CRATE="${2:-}"
OUTDIR="${3:-}"

if [ -z "${VERSION:-}" ]; then
  log "build_crate: no version for '$CRATE' (newly added crate?) — skipping this side"
  exit 0
fi

if [ -z "${CRATE:-}" ] || [ -z "${OUTDIR:-}" ]; then
  log "build_crate: usage: build_crate.sh [--sandbox|--allow-unsandboxed] <version> <crate_name> <out_dir>"
  exit 2
fi

case "$SANDBOX_MODE" in
  auto|require|off) ;;
  *)
    log "build_crate: invalid RSA_SANDBOX mode '$SANDBOX_MODE' (expected auto|require|off)"
    exit 2
    ;;
esac

RSA_BIN="$(rsa_bin)"
OS_NAME="$(uname -s 2>/dev/null || echo unknown)"
USE_SANDBOX=0
if [ "$SANDBOX_MODE" = "require" ]; then
  if "$RSA_BIN" sandbox-trace --probe >/dev/null 2>&1; then
    USE_SANDBOX=1
  else
    PROBE_MSG="$("$RSA_BIN" sandbox-trace --probe 2>&1 || true)"
    log "build_crate: --sandbox / RSA_SANDBOX=require failed closed on $OS_NAME: $PROBE_MSG"
    exit 5
  fi
elif [ "$SANDBOX_MODE" = "auto" ]; then
  if [ "$OS_NAME" = "Linux" ]; then
    if "$RSA_BIN" sandbox-trace --probe >/dev/null 2>&1; then
      USE_SANDBOX=1
    else
      PROBE_MSG="$("$RSA_BIN" sandbox-trace --probe 2>&1 || true)"
      log "build_crate: Linux kernel sandbox unavailable; refusing to build unsandboxed (pass --allow-unsandboxed or set RSA_SANDBOX=off to opt out): $PROBE_MSG"
      exit 5
    fi
  else
    log "build_crate: Linux kernel sandbox unavailable on $OS_NAME; running unsandboxed (pass --sandbox or RSA_SANDBOX=require to fail closed)"
    USE_SANDBOX=0
  fi
else
  log "build_crate: running unsandboxed (explicit --allow-unsandboxed / RSA_SANDBOX=off)"
  USE_SANDBOX=0
fi

export RUSTFLAGS="${RUSTFLAGS:-} -C symbol-mangling-version=v0"
export CARGO_TERM_COLOR=never
# Keep each probe hermetic and off the caller's target dir.
export CARGO_NET_RETRY="${CARGO_NET_RETRY:-3}"
# ...but not off each other's. Probes share a dependency graph heavily -- the two
# sides of one bump almost entirely, and separate crates through the common
# libc/syn/serde layer -- so one target dir compiles that layer once per audit
# instead of once per probe. RUSTFLAGS is identical across probes, which is what
# makes the artifacts reusable rather than silently rebuilt.
export CARGO_TARGET_DIR="${RSA_TARGET_DIR:-${TMPDIR:-/tmp}/rsa-cargo-target}"

rm -rf "$OUTDIR"
mkdir -p "$OUTDIR" "$CARGO_TARGET_DIR"
cd "$OUTDIR"
[ -n "$TRACE_OUT" ] || TRACE_OUT="$OUTDIR/sandbox_trace.json"

cargo init --lib --name probe_lib -q >/dev/null 2>&1
# Pin the *exact* version so cargo resolves the same one Cargo.lock names.
#
# Local-testing hook: if RSA_FIXTURES is set and a directory
# "<RSA_FIXTURES>/<crate>-<version>" exists, build that local crate instead of
# fetching from crates.io. This lets the full pipeline be exercised offline with
# deterministic fixtures. On CI RSA_FIXTURES is unset, so crates.io is used.
IS_FIXTURE=0
FIXDIR="${RSA_FIXTURES:-}/${CRATE}-${VERSION}"
if [ -n "${RSA_FIXTURES:-}" ] && [ -d "$FIXDIR" ]; then
  IS_FIXTURE=1
  # Normalize to a native path. On Windows/MSYS the bash-visible fixture path is
  # like "/d/Repos/..."; a native (MSVC) cargo would misread that as "D:\d\...".
  # `cygpath -m` yields "D:/Repos/..." which cargo accepts. On Linux CI cygpath
  # is absent (and RSA_FIXTURES is normally unset anyway) so we just fix slashes.
  if command -v cygpath >/dev/null 2>&1; then
    FIXDIR_FWD="$(cygpath -m "$FIXDIR")"
  else
    FIXDIR_FWD="$(printf '%s' "$FIXDIR" | sed 's#\\#/#g')"
  fi
  printf '%s = { path = "%s" }\n' "$CRATE" "$FIXDIR_FWD" >> Cargo.toml
else
  printf '%s = "=%s"\n' "$CRATE" "$VERSION" >> Cargo.toml
fi

if [ "$USE_SANDBOX" -eq 1 ]; then
  printf 'enforced\n' > "$OUTDIR/sandbox_status.txt"
  # Phase 1: Resolve lockfile and download .crate tarballs OUTSIDE the sandbox.
  # `cargo fetch` never compiles or executes build.rs or proc-macro code.
  if [ "$IS_FIXTURE" -eq 1 ]; then
    cargo fetch --offline --quiet >/dev/null 2>>"$OUTDIR/fetch.err" \
      || cargo fetch --quiet >/dev/null 2>>"$OUTDIR/fetch.err" \
      || true
  else
    if ! cargo fetch --quiet >/dev/null 2>"$OUTDIR/fetch.err"; then
      log "build_crate: '$CRATE@$VERSION' failed to fetch:"
      sed 's/^/    /' "$OUTDIR/fetch.err" >&2 || true
      exit 3
    fi
  fi

  # Phase 2: Compile offline inside the Linux kernel sandbox (Landlock +
  # seccomp-bpf + unprivileged netns + canary credentials).
  CARGO_HOME_EFF="${CARGO_HOME:-$HOME/.cargo}"
  RUSTUP_HOME_EFF="${RUSTUP_HOME:-$HOME/.rustup}"
  RUSTC_SYSROOT="$(rustc --print sysroot 2>/dev/null || true)"
  CARGO_BIN_DIR="$(dirname "$(command -v cargo)")"

  SB_ARGS=(
    --workdir "$OUTDIR"
    --rw-path "$CARGO_TARGET_DIR"
    --timeout "${RSA_SANDBOX_TIMEOUT:-180}"
    --trace-out "$TRACE_OUT"
    --stdout "$OUTDIR/build.json"
    --stderr "$OUTDIR/build.err"
    --propagate-exit
    --env "CARGO_HOME=$CARGO_HOME_EFF"
    --env "RUSTUP_HOME=$RUSTUP_HOME_EFF"
    --env "CARGO_TARGET_DIR=$CARGO_TARGET_DIR"
    --env "RUSTFLAGS=$RUSTFLAGS"
    --env "CARGO_TERM_COLOR=never"
  )

  # Forward explicit integration-test probe hooks only when set in the test env.
  for hook_var in RSA_SANDBOX_TEST_ACTIVE RSA_SANDBOX_ESCAPE_PATH RSA_SANDBOX_UNIX_SOCK; do
    if [ -n "${!hook_var:-}" ]; then
      SB_ARGS+=(--env "${hook_var}=${!hook_var}")
    fi
  done

  for ro in "$CARGO_HOME_EFF" "$RUSTUP_HOME_EFF" "$RUSTC_SYSROOT" "$CARGO_BIN_DIR" "${RSA_FIXTURES:-}"; do
    if [ -n "$ro" ] && [ -e "$ro" ]; then
      SB_ARGS+=(--ro-path "$ro")
    fi
  done

  # Cargo takes a file lock on $CARGO_HOME/.package-cache(-lock) even in
  # --offline mode. Pre-create and allow write ONLY on those two lock files so
  # the rest of $CARGO_HOME stays strictly read-only in Landlock.
  if [ -d "$CARGO_HOME_EFF" ] && [ -w "$CARGO_HOME_EFF" ]; then
    for lockf in "$CARGO_HOME_EFF/.package-cache" "$CARGO_HOME_EFF/.package-cache-lock"; do
      : >> "$lockf" 2>/dev/null || true
      if [ -f "$lockf" ]; then
        SB_ARGS+=(--rw-path "$lockf")
      fi
    done
  fi

  if ! "$RSA_BIN" sandbox-trace "${SB_ARGS[@]}" \
        -- cargo build --offline --release --quiet --message-format=json-render-diagnostics; then
    log "build_crate: '$CRATE@$VERSION' failed to build inside kernel sandbox:"
    sed 's/^/    /' "$OUTDIR/build.err" >&2 || true
    exit 3
  fi
else
  printf 'unsandboxed\n' > "$OUTDIR/sandbox_status.txt"
  if ! cargo build --release --quiet --message-format=json-render-diagnostics \
         > build.json 2> build.err; then
    log "build_crate: '$CRATE@$VERSION' failed to build:"
    sed 's/^/    /' build.err >&2 || true
    exit 3
  fi
fi

# Which of the rlibs in the shared deps dir is this version's is cargo's to say,
# not something a filename or an mtime can settle.
RLIB="$("$RSA_BIN" pick-rlib build.json "$CRATE" "$VERSION" 2>/dev/null || true)"

if [ -z "$RLIB" ]; then
  log "build_crate: no .rlib produced for '$CRATE@$VERSION' (proc-macro / bin-only crate?)"
  exit 4
fi

# Cargo prints native paths; on Windows those are "D:/...", which the rest of
# the pipeline cannot stat.
if command -v cygpath >/dev/null 2>&1; then
  RLIB="$(cygpath -u "$RLIB")"
fi

printf '%s\n' "$RLIB"
