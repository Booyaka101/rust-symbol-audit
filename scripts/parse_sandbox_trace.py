#!/usr/bin/env python3
"""parse_sandbox_trace.py - parse unified schema v1 Linux kernel sandbox traces.

Consumes the JSON trace emitted by sandbox_trace.py (shared contract with
npm-script-lens: { schema, exec, net, cred_read, fs_write, blocked, sandbox })
from a sandboxed Cargo probe build, filters benign Cargo/Rust toolchain
processes, and writes:
  1. <findings_tsv>: tier<TAB>kind<TAB>detail lines for run_audit.sh
  2. <summary_json>: compact machine-readable summary for build_report.py

Usage: parse_sandbox_trace.py <sandbox_trace.json> <findings_tsv> [summary_json]
"""
from __future__ import annotations

import json
import os
import posixpath
import sys

SCHEMA_VERSION = 1

# Executables that legitimate Cargo/rustc/cc builds routinely invoke.
# Anything outside this allowlist spawned during a crate build (e.g. curl,
# wget, sh, bash, python3, nc, uname) is flagged.
TOOLCHAIN_BINS = frozenset({
    "cargo",
    "rustc",
    "rustdoc",
    "rustup",
    "cc",
    "gcc",
    "clang",
    "c++",
    "g++",
    "clang++",
    "cpp",
    "cc1",
    "cc1plus",
    "collect2",
    "ld",
    "ld.bfd",
    "ld.gold",
    "ld.lld",
    "lld",
    "rust-lld",
    "as",
    "ar",
    "gcc-ar",
    "llvm-ar",
    "ranlib",
    "strip",
    "objcopy",
    "nm",
    "pkg-config",
    "cmake",
    "make",
    "gmake",
    "ninja",
    "dwp",
    "dsymutil",
})

CRITICAL_EXEC_BINS = frozenset({
    "curl",
    "wget",
    "nc",
    "ncat",
    "netcat",
    "socat",
    "ssh",
    "scp",
    "sftp",
    "ftp",
    "tftp",
    "telnet",
    "powershell",
    "pwsh",
})


# Cargo opens its own cache/lock metadata files under $CARGO_HOME even in
# --offline mode. When Landlock denies writes to $CARGO_HOME, Cargo degrades
# gracefully; these internal Cargo cache probes are not build-script escapes.
BENIGN_CARGO_CACHE_FILES = frozenset({
    ".global-cache",
    ".global-cache-wal",
    ".global-cache-shm",
    ".package-cache",
    ".package-cache-lock",
})


def _is_benign_cargo_cache_write(path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    base = posixpath.basename(norm)
    if base not in BENIGN_CARGO_CACHE_FILES:
        return False
    parent = posixpath.basename(posixpath.dirname(norm))
    return parent == ".cargo" or "/cargo" in norm.lower()


def validate_trace(trace: dict) -> dict:
    if not isinstance(trace, dict):
        raise ValueError("sandbox trace must be a JSON object")
    if trace.get("schema") != SCHEMA_VERSION:
        raise ValueError(f"unsupported sandbox trace schema: {trace.get('schema')} (expected {SCHEMA_VERSION})")
    sb = trace.get("sandbox")
    if not isinstance(sb, dict) or sb.get("enforced") is not True:
        raise ValueError("sandbox trace did not confirm kernel enforcement (sandbox.enforced !== true)")
    for key in ("exec", "net", "cred_read", "fs_write", "blocked"):
        if not isinstance(trace.get(key), list):
            raise ValueError(f"sandbox trace missing array field '{key}'")
    return trace


def _base_name(path_str: str) -> str:
    return posixpath.basename(path_str.replace("\\", "/")).lower()


def _is_benign_toolchain_exec(path_str: str, argv: list[str]) -> bool:
    base = _base_name(path_str)
    if base in TOOLCHAIN_BINS:
        return True
    # Versioned gcc/clang/cc1 binaries like x86_64-linux-gnu-gcc-13, clang-18
    for prefix in ("gcc-", "g++-", "clang-", "clang++-", "ld.", "llvm-"):
        if base.startswith(prefix):
            return True
    for suffix in ("-gcc", "-g++", "-cc", "-ld", "-ar", "-as", "-ranlib", "-nm", "-strip", "-objcopy"):
        if base.endswith(suffix):
            return True
    # Cargo executes compiled build scripts as .../build/<crate>-<hash>/build-script-<name>
    norm = path_str.replace("\\", "/")
    if "/build/" in norm and (base.startswith("build-script-") or base == "build_script_build"):
        return True
    return False


def _clean_cell(text: str, limit: int = 180) -> str:
    s = " ".join(str(text).replace("\t", " ").replace("\r", " ").replace("\n", " ").split())
    return s if len(s) <= limit else s[: limit - 3] + "..."


def analyze_trace(trace: dict) -> tuple[list[tuple[str, str, str]], dict]:
    validate_trace(trace)
    findings: list[tuple[str, str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    def add(tier: str, kind: str, detail: str) -> None:
        item = (tier, kind, _clean_cell(detail))
        if item not in seen:
            seen.add(item)
            findings.append(item)

    net_events = trace["net"]
    cred_events = trace["cred_read"]
    fs_writes = trace["fs_write"]
    exec_events = trace["exec"]
    blocked_events = trace["blocked"]

    for n in net_events:
        syscall = n.get("syscall") or "connect"
        target = n.get("target") or n.get("family") or "unknown"
        status = "blocked by kernel sandbox" if n.get("blocked") else "attempted"
        add(
            "critical",
            "sandbox-net",
            f"compile-time code attempted outbound network ({syscall} {target}; {status})",
        )

    for c in cred_events:
        kind = c.get("kind") or "file"
        name = c.get("name") or "unknown"
        via = c.get("via") or "canary"
        label = f"canary credential env `{name}`" if kind == "env" else f"canary credential file `{name}`"
        add(
            "critical",
            "sandbox-cred-read",
            f"compile-time code accessed {label} (detected via {via})",
        )

    outside_writes = []
    for w in fs_writes:
        if w.get("outside_workdir") or w.get("blocked"):
            p = w.get("path") or "<unknown>"
            if _is_benign_cargo_cache_write(p):
                continue
            outside_writes.append(p)
            sc = w.get("syscall") or "openat"
            add(
                "critical",
                "sandbox-fs-escape",
                f"compile-time code attempted filesystem write outside build sandbox ({sc} `{p}`; blocked by Landlock)",
            )

    unexpected_execs = []
    has_net_or_cred = bool(net_events or cred_events)
    for e in exec_events:
        exe_path = str(e.get("path") or "")
        argv = [str(a) for a in (e.get("argv") or [])]
        if _is_benign_toolchain_exec(exe_path, argv):
            continue
        base = _base_name(exe_path)
        cmd_str = " ".join(argv) if argv else exe_path
        unexpected_execs.append({"path": exe_path, "argv": argv})
        tier = "critical" if (base in CRITICAL_EXEC_BINS or has_net_or_cred) else "high"
        add(
            tier,
            "sandbox-exec",
            f"compile-time code spawned unexpected process `{_clean_cell(cmd_str, 120)}`",
        )

    if trace.get("timed_out"):
        add(
            "high",
            "sandbox-timeout",
            f"sandboxed build timed out after {trace.get('duration_ms', 0)} ms and was terminated",
        )

    summary = {
        "schema": SCHEMA_VERSION,
        "enforced": True,
        "sandbox": trace["sandbox"],
        "exit_code": trace.get("exit_code"),
        "signal": trace.get("signal"),
        "timed_out": bool(trace.get("timed_out")),
        "duration_ms": trace.get("duration_ms"),
        "counts": {
            "exec_total": len(exec_events),
            "exec_unexpected": len(unexpected_execs),
            "net": len(net_events),
            "cred_read": len(cred_events),
            "fs_write_total": len(fs_writes),
            "fs_write_outside": len(outside_writes),
            "blocked": len(blocked_events),
        },
        "unexpected_exec": unexpected_execs,
        "net": net_events,
        "cred_read": cred_events,
        "outside_writes": outside_writes,
        "blocked": blocked_events,
    }
    return findings, summary


def main(argv: list[str] | None = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) < 2:
        sys.stderr.write("Usage: parse_sandbox_trace.py <sandbox_trace.json> <findings_tsv> [summary_json]\n")
        return 2

    trace_path, tsv_path = args[0], args[1]
    summary_path = args[2] if len(args) > 2 else None

    try:
        with open(trace_path, encoding="utf-8") as fh:
            trace = json.load(fh)
        findings, summary = analyze_trace(trace)
    except Exception as exc:
        sys.stderr.write(f"parse_sandbox_trace: {exc}\n")
        return 1

    with open(tsv_path, "w", encoding="utf-8", newline="\n") as fh:
        for tier, kind, detail in findings:
            fh.write(f"{tier}\t{kind}\t{detail}\n")

    if summary_path:
        with open(summary_path, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(summary, fh, ensure_ascii=False, indent=2)
            fh.write("\n")

    return 0


if __name__ == "__main__":
    sys.exit(main())
