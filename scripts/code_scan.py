#!/usr/bin/env python3
"""code_scan.py — match Rust compile-time REAL CODE against the lane regexes.

Comments are stripped first, because that is where the false positives live.
Measured across 224 real build scripts: 23 of them match SRC_ALARM only through
a URL sitting in a comment (the whole `icu_*_data` family, `portable-atomic`,
`radium`), and a bare-URL fetch rule matched 61 of the most-downloaded crates in
the ecosystem for the same reason. A build script that merely *links to a blog
post* is not calling the network.

String and character literals are preserved, including URLs and comment-like
text. Rust block comments can nest, and multiline block comments preserve their
newline count so line numbers remain accurate for inline excerpts.

Supports two modes:
  - Single file (backward compatible): code_scan.py <file>
      Prints: alarm<TAB>0|1 and fetch_exec<TAB>0|1
  - Crate directory (proc-macro scanning): code_scan.py --dir <crate_dir>
      Scans src/**/*.rs (plus custom [lib] path from Cargo.toml), skipping
      tests/, benches/, and examples/, capped at 512 KB per file and 100 files.
      Prints: alarm<TAB>0|1, fetch_exec<TAB>0|1, and on a hit:
              match_file<TAB><relpath> and match_line<TAB><lineno>

Env: SRC_ALARM, SRC_FETCH, SRC_EXEC (regexes, from lib.sh)
"""
import os
from pathlib import Path
import re
import sys
import tomllib


MAX_FILE_BYTES = 512 * 1024
MAX_FILES = 100
SKIP_DIRS = frozenset({"tests", "benches", "examples"})

TOKENS = re.compile(
    r'r(?P<hashes>\#*)"|"(?:\\.|[^"\\])*(?:"|\Z)'
    r"|'(?:\\(?:u\{[0-9a-fA-F_]+\}|x[0-9a-fA-F]{2}|.)|[^'\\\n])'"
    r"|/\*|//",
    re.S,
)
BLOCK_MARKERS = re.compile(r"/\*|\*/")


def strip_comments(s):
    parts = []
    pos = 0
    while True:
        token = TOKENS.search(s, pos)
        if token is None:
            parts.append(s[pos:])
            return "".join(parts)
        parts.append(s[pos:token.start()])
        text = token.group()
        end = token.end()
        if token.group("hashes") is not None:
            terminator = '"' + token.group("hashes")
            close = s.find(terminator, end)
            end = len(s) if close == -1 else close + len(terminator)
        elif text == "//":
            end = s.find("\n", end)
            if end == -1:
                end = len(s)
        elif text == "/*":
            depth = 1
            while depth:
                marker = BLOCK_MARKERS.search(s, end)
                if marker is None:
                    end = len(s)
                    break
                depth += 1 if marker.group() == "/*" else -1
                end = marker.end()
        if text in ("//", "/*"):
            newlines = s.count("\n", token.start(), end)
            parts.append(" " + ("\n" * newlines))
        else:
            parts.append(s[token.start():end])
        pos = end


def compile_rx(name):
    pattern = os.environ.get(name)
    return re.compile(pattern, re.I) if pattern else None


def read_capped(path):
    with open(path, "rb") as fh:
        data = fh.read(MAX_FILE_BYTES)
    return data.decode("utf-8", errors="replace")


def first_match_line(code, rx):
    if rx is None:
        return None
    m = rx.search(code)
    if m is None:
        return None
    return code.count("\n", 0, m.start()) + 1


def collect_rs_files(crate_dir):
    """Return sorted [(rel_posix_path, Path)] under src/ and custom [lib] path."""
    root = Path(crate_dir).resolve()
    files = []
    seen = set()

    def add_candidate(path):
        if len(files) >= MAX_FILES:
            return
        try:
            resolved = path.resolve()
        except OSError:
            return
        if resolved in seen or not resolved.is_file():
            return
        try:
            rel = resolved.relative_to(root).as_posix()
        except ValueError:
            return
        seen.add(resolved)
        files.append((rel, resolved))

    manifest_path = root / "Cargo.toml"
    if manifest_path.is_file():
        try:
            with manifest_path.open("rb") as fh:
                manifest = tomllib.load(fh)
            lib_path = (manifest.get("lib") or {}).get("path")
            if isinstance(lib_path, str) and lib_path:
                add_candidate(root / lib_path)
        except (OSError, tomllib.TOMLDecodeError, AttributeError):
            pass

    src_dir = root / "src"
    if src_dir.is_dir():
        for dirpath, dirnames, filenames in os.walk(src_dir):
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
            for fname in sorted(filenames):
                if fname.endswith(".rs"):
                    add_candidate(Path(dirpath) / fname)
                    if len(files) >= MAX_FILES:
                        break
            if len(files) >= MAX_FILES:
                break

    files.sort(key=lambda item: item[0])
    return files


def scan_dir(crate_dir, rx_alarm, rx_fetch, rx_exec):
    alarm_hit = None
    same_file_fe = None
    fetch_hit = None
    exec_hit = None

    for rel, path in collect_rs_files(crate_dir):
        try:
            code = strip_comments(read_capped(path))
        except OSError:
            continue
        a_line = first_match_line(code, rx_alarm)
        f_line = first_match_line(code, rx_fetch)
        e_line = first_match_line(code, rx_exec)
        if a_line is not None and alarm_hit is None:
            alarm_hit = (rel, a_line)
        if f_line is not None and fetch_hit is None:
            fetch_hit = (rel, f_line)
        if e_line is not None and exec_hit is None:
            exec_hit = (rel, e_line)
        if f_line is not None and e_line is not None and same_file_fe is None:
            same_file_fe = (rel, min(f_line, e_line))

    alarm = alarm_hit is not None
    fetch_exec = (fetch_hit is not None) and (exec_hit is not None)
    if fetch_exec:
        match_loc = same_file_fe or fetch_hit or exec_hit
    elif alarm:
        match_loc = alarm_hit
    else:
        match_loc = None
    return alarm, fetch_exec, match_loc


def main():
    # Windows python translates "\n" to CRLF on a text-mode stdout, which would
    # put a stray CR in every fact value that lib.sh then compares as a string.
    # LF only, on every platform.
    try:
        sys.stdout.reconfigure(newline="\n")
    except AttributeError:  # pragma: no cover - python < 3.7
        pass

    rx_alarm = compile_rx("SRC_ALARM")
    rx_fetch = compile_rx("SRC_FETCH")
    rx_exec = compile_rx("SRC_EXEC")

    if len(sys.argv) >= 3 and sys.argv[1] == "--dir":
        target = Path(sys.argv[2])
        if not target.is_dir():
            return 1
        alarm, fetch_exec, match_loc = scan_dir(target, rx_alarm, rx_fetch, rx_exec)
        print("alarm\t%d" % alarm)
        print("fetch_exec\t%d" % fetch_exec)
        if match_loc is not None:
            print("match_file\t%s" % match_loc[0])
            print("match_line\t%d" % match_loc[1])
        return 0

    try:
        raw = read_capped(sys.argv[1])
    except (OSError, IndexError):
        return 1
    code = strip_comments(raw)

    print("alarm\t%d" % (first_match_line(code, rx_alarm) is not None))
    print("fetch_exec\t%d" % (
        first_match_line(code, rx_fetch) is not None
        and first_match_line(code, rx_exec) is not None
    ))
    return 0


if __name__ == "__main__":
    sys.exit(main())
