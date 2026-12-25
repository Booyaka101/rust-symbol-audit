use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};

use crate::util::to_posix_path;

pub const MAX_FILE_BYTES: usize = 512 * 1024;
pub const MAX_FILES: usize = 100;
const SKIP_DIRS: &[&str] = &["tests", "benches", "examples"];

/// Strip Rust `//` and nested `/* ... */` comments while preserving string/byte/char
/// literals, lifetimes, and newline counts so match line numbers stay exact.
pub fn strip_comments(source: &str) -> String {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0;

    while i < len {
        // Raw string literal r#"..."# or byte raw string literal br#"..."#.
        if let Some((start_hashes, content_start)) = match_raw_string(bytes, i) {
            let end = find_raw_string_end(bytes, content_start, start_hashes);
            out.push_str(&source[i..end]);
            i = end;
            continue;
        }
        // Normal string or byte string literal ("..." or b"...").
        if bytes[i] == b'"' || (bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'"') {
            let qstart = if bytes[i] == b'b' { i + 2 } else { i + 1 };
            let end = find_string_end(bytes, qstart);
            out.push_str(&source[i..end]);
            i = end;
            continue;
        }
        // Char or byte char literal ('a', '\'', '\x41', '\u{1234}', b'a').
        // Lifetimes ('a followed by non-quote) are left untouched.
        if let Some(end) = match_char_literal(bytes, i) {
            out.push_str(&source[i..end]);
            i = end;
            continue;
        }
        // Line comment.
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            let mut end = i + 2;
            while end < len && bytes[end] != b'\n' {
                end += 1;
            }
            out.push(' ');
            i = end;
            continue;
        }
        // Nested block comment.
        if bytes[i] == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            let mut end = i + 2;
            let mut depth = 1usize;
            let mut newlines = 0usize;
            while end < len && depth > 0 {
                if bytes[end] == b'\n' {
                    newlines += 1;
                    end += 1;
                } else if bytes[end] == b'/' && end + 1 < len && bytes[end + 1] == b'*' {
                    depth += 1;
                    end += 2;
                } else if bytes[end] == b'*' && end + 1 < len && bytes[end + 1] == b'/' {
                    depth -= 1;
                    end += 2;
                } else {
                    end += 1;
                }
            }
            out.push(' ');
            for _ in 0..newlines {
                out.push('\n');
            }
            i = end;
            continue;
        }

        let ch = source[i..].chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn match_raw_string(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    let mut pos = i;
    if bytes[pos] == b'b' && pos + 1 < bytes.len() && bytes[pos + 1] == b'r' {
        pos += 2;
    } else if bytes[pos] == b'r' {
        pos += 1;
    } else {
        return None;
    }
    let mut hashes = 0usize;
    while pos < bytes.len() && bytes[pos] == b'#' {
        hashes += 1;
        pos += 1;
    }
    if pos < bytes.len() && bytes[pos] == b'"' {
        Some((hashes, pos + 1))
    } else {
        None
    }
}

fn find_raw_string_end(bytes: &[u8], mut pos: usize, hashes: usize) -> usize {
    let len = bytes.len();
    while pos < len {
        if bytes[pos] == b'"' {
            let mut ok = true;
            if pos + 1 + hashes <= len {
                for h in 0..hashes {
                    if bytes[pos + 1 + h] != b'#' {
                        ok = false;
                        break;
                    }
                }
                if ok {
                    return pos + 1 + hashes;
                }
            }
        }
        pos += 1;
    }
    len
}

fn find_string_end(bytes: &[u8], mut pos: usize) -> usize {
    let len = bytes.len();
    while pos < len {
        if bytes[pos] == b'\\' {
            pos = (pos + 2).min(len);
        } else if bytes[pos] == b'"' {
            return pos + 1;
        } else {
            pos += 1;
        }
    }
    len
}

fn match_char_literal(bytes: &[u8], i: usize) -> Option<usize> {
    let len = bytes.len();
    let qpos = if bytes[i] == b'b' && i + 1 < len && bytes[i + 1] == b'\'' {
        i + 1
    } else if bytes[i] == b'\'' {
        i
    } else {
        return None;
    };
    let p = qpos + 1;
    if p >= len || bytes[p] == b'\n' {
        return None;
    }
    if bytes[p] == b'\\' {
        if p + 1 >= len {
            return None;
        }
        if bytes[p + 1] == b'x' && p + 4 < len && bytes[p + 4] == b'\'' {
            if bytes[p + 2].is_ascii_hexdigit() && bytes[p + 3].is_ascii_hexdigit() {
                return Some(p + 5);
            }
        } else if bytes[p + 1] == b'u' && p + 2 < len && bytes[p + 2] == b'{' {
            let mut q = p + 3;
            let mut digits = 0;
            while q < len && (bytes[q].is_ascii_hexdigit() || bytes[q] == b'_') {
                digits += 1;
                q += 1;
            }
            if digits > 0 && q + 1 < len && bytes[q] == b'}' && bytes[q + 1] == b'\'' {
                return Some(q + 2);
            }
        } else if p + 2 < len && bytes[p + 2] == b'\'' {
            return Some(p + 3);
        }
        return None;
    }
    // Single UTF-8 character followed by closing quote.
    let mut end = p + 1;
    while end < len && (bytes[end] & 0b1100_0000) == 0b1000_0000 {
        end += 1;
    }
    if end < len && bytes[end] == b'\'' {
        Some(end + 1)
    } else {
        None
    }
}

pub fn compile_env_rx(name: &str) -> Result<Option<Regex>, String> {
    let Ok(pattern) = env::var(name) else {
        return Ok(None);
    };
    if pattern.is_empty() {
        return Ok(None);
    }
    RegexBuilder::new(&pattern)
        .case_insensitive(true)
        .build()
        .map(Some)
        .map_err(|e| format!("invalid regex in {name}: {e}"))
}

pub fn read_capped(path: &Path) -> Result<String, String> {
    let mut fh = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut buf = Vec::new();
    fh.by_ref()
        .take(MAX_FILE_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

pub fn first_match_line(code: &str, rx: Option<&Regex>) -> Option<usize> {
    let rx = rx?;
    let m = rx.find(code)?;
    Some(code[..m.start()].bytes().filter(|&b| b == b'\n').count() + 1)
}

pub fn collect_rs_files(crate_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(root) = fs::canonicalize(crate_dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    let mut seen = HashSet::new();

    let mut add_candidate = |p: PathBuf| {
        if files.len() >= MAX_FILES {
            return;
        }
        let Ok(resolved) = fs::canonicalize(&p) else {
            return;
        };
        if seen.contains(&resolved) || !resolved.is_file() {
            return;
        }
        let Ok(rel) = resolved.strip_prefix(&root) else {
            return;
        };
        seen.insert(resolved.clone());
        files.push((to_posix_path(rel), resolved));
    };

    let manifest_path = root.join("Cargo.toml");
    if manifest_path.is_file() {
        if let Ok(text) = fs::read_to_string(&manifest_path) {
            if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                if let Some(lib_path) = val
                    .get("lib")
                    .and_then(|l| l.get("path"))
                    .and_then(|p| p.as_str())
                {
                    if !lib_path.is_empty() {
                        add_candidate(root.join(lib_path));
                    }
                }
            }
        }
    }

    let src_dir = root.join("src");
    if src_dir.is_dir() {
        walk_rs(&src_dir, &mut add_candidate);
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn walk_rs(dir: &Path, add: &mut dyn FnMut(PathBuf)) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut dirs = Vec::new();
    let mut rs_files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if path.is_dir() {
            if !SKIP_DIRS.contains(&name.as_str()) {
                dirs.push((name, path));
            }
        } else if name.ends_with(".rs") {
            rs_files.push((name, path));
        }
    }
    rs_files.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, p) in rs_files {
        add(p);
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, d) in dirs {
        walk_rs(&d, add);
    }
}

pub fn scan_dir(
    crate_dir: &Path,
    rx_alarm: Option<&Regex>,
    rx_fetch: Option<&Regex>,
    rx_exec: Option<&Regex>,
) -> (bool, bool, Option<(String, usize)>) {
    let mut alarm_hit: Option<(String, usize)> = None;
    let mut same_file_fe: Option<(String, usize)> = None;
    let mut fetch_hit: Option<(String, usize)> = None;
    let mut exec_hit: Option<(String, usize)> = None;

    for (rel, path) in collect_rs_files(crate_dir) {
        let Ok(raw) = read_capped(&path) else {
            continue;
        };
        let code = strip_comments(&raw);
        let a_line = first_match_line(&code, rx_alarm);
        let f_line = first_match_line(&code, rx_fetch);
        let e_line = first_match_line(&code, rx_exec);
        if let Some(l) = a_line {
            if alarm_hit.is_none() {
                alarm_hit = Some((rel.clone(), l));
            }
        }
        if let Some(l) = f_line {
            if fetch_hit.is_none() {
                fetch_hit = Some((rel.clone(), l));
            }
        }
        if let Some(l) = e_line {
            if exec_hit.is_none() {
                exec_hit = Some((rel.clone(), l));
            }
        }
        if let (Some(fl), Some(el)) = (f_line, e_line) {
            if same_file_fe.is_none() {
                same_file_fe = Some((rel, fl.min(el)));
            }
        }
    }

    let alarm = alarm_hit.is_some();
    let fetch_exec = fetch_hit.is_some() && exec_hit.is_some();
    let match_loc = if fetch_exec {
        same_file_fe.or(fetch_hit).or(exec_hit)
    } else if alarm {
        alarm_hit
    } else {
        None
    };
    (alarm, fetch_exec, match_loc)
}

pub fn run(args: &[String]) -> Result<String, String> {
    let rx_alarm = compile_env_rx("SRC_ALARM")?;
    let rx_fetch = compile_env_rx("SRC_FETCH")?;
    let rx_exec = compile_env_rx("SRC_EXEC")?;

    if args.len() >= 2 && args[0] == "--dir" {
        let target = Path::new(&args[1]);
        if !target.is_dir() {
            return Err(format!("not a directory: {}", target.display()));
        }
        let (alarm, fetch_exec, loc) = scan_dir(
            target,
            rx_alarm.as_ref(),
            rx_fetch.as_ref(),
            rx_exec.as_ref(),
        );
        let mut out = format!(
            "alarm\t{}\nfetch_exec\t{}\n",
            u8::from(alarm),
            u8::from(fetch_exec)
        );
        if let Some((file, line)) = loc {
            out.push_str(&format!("match_file\t{file}\nmatch_line\t{line}\n"));
        }
        return Ok(out);
    }

    let target = args
        .first()
        .ok_or_else(|| "usage: code-scan <file> | --dir <crate_dir>".to_string())?;
    let raw = read_capped(Path::new(target))?;
    let code = strip_comments(&raw);
    let alarm = first_match_line(&code, rx_alarm.as_ref()).is_some();
    let fetch_exec = first_match_line(&code, rx_fetch.as_ref()).is_some()
        && first_match_line(&code, rx_exec.as_ref()).is_some();
    Ok(format!(
        "alarm\t{}\nfetch_exec\t{}\n",
        u8::from(alarm),
        u8::from(fetch_exec)
    ))
}
