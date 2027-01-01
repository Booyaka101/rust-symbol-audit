use std::collections::{BTreeMap, HashSet};
use std::env;
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use regex::{Regex, RegexBuilder};
use sha2::{Digest, Sha256};

use crate::toml_inputs::build_script_rel;
use crate::util::to_posix_path;

pub const MAX_FILE_BYTES: usize = 512 * 1024;
pub const MAX_FILES: usize = 100;
pub const MAX_WALK_FILES: usize = 2000;
pub const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
const SKIP_DIRS: &[&str] = &["tests", "benches", "examples"];
const SOURCE_DIFF_SKIP_DIRS: &[&str] = &["tests", "benches", "examples", ".git", "target"];
const AUTO_GENERATED_FILES: &[&str] = &[
    "Cargo.toml",
    "Cargo.lock",
    "Cargo.toml.orig",
    ".cargo-ok",
    ".cargo_vcs_info.json",
];
const PRECOMPILED_BINARY_EXTS: &[&str] =
    &[".so", ".dll", ".exe", ".dylib", ".wasm", ".a", ".lib", ".o"];
const OTHER_BINARY_EXTS: &[&str] = &[
    ".bin", ".dat", ".gz", ".xz", ".zst", ".bz2", ".zip", ".tar", ".png", ".jpg", ".jpeg", ".gif",
    ".webp", ".ico", ".pdf", ".ttf", ".otf", ".woff", ".woff2",
];
const BUILD_INPUT_EXTS: &[&str] = &[
    ".c", ".cc", ".cpp", ".h", ".hpp", ".s", ".sh", ".ps1", ".py", ".bat", ".cmd",
];
const DOC_EXTS: &[&str] = &[".md", ".markdown", ".rst", ".adoc", ".asciidoc"];
const DOC_BASENAME_PREFIXES: &[&str] = &[
    "readme",
    "license",
    "licence",
    "copying",
    "notice",
    "changelog",
    "changes",
    "history",
    "authors",
    "contributing",
    "code_of_conduct",
    "security",
    "news",
    "thanks",
    "patents",
];

struct StringLit {
    out_start: usize,
    out_end: usize,
    value: String,
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn unescape_rust_string(raw: &str) -> String {
    if !raw.contains('\\') {
        return raw.to_string();
    }
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch == '\\' {
            match chars.next() {
                Some('n') => out.push('\n'),
                Some('r') => out.push('\r'),
                Some('t') => out.push('\t'),
                Some(other) => out.push(other),
                None => break,
            }
        } else {
            out.push(ch);
        }
    }
    out
}

/// Strip Rust `//` and nested `/* ... */` comments while preserving string,
/// byte, C-string (`c"..."`, `cr#"..."#`), and char literals, lifetimes, and
/// newline counts so match line numbers stay exact.
pub fn strip_comments(source: &str) -> String {
    lex_rust(source, false).0
}

fn lex_rust(source: &str, collect_strings: bool) -> (String, Vec<StringLit>) {
    let bytes = source.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut strings = Vec::new();
    let mut i = 0;

    while i < len {
        // Raw string literal r#"..."#, br#"..."#, or cr#"..."#.
        if let Some((start_hashes, content_start)) = match_raw_string(bytes, i) {
            let end = find_raw_string_end(bytes, content_start, start_hashes);
            let out_start = out.len();
            out.push_str(&source[i..end]);
            let out_end = out.len();
            if collect_strings {
                let raw_end = if end >= content_start + 1 + start_hashes
                    && bytes[end - 1 - start_hashes] == b'"'
                {
                    end - 1 - start_hashes
                } else {
                    end
                };
                strings.push(StringLit {
                    out_start,
                    out_end,
                    value: source[content_start..raw_end].to_string(),
                });
            }
            i = end;
            continue;
        }
        // Normal, byte, or C-string literal ("...", b"...", c"...").
        let is_prefixed_str = (bytes[i] == b'b' || bytes[i] == b'c')
            && i + 1 < len
            && bytes[i + 1] == b'"'
            && (i == 0 || !is_ident_byte(bytes[i - 1]));
        if bytes[i] == b'"' || is_prefixed_str {
            let qstart = if is_prefixed_str { i + 2 } else { i + 1 };
            let end = find_string_end(bytes, qstart);
            let out_start = out.len();
            out.push_str(&source[i..end]);
            let out_end = out.len();
            if collect_strings {
                let raw_end = if end > qstart && bytes[end - 1] == b'"' {
                    end - 1
                } else {
                    end
                };
                strings.push(StringLit {
                    out_start,
                    out_end,
                    value: unescape_rust_string(&source[qstart..raw_end]),
                });
            }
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
    (out, strings)
}

fn match_raw_string(bytes: &[u8], i: usize) -> Option<(usize, usize)> {
    if i > 0 && is_ident_byte(bytes[i - 1]) {
        return None;
    }
    let mut pos = i;
    if (bytes[pos] == b'b' || bytes[pos] == b'c') && pos + 1 < bytes.len() && bytes[pos + 1] == b'r'
    {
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

fn resolve_under_root(
    root: &Path,
    path: &Path,
    seen: &mut HashSet<PathBuf>,
) -> Option<(String, PathBuf)> {
    let resolved = fs::canonicalize(path).ok()?;
    if !resolved.is_file() || seen.contains(&resolved) {
        return None;
    }
    let rel = resolved.strip_prefix(root).ok()?;
    seen.insert(resolved.clone());
    Some((to_posix_path(rel), resolved))
}

pub fn collect_rs_files(crate_dir: &Path) -> Vec<(String, PathBuf)> {
    let Ok(root) = fs::canonicalize(crate_dir) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    let mut seen = HashSet::new();

    let manifest_path = root.join("Cargo.toml");
    if manifest_path.is_file() {
        if let Ok(text) = fs::read_to_string(&manifest_path) {
            if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                if let Some(lib_path) = val
                    .get("lib")
                    .and_then(|l| l.get("path"))
                    .and_then(|p| p.as_str())
                {
                    if !lib_path.is_empty() && files.len() < MAX_FILES {
                        if let Some(entry) =
                            resolve_under_root(&root, &root.join(lib_path), &mut seen)
                        {
                            files.push(entry);
                        }
                    }
                }
            }
        }
    }

    let src_dir = root.join("src");
    if src_dir.is_dir() {
        let mut count = files.len();
        let mut add_walk = |p: PathBuf| {
            if files.len() < MAX_FILES {
                if let Some(entry) = resolve_under_root(&root, &p, &mut seen) {
                    files.push(entry);
                }
            }
        };
        walk_tree(
            &src_dir,
            SKIP_DIRS,
            &|name| name.ends_with(".rs"),
            MAX_FILES,
            &mut count,
            &mut add_walk,
        );
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    files
}

fn walk_tree(
    dir: &Path,
    skip_dirs: &[&str],
    include_file: &dyn Fn(&str) -> bool,
    limit: usize,
    count: &mut usize,
    add: &mut dyn FnMut(PathBuf),
) {
    if *count >= limit {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut dirs = Vec::new();
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if ft.is_dir() {
            if !skip_dirs.contains(&name.as_str()) {
                dirs.push((name, path));
            }
        } else if ft.is_file() && include_file(&name) {
            files.push((name, path));
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, p) in files {
        if *count >= limit {
            return;
        }
        *count += 1;
        add(p);
    }
    dirs.sort_by(|a, b| a.0.cmp(&b.0));
    for (_, d) in dirs {
        if *count >= limit {
            return;
        }
        walk_tree(&d, skip_dirs, include_file, limit, count, add);
    }
}

fn basename_lower(rel: &str) -> String {
    rel.rsplit('/').next().unwrap_or(rel).to_ascii_lowercase()
}

fn ext_lower(rel: &str) -> String {
    let base = basename_lower(rel);
    match base.rfind('.') {
        Some(dot) if dot > 0 => base[dot..].to_string(),
        _ => String::new(),
    }
}

fn is_precompiled_binary(rel: &str) -> bool {
    PRECOMPILED_BINARY_EXTS.contains(&ext_lower(rel).as_str())
}

fn is_known_binary(rel: &str) -> bool {
    let ext = ext_lower(rel);
    PRECOMPILED_BINARY_EXTS.contains(&ext.as_str()) || OTHER_BINARY_EXTS.contains(&ext.as_str())
}

fn is_build_input_ext(rel: &str) -> bool {
    BUILD_INPUT_EXTS.contains(&ext_lower(rel).as_str())
}

fn is_doc_file(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase();
    if lower.starts_with("docs/") || lower.starts_with("doc/") {
        return true;
    }
    if DOC_EXTS.contains(&ext_lower(&lower).as_str()) {
        return true;
    }
    let base = basename_lower(&lower);
    DOC_BASENAME_PREFIXES.iter().any(|p| {
        base == *p
            || base.starts_with(&format!("{p}."))
            || base.starts_with(&format!("{p}-"))
            || base.starts_with(&format!("{p}_"))
    })
}

fn normalize_rel_path(raw: &str, base_dir: &str) -> Option<String> {
    let trimmed = raw.trim().replace('\\', "/");
    if trimmed.is_empty() || trimmed.starts_with('/') {
        return None;
    }
    let bytes = trimmed.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        return None;
    }
    let joined = if base_dir.is_empty() {
        trimmed
    } else {
        format!("{base_dir}/{trimmed}")
    };
    let mut parts = Vec::new();
    for seg in joined.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            other => parts.push(other),
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join("/"))
    }
}

fn find_balanced_end(bytes: &[u8], open_idx: usize, strings: &[StringLit]) -> Option<usize> {
    let close = match bytes.get(open_idx)? {
        b'(' => b')',
        b'[' => b']',
        b'{' => b'}',
        _ => return None,
    };
    let open = bytes[open_idx];
    let mut depth = 0usize;
    let mut i = open_idx;
    let mut sidx = strings.partition_point(|s| s.out_start < open_idx);
    while i < bytes.len() {
        if let Some(lit) = strings.get(sidx) {
            if i == lit.out_start {
                i = lit.out_end;
                sidx += 1;
                continue;
            }
        }
        if bytes[i] == open {
            depth += 1;
        } else if bytes[i] == close {
            depth -= 1;
            if depth == 0 {
                return Some(i);
            }
        }
        i += 1;
    }
    None
}

struct IncludePatterns {
    include_rx: Regex,
    doc_attr_rx: Regex,
    out_dir_rx: Regex,
    manifest_dir_rx: Regex,
    concat_rx: Regex,
}

impl IncludePatterns {
    fn new() -> Self {
        Self {
            include_rx: Regex::new(r"\b(include_bytes|include_str|include)\s*!").unwrap(),
            doc_attr_rx: Regex::new(r"#\s*!?\s*\[\s*(?:cfg_attr\s*\([^,]+,\s*)?doc\s*=\s*$")
                .unwrap(),
            out_dir_rx: Regex::new(r#"\benv\s*!\s*\(\s*"OUT_DIR"\s*\)"#).unwrap(),
            manifest_dir_rx: Regex::new(r#"\benv\s*!\s*\(\s*"CARGO_MANIFEST_DIR"\s*\)"#).unwrap(),
            concat_rx: Regex::new(r"\bconcat\s*!").unwrap(),
        }
    }
}

fn collect_include_refs(
    rel: &str,
    source: &str,
    pats: &IncludePatterns,
    out: &mut HashSet<String>,
) {
    let (cleaned, strings) = lex_rust(source, true);
    let bytes = cleaned.as_bytes();
    let base_dir = rel.rsplit_once('/').map(|(d, _)| d).unwrap_or("");

    for cap in pats.include_rx.captures_iter(&cleaned) {
        let m = cap.get(0).unwrap();
        let sidx = strings.partition_point(|s| s.out_end <= m.start());
        if strings.get(sidx).is_some_and(|s| s.out_start <= m.start()) {
            continue;
        }
        let macro_name = cap.get(1).unwrap().as_str();
        if macro_name == "include_str" {
            let mut prefix_start = m.start().saturating_sub(120);
            while !cleaned.is_char_boundary(prefix_start) {
                prefix_start += 1;
            }
            if pats.doc_attr_rx.is_match(&cleaned[prefix_start..m.start()]) {
                continue;
            }
        }
        let mut open_idx = m.end();
        while open_idx < bytes.len() && bytes[open_idx].is_ascii_whitespace() {
            open_idx += 1;
        }
        let Some(close_idx) = find_balanced_end(bytes, open_idx, &strings) else {
            continue;
        };
        let slice = &cleaned[open_idx..=close_idx];
        if pats.out_dir_rx.is_match(slice) {
            continue;
        }
        let inner: Vec<&StringLit> = strings
            .iter()
            .filter(|s| s.out_start >= open_idx && s.out_end <= close_idx)
            .collect();
        if inner.is_empty() {
            continue;
        }
        if pats.manifest_dir_rx.is_match(slice) {
            if let Some(idx) = inner.iter().position(|s| s.value == "CARGO_MANIFEST_DIR") {
                let tail: String = inner[idx + 1..].iter().map(|s| s.value.as_str()).collect();
                if let Some(norm) = normalize_rel_path(tail.trim_start_matches('/'), "") {
                    out.insert(norm);
                }
            }
        } else if pats.concat_rx.is_match(slice) {
            let joined: String = inner.iter().map(|s| s.value.as_str()).collect();
            if let Some(norm) = normalize_rel_path(&joined, base_dir) {
                out.insert(norm);
            }
        } else {
            for s in inner {
                if let Some(norm) = normalize_rel_path(&s.value, base_dir) {
                    out.insert(norm);
                }
            }
        }
    }
}

struct FileDigest {
    sha256: String,
    raw_size: Option<u64>,
    byte_len: u64,
}

impl FileDigest {
    fn same_content(&self, other: &Self) -> bool {
        self.sha256 == other.sha256 && self.raw_size == other.raw_size
    }
}

fn digest_file(path: &Path, rel: &str, force_raw: bool) -> Result<FileDigest, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut fh = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut first = true;
    let mut raw_mode = force_raw || is_known_binary(rel);
    let mut pending_cr = false;
    let mut remaining = MAX_HASH_BYTES;

    while remaining > 0 {
        let want = buf.len().min(remaining as usize);
        let n = fh
            .read(&mut buf[..want])
            .map_err(|e| format!("{}: {e}", path.display()))?;
        if n == 0 {
            break;
        }
        remaining -= n as u64;
        let chunk = &buf[..n];
        if first && !raw_mode {
            raw_mode = chunk.contains(&0);
        }
        first = false;
        if raw_mode {
            hasher.update(chunk);
        } else {
            for &b in chunk {
                if pending_cr {
                    if b == b'\n' {
                        hasher.update(b"\n");
                        pending_cr = false;
                        continue;
                    }
                    hasher.update(b"\r");
                    pending_cr = false;
                }
                if b == b'\r' {
                    pending_cr = true;
                } else {
                    hasher.update([b]);
                }
            }
        }
    }
    if pending_cr {
        hasher.update(b"\r");
    }
    let truncated = meta.len() > MAX_HASH_BYTES;
    Ok(FileDigest {
        sha256: format!("{:x}", hasher.finalize()),
        raw_size: (raw_mode || truncated).then_some(meta.len()),
        byte_len: meta.len(),
    })
}

fn resolve_safe_file(root: &Path, rel: &str) -> Option<PathBuf> {
    let candidate = root.join(rel);
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return None;
    }
    let resolved = fs::canonicalize(&candidate).ok()?;
    resolved.strip_prefix(root).ok()?;
    Some(resolved)
}

/// Diff `<new_dir>` against `<old_dir>` for added/modified precompiled binaries
/// and non-Rust build/include inputs.
pub fn source_diff(old_dir: Option<&Path>, new_dir: &Path) -> Result<String, String> {
    if !new_dir.is_dir() {
        return Err(format!("not a directory: {}", new_dir.display()));
    }
    let new_root = fs::canonicalize(new_dir).map_err(|e| format!("{}: {e}", new_dir.display()))?;
    let old_root = old_dir
        .filter(|p| !p.as_os_str().is_empty() && p.is_dir())
        .and_then(|p| fs::canonicalize(p).ok());

    let mut files: BTreeMap<String, PathBuf> = BTreeMap::new();
    let mut seen = HashSet::new();
    let mut count = 0usize;
    let mut add_file = |p: PathBuf| {
        if let Some((rel, resolved)) = resolve_under_root(&new_root, &p, &mut seen) {
            files.insert(rel, resolved);
        }
    };
    walk_tree(
        &new_root,
        SOURCE_DIFF_SKIP_DIRS,
        &|_| true,
        MAX_WALK_FILES,
        &mut count,
        &mut add_file,
    );

    let mut has_build_script = false;
    let manifest_path = new_root.join("Cargo.toml");
    if manifest_path.is_file() {
        if let Ok(text) = fs::read_to_string(&manifest_path) {
            if let Ok(val) = toml::from_str::<toml::Value>(&text) {
                has_build_script = build_script_rel(&new_root, &val).is_some();
            }
        }
    }

    let include_pats = IncludePatterns::new();
    let mut included_paths = HashSet::new();
    for (rel, path) in &files {
        if rel.to_ascii_lowercase().ends_with(".rs") {
            if let Ok(src) = read_capped(path) {
                collect_include_refs(rel, &src, &include_pats, &mut included_paths);
            }
        }
    }

    let mut out = String::new();
    for (rel, new_path) in &files {
        if AUTO_GENERATED_FILES.contains(&rel.as_str()) {
            continue;
        }
        if is_precompiled_binary(rel) {
            let new_digest = digest_file(new_path, rel, true)?;
            match old_root.as_deref().and_then(|r| resolve_safe_file(r, rel)) {
                None => {
                    out.push_str(&format!(
                        "high\tbinary-added\tprecompiled binary added: {rel} ({} bytes)\n",
                        new_digest.byte_len
                    ));
                }
                Some(old_path) => {
                    let old_digest = digest_file(&old_path, rel, true)?;
                    if !old_digest.same_content(&new_digest) {
                        out.push_str(&format!(
                            "high\tbinary-changed\tprecompiled binary changed: {rel} (sha256 {} -> {})\n",
                            &old_digest.sha256[..8],
                            &new_digest.sha256[..8]
                        ));
                    }
                }
            }
            continue;
        }
        if rel.to_ascii_lowercase().ends_with(".rs") || is_doc_file(rel) {
            continue;
        }
        let is_included = included_paths.contains(rel);
        let is_build_input = has_build_script && is_build_input_ext(rel);
        if !is_included && !is_build_input {
            continue;
        }
        let new_digest = digest_file(new_path, rel, false)?;
        let reason = if is_included && !is_build_input {
            "included file"
        } else {
            "non-Rust build input"
        };
        match old_root.as_deref().and_then(|r| resolve_safe_file(r, rel)) {
            None => {
                out.push_str(&format!(
                    "high\tbuild-input-changed\t{reason} added: {rel}\n"
                ));
            }
            Some(old_path) => {
                let old_digest = digest_file(&old_path, rel, false)?;
                if !old_digest.same_content(&new_digest) {
                    out.push_str(&format!(
                        "high\tbuild-input-changed\t{reason} modified: {rel}\n"
                    ));
                }
            }
        }
    }
    Ok(out)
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
