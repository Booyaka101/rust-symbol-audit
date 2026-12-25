use std::fs;
use std::io::{self, Write};
use std::path::Path;

pub fn read_cols(path: &Path, ncols: usize) -> Vec<Vec<String>> {
    let Ok(bytes) = fs::read(path) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut out = Vec::new();
    for line in text.split('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let mut parts: Vec<String> = line.split('\t').map(|s| s.to_string()).collect();
        while parts.len() < ncols {
            parts.push(String::new());
        }
        parts.truncate(ncols);
        out.push(parts);
    }
    out
}

pub fn clean_cell(text: &str, limit: usize) -> String {
    let normalized = text
        .replace(['\t', '\r', '\n'], " ")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if normalized.chars().count() <= limit {
        normalized
    } else {
        let keep = limit.saturating_sub(3);
        let mut out: String = normalized.chars().take(keep).collect();
        out.push_str("...");
        out
    }
}

pub fn to_posix_path(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub fn write_stdout_lf(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

pub fn write_file_lf(path: &Path, text: &str) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)?;
        }
    }
    fs::write(path, text.as_bytes())
}

pub fn rel_age(secs: f64) -> String {
    let s = secs.max(0.0);
    let m = (s / 60.0).floor() as i64;
    if m < 120 {
        return format!("{m} minute{} ago", if m == 1 { "" } else { "s" });
    }
    let h = (s / 3600.0).floor() as i64;
    if h < 48 {
        return format!("{h} hours ago");
    }
    let d = (s / 86400.0).floor() as i64;
    if d < 730 {
        return format!("{d} days ago");
    }
    format!("{} years ago", d / 365)
}
