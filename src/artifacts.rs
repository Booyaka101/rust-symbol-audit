use std::fs;
use std::io::{self, Read};
use std::path::Path;

use serde_json::Value;

pub fn package_of(package_id: &str) -> (&str, &str) {
    if let Some((head, fragment)) = package_id.rsplit_once('#') {
        if let Some((name, ver)) = fragment.split_once('@') {
            return (name, ver);
        }
        let dir = head
            .trim_end_matches('/')
            .rsplit('/')
            .next()
            .unwrap_or(head);
        return (dir, fragment);
    }
    let mut parts = package_id.split(' ');
    let name = parts.next().unwrap_or("");
    let ver = parts.next().unwrap_or("");
    (name, ver)
}

fn rlib_of(artifact: &Value) -> Option<String> {
    let arr = artifact.get("filenames")?.as_array()?;
    for f in arr {
        if let Some(s) = f.as_str() {
            if s.ends_with(".rlib") {
                return Some(s.replace('\\', "/"));
            }
        }
    }
    None
}

pub fn pick_rlib(
    log_path: &Path,
    crate_name: &str,
    version: &str,
) -> Result<Option<String>, String> {
    let text =
        fs::read_to_string(log_path).map_err(|e| format!("read {}: {e}", log_path.display()))?;
    let wanted = crate_name.replace('-', "_");
    for line in text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if msg.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        let pkg_id = msg.get("package_id").and_then(Value::as_str).unwrap_or("");
        let (name, built_ver) = package_of(pkg_id);
        if name.replace('-', "_") != wanted {
            continue;
        }
        if !version.is_empty() && !built_ver.is_empty() && built_ver != version {
            continue;
        }
        if let Some(rlib) = rlib_of(&msg) {
            return Ok(Some(rlib));
        }
    }
    Ok(None)
}

fn norm_crate(name: &str) -> String {
    name.trim().to_ascii_lowercase().replace('_', "-")
}

pub fn within(a: &str, b: &str, limit: usize) -> usize {
    let ac: Vec<char> = a.chars().collect();
    let bc: Vec<char> = b.chars().collect();
    if ac.len().abs_diff(bc.len()) > limit {
        return limit + 1;
    }
    if ac == bc {
        return 0;
    }
    let mut prev: Vec<usize> = (0..=bc.len()).collect();
    for (i, &ca) in ac.iter().enumerate() {
        let mut cur = Vec::with_capacity(bc.len() + 1);
        cur.push(i + 1);
        let mut row_min = i + 1;
        for (j, &cb) in bc.iter().enumerate() {
            let cost = usize::from(ca != cb);
            let v = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
            row_min = row_min.min(v);
            cur.push(v);
        }
        if row_min > limit {
            return limit + 1;
        }
        prev = cur;
    }
    prev[bc.len()]
}

pub fn nearest<'a>(candidate: &str, names: &'a [String], limit: usize) -> Option<(usize, &'a str)> {
    let c = norm_crate(candidate);
    let mut best: Option<(usize, &str)> = None;
    for raw in names {
        let n = norm_crate(raw);
        if n.is_empty() || n == c {
            continue;
        }
        let d = within(&c, &n, limit);
        if d <= limit && best.is_none_or(|b| d < b.0) {
            best = Some((d, raw.trim()));
            if d == 1 {
                break;
            }
        }
    }
    best
}

pub fn typosquat(candidate: &str, names_file: &Path, limit: usize) -> Option<String> {
    let text = fs::read_to_string(names_file).ok()?;
    let names: Vec<String> = text.lines().map(str::to_string).collect();
    nearest(candidate, &names, limit).map(|(d, name)| format!("{d}\t{name}\n"))
}

pub fn find_comment_from_stdin(author: &str, marker: &str) -> Result<String, String> {
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("read stdin: {e}"))?;
    let pages: Value = serde_json::from_str(&buf).map_err(|e| format!("invalid JSON: {e}"))?;
    let mut best: Option<i64> = None;
    if let Some(page_arr) = pages.as_array() {
        for page in page_arr {
            if let Some(comments) = page.as_array() {
                for comment in comments {
                    let login = comment
                        .get("user")
                        .and_then(|u| u.get("login"))
                        .and_then(Value::as_str);
                    let body = comment.get("body").and_then(Value::as_str).unwrap_or("");
                    let id = comment.get("id").and_then(Value::as_i64);
                    if login == Some(author) && body.starts_with(marker) {
                        if let Some(cid) = id {
                            best = Some(best.map_or(cid, |prev| prev.max(cid)));
                        }
                    }
                }
            }
        }
    }
    Ok(best
        .map(|id| format!("{id}\n"))
        .unwrap_or_else(|| "\n".to_string()))
}
