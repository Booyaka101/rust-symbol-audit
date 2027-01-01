use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;

use chrono::Utc;
use toml::Value;

use crate::util::{to_posix_path, write_file_lf};

fn load_toml(path: &Path) -> Result<Option<Value>, String> {
    match fs::read_to_string(path) {
        Ok(text) => toml::from_str::<Value>(&text)
            .map(Some)
            .map_err(|e| format!("invalid TOML in {}: {e}", path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("read {}: {e}", path.display())),
    }
}

fn string_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        _ => Vec::new(),
    }
}

pub fn read_config(path: &Path) -> Result<String, String> {
    let Some(data) = load_toml(path)? else {
        return Ok(String::new());
    };
    let mut out = String::new();
    for crate_name in string_list(data.get("ignore_crates")) {
        out.push_str(&format!("IGNORE\t{crate_name}\n"));
    }
    if let Some(allow) = data.get("allow").and_then(Value::as_table) {
        for (crate_name, pats) in allow {
            for pat in string_list(Some(pats)) {
                out.push_str(&format!("ALLOW\t{crate_name}\t{pat}\n"));
            }
        }
    }
    Ok(out)
}

pub fn read_reviews(path: &Path) -> Result<String, String> {
    let Some(data) = load_toml(path)? else {
        return Ok(String::new());
    };
    let mut out = String::new();
    if let Some(reviews) = data.get("review").and_then(Value::as_array) {
        for r in reviews {
            let crate_name = r.get("crate").and_then(Value::as_str).unwrap_or("");
            let version = r.get("version").and_then(Value::as_str).unwrap_or("");
            if crate_name.is_empty() || version.is_empty() {
                continue;
            }
            let accept = string_list(r.get("accept"));
            if !accept.is_empty() {
                for pat in accept {
                    out.push_str(&format!("REVIEW\t{crate_name}\t{version}\tACCEPT\t{pat}\n"));
                }
            } else {
                let by = r.get("reviewed_by").and_then(Value::as_str).unwrap_or("");
                out.push_str(&format!("REVIEW\t{crate_name}\t{version}\tALL\t{by}\n"));
            }
        }
    }
    Ok(out)
}

fn criteria_list(val: Option<&Value>) -> Vec<String> {
    match val {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(arr)) => {
            if arr.iter().all(Value::is_str) {
                arr.iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            } else {
                Vec::new()
            }
        }
        _ => Vec::new(),
    }
}

fn is_safe_criteria(val: Option<&Value>, definitions: &toml::map::Map<String, Value>) -> bool {
    let mut pending = criteria_list(val);
    let mut seen = HashSet::new();
    while let Some(c) = pending.pop() {
        if c == "safe-to-run" || c == "safe-to-deploy" {
            return true;
        }
        if seen.insert(c.clone()) {
            if let Some(implies) = definitions
                .get(&c)
                .and_then(Value::as_table)
                .and_then(|t| t.get("implies"))
            {
                pending.extend(criteria_list(Some(implies)));
            }
        }
    }
    false
}

fn vet_label(entry: &Value) -> String {
    let who = entry.get("who").and_then(|w| match w {
        Value::String(s) => Some(s.as_str()),
        Value::Array(a) => a.first().and_then(Value::as_str),
        _ => None,
    });
    let crit = entry.get("criteria").and_then(|c| match c {
        Value::String(s) => Some(s.as_str()),
        Value::Array(a) => a.first().and_then(Value::as_str),
        _ => None,
    });
    who.or(crit)
        .unwrap_or("cargo-vet")
        .replace(['\t', '\r', '\n'], " ")
        .chars()
        .take(40)
        .collect()
}

pub fn certified_versions<'a>(
    entries: &'a [Value],
    definitions: &toml::map::Map<String, Value>,
) -> HashMap<String, &'a Value> {
    if entries.iter().any(|e| e.get("violation").is_some()) {
        return HashMap::new();
    }
    let mut certified: HashMap<String, &'a Value> = HashMap::new();
    let mut deltas: Vec<(String, String, &'a Value)> = Vec::new();
    for entry in entries {
        if !is_safe_criteria(entry.get("criteria"), definitions)
            || entry.get("dependency-criteria").is_some()
        {
            continue;
        }
        let version = entry.get("version").and_then(Value::as_str);
        let delta = entry.get("delta").and_then(Value::as_str);
        if let Some(v) = version {
            if !v.is_empty() && delta.is_none() {
                certified.insert(v.to_string(), entry);
            }
        } else if let Some(d) = delta {
            let parts: Vec<&str> = d.split("->").collect();
            if parts.len() == 2 {
                let base = parts[0].trim();
                let target = parts[1].trim();
                if !base.is_empty() && !target.is_empty() {
                    deltas.push((base.to_string(), target.to_string(), entry));
                }
            }
        }
    }
    let mut changed = true;
    while changed {
        changed = false;
        for (base, target, entry) in &deltas {
            if certified.contains_key(base) && !certified.contains_key(target) {
                certified.insert(target.clone(), *entry);
                changed = true;
            }
        }
    }
    certified
}

pub fn read_vet(path: &Path) -> Result<String, String> {
    let Some(data) = load_toml(path)? else {
        return Ok(String::new());
    };
    let empty_map = toml::map::Map::new();
    let definitions = data
        .get("criteria")
        .and_then(Value::as_table)
        .unwrap_or(&empty_map);
    let mut out = String::new();
    if let Some(audits) = data.get("audits").and_then(Value::as_table) {
        for (crate_name, raw_entries) in audits {
            let owned: Vec<Value>;
            let slice: &[Value] = match raw_entries {
                Value::Array(arr) => arr.as_slice(),
                Value::Table(_) => {
                    owned = vec![raw_entries.clone()];
                    owned.as_slice()
                }
                _ => continue,
            };
            let cert = certified_versions(slice, definitions);
            let mut versions: Vec<&String> = cert.keys().collect();
            versions.sort();
            for ver in versions {
                out.push_str(&format!(
                    "REVIEW\t{crate_name}\t{ver}\tALL\tvet:{}\n",
                    vet_label(cert[ver])
                ));
            }
        }
    }
    Ok(out)
}

pub fn build_script_rel(root: &Path, manifest: &Value) -> Option<String> {
    let package = manifest.get("package").and_then(Value::as_table);
    let build_setting = package.and_then(|p| p.get("build"));
    if matches!(build_setting, Some(Value::Boolean(false))) {
        return None;
    }
    let rel = match build_setting {
        Some(Value::String(s)) => s.as_str(),
        _ => "build.rs",
    };
    if root.join(rel).is_file() {
        Some(rel.to_string())
    } else {
        None
    }
}

pub fn manifest_facts(root: &Path) -> Result<String, String> {
    let text = fs::read_to_string(root.join("Cargo.toml"))
        .map_err(|e| format!("read {}/Cargo.toml: {e}", root.display()))?;
    let manifest: Value = toml::from_str(&text)
        .map_err(|e| format!("invalid TOML in {}/Cargo.toml: {e}", root.display()))?;
    let mut out = String::new();
    let package = manifest.get("package").and_then(Value::as_table);

    if let Some(rel) = build_script_rel(root, &manifest) {
        out.push_str(&format!(
            "build_script\t{}\n",
            to_posix_path(&root.join(rel))
        ));
    }
    let is_pm = manifest
        .get("lib")
        .and_then(Value::as_table)
        .and_then(|l| l.get("proc-macro"))
        .and_then(Value::as_bool)
        == Some(true);
    out.push_str(&format!("proc_macro\t{}\n", u8::from(is_pm)));
    if let Some(links) = package
        .and_then(|p| p.get("links"))
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
    {
        out.push_str(&format!("links\t{links}\n"));
    }
    Ok(out)
}

pub fn review_append(
    ledger: &Path,
    crate_name: &str,
    version: &str,
    who: &str,
    notes: &str,
) -> Result<String, String> {
    let existing = match fs::read_to_string(ledger) {
        Ok(s) => s,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(format!("read {}: {e}", ledger.display())),
    };
    let parsed: Value = toml::from_str(&existing)
        .map_err(|e| format!("invalid TOML in {}: {e}", ledger.display()))?;
    if let Some(reviews) = parsed.get("review").and_then(Value::as_array) {
        let already = reviews.iter().any(|r| {
            r.get("crate").and_then(Value::as_str) == Some(crate_name)
                && r.get("version").and_then(Value::as_str) == Some(version)
                && r.get("accept")
                    .is_none_or(|a| string_list(Some(a)).is_empty())
        });
        if already {
            return Ok(format!("review: already signed off {crate_name} {version}"));
        }
    }
    let today = Utc::now().date_naive().format("%Y-%m-%d").to_string();
    let mut block = String::from("\n[[review]]\n");
    for (k, v) in [
        ("crate", crate_name),
        ("version", version),
        ("reviewed_by", who),
        ("date", today.as_str()),
        ("notes", notes),
    ] {
        let escaped = serde_json::to_string(v).map_err(|e| e.to_string())?;
        block.push_str(&format!("{k} = {escaped}\n"));
    }
    block.push('\n');
    let combined = format!("{existing}{block}");
    toml::from_str::<Value>(&combined).map_err(|e| format!("generated invalid TOML: {e}"))?;
    write_file_lf(ledger, &combined).map_err(|e| format!("write {}: {e}", ledger.display()))?;
    Ok(format!(
        "review: signed off {crate_name} {version} in {}",
        ledger.display()
    ))
}
