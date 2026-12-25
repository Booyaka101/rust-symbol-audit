use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::path::Path;

use chrono::{DateTime, Utc};
use serde_json::{json, Value};

use crate::util::{read_cols, rel_age, write_file_lf};

pub fn load_response(path: &Path) -> Result<Value, String> {
    let text = fs::read_to_string(path).map_err(|e| format!("read {}: {e}", path.display()))?;
    let data: Value = serde_json::from_str(&text).map_err(|e| format!("invalid JSON: {e}"))?;
    let Some(obj) = data.as_object() else {
        return Err("registry returned an error or a non-object response".to_string());
    };
    if obj.contains_key("errors") || obj.contains_key("error") || obj.contains_key("code") {
        return Err("registry returned an error or a non-object response".to_string());
    }
    Ok(data)
}

pub fn validate_cratesio(path: &Path, name: &str, versions: bool) -> Result<Value, String> {
    let data = load_response(path)?;
    let Some(crate_obj) = data.get("crate").and_then(Value::as_object) else {
        return Err("crates.io response has no crate metadata".to_string());
    };
    for key in ["name", "id"] {
        if let Some(val) = crate_obj.get(key) {
            if val.as_str() != Some(name) {
                return Err("crates.io response describes a different crate".to_string());
            }
        }
    }
    if versions {
        let Some(vs) = data.get("versions").and_then(Value::as_array) else {
            return Err("crates.io response has no valid versions list".to_string());
        };
        if vs.iter().any(|v| {
            v.as_object()
                .and_then(|o| o.get("num"))
                .and_then(Value::as_str)
                .is_none()
        }) {
            return Err("crates.io response has no valid versions list".to_string());
        }
    }
    Ok(data)
}

pub fn validate_osv(path: &Path) -> Result<Value, String> {
    let data = load_response(path)?;
    if let Some(vulns) = data.get("vulns") {
        let Some(arr) = vulns.as_array() else {
            return Err("OSV response has no valid vulnerability list".to_string());
        };
        if arr.iter().any(|v| {
            v.as_object()
                .and_then(|o| o.get("id"))
                .and_then(Value::as_str)
                .is_none()
        }) {
            return Err("OSV response has no valid vulnerability list".to_string());
        }
    }
    Ok(data)
}

fn parse_rfc3339_age(raw: Option<&Value>) -> Option<f64> {
    let text = raw?.as_str()?;
    let dt = DateTime::parse_from_rfc3339(text).ok()?;
    let delta = Utc::now().signed_duration_since(dt.with_timezone(&Utc));
    Some(delta.num_milliseconds() as f64 / 1000.0)
}

fn publisher_of(ver: Option<&Value>) -> Option<&str> {
    let pb = ver?.get("published_by")?.as_object()?;
    pb.get("login")
        .and_then(Value::as_str)
        .or_else(|| pb.get("name").and_then(Value::as_str))
}

struct Trustpub<'a> {
    provider: &'a str,
    repository: &'a str,
    run_id: Option<&'a str>,
}

fn trustpub_of(ver: Option<&Value>) -> Option<Trustpub<'_>> {
    let tp = ver?.get("trustpub_data")?.as_object()?;
    let provider = tp
        .get("provider")
        .and_then(Value::as_str)
        .or_else(|| tp.get("category").and_then(Value::as_str))?;
    let repository = tp
        .get("repository")
        .and_then(Value::as_str)
        .or_else(|| tp.get("project_path").and_then(Value::as_str))?;
    if provider.is_empty() || repository.is_empty() {
        return None;
    }
    let run_id = tp
        .get("run_id")
        .and_then(Value::as_str)
        .or_else(|| tp.get("job_id").and_then(Value::as_str));
    Some(Trustpub {
        provider,
        repository,
        run_id,
    })
}

pub fn provenance_check(
    raw_path: &Path,
    crate_name: &str,
    oldv: &str,
    newv: &str,
    outdir: &Path,
) -> Result<String, String> {
    let min_age_h = env::var("RSA_MIN_PUBLISH_AGE_HOURS")
        .ok()
        .and_then(|s| s.parse::<f64>().ok())
        .unwrap_or(24.0);
    let data = validate_cratesio(raw_path, crate_name, true)?;
    let crate_obj = data.get("crate").and_then(Value::as_object);
    let versions = data
        .get("versions")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut by_num: HashMap<&str, &Value> = HashMap::new();
    for v in versions {
        if let Some(num) = v.get("num").and_then(Value::as_str) {
            by_num.insert(num, v);
        }
    }
    let nv = by_num.get(newv).copied();
    let ov = if oldv.is_empty() {
        None
    } else {
        by_num.get(oldv).copied()
    };

    let mut out = String::new();
    let has_repo = crate_obj
        .and_then(|c| c.get("repository"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    if !has_repo {
        out.push_str("high\tno-source-repo\tcrate declares NO source repository on crates.io — the published code cannot be traced to a git source\n");
    }

    if nv.is_none() {
        out.push_str(&format!(
            "high\tversion-not-on-registry\tcrates.io does not list version {newv} — it was removed from the registry, which is how crates.io responds to a malicious publish (Rust Security Response Team, 2026-08-20)\n"
        ));
    }
    if nv.and_then(|v| v.get("yanked")).and_then(Value::as_bool) == Some(true) {
        out.push_str("high\tyanked\tthe new version is YANKED on crates.io (pulled by the author/registry)\n");
    }
    if let Some(nv_val) = nv {
        match parse_rfc3339_age(nv_val.get("created_at")) {
            None => {
                out.push_str(&format!(
                    "none\tpublish-age-unknown\tcrates.io metadata carries no usable publish date for {newv} — publish age not assessed\n"
                ));
            }
            Some(secs) => {
                let age = rel_age(secs);
                write_file_lf(&outdir.join("publish_age.txt"), &age)
                    .map_err(|e| format!("write publish_age.txt: {e}"))?;
                if min_age_h > 0.0 && secs < min_age_h * 3600.0 {
                    out.push_str(&format!(
                        "high\tfresh-version\tpublished {age}; the arrayref/internment/append-only-vec malicious versions of 2026-08-20 were removed within 86-107 minutes, so a version this young has not yet been through the window in which compromised releases get caught\n"
                    ));
                } else if min_age_h > 0.0 {
                    out.push_str(&format!(
                        "none\tfresh-version\tpublished {age} (older than the {min_age_h} h fresh-version window)\n"
                    ));
                } else {
                    out.push_str(&format!(
                        "none\tfresh-version\tpublished {age} (fresh-version window disabled)\n"
                    ));
                }
            }
        }
    }

    let np = publisher_of(nv);
    let op = publisher_of(ov);
    match (np, op) {
        (Some(n), Some(o)) if n != o => {
            out.push_str(&format!(
                "high\tpublisher-change\tpublished by a DIFFERENT account than the previous version: {o} -> {n}\n"
            ));
        }
        (Some(n), None) if !oldv.is_empty() => {
            out.push_str(&format!(
                "none\tpublisher-unknown\tprevious version has no publisher metadata; new version published by {n}\n"
            ));
        }
        _ => {}
    }

    if nv.is_some() {
        match (trustpub_of(ov), trustpub_of(nv)) {
            (Some(otp), None) => {
                out.push_str(&format!(
                    "high\ttrustpub-downgrade\tprevious version {oldv} was published via OIDC Trusted Publishing ({}:{}), but {newv} dropped to a manual API token\n",
                    otp.provider, otp.repository
                ));
            }
            (Some(otp), Some(ntp))
                if (otp.provider, otp.repository) != (ntp.provider, ntp.repository) =>
            {
                out.push_str(&format!(
                    "high\ttrustpub-repo-changed\tOIDC Trusted Publishing source changed from {}:{} to {}:{}\n",
                    otp.provider, otp.repository, ntp.provider, ntp.repository
                ));
            }
            (_, Some(ntp)) => {
                let run_part = ntp.run_id.map(|r| format!(", run {r}")).unwrap_or_default();
                out.push_str(&format!(
                    "none\ttrustpub-verified\tpublished via OIDC Trusted Publishing ({}:{}{run_part})\n",
                    ntp.provider, ntp.repository
                ));
            }
            _ => {}
        }
    }

    Ok(out)
}

pub fn depmeta_check(meta_path: &Path, dep: &str) -> String {
    let Ok(data) = validate_cratesio(meta_path, dep, false) else {
        return "unknown\tunknown\tunknown\tunknown\n".to_string();
    };
    let crate_obj = data.get("crate").and_then(Value::as_object);
    let secs = crate_obj.and_then(|c| parse_rfc3339_age(c.get("created_at")));
    let age_secs = secs
        .map(|s| (s as i64).to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let age_str = secs.map(rel_age).unwrap_or_else(|| "unknown".to_string());
    let downloads = crate_obj
        .and_then(|c| c.get("downloads"))
        .and_then(Value::as_i64)
        .map(|d| d.to_string())
        .unwrap_or_else(|| "unknown".to_string());
    let has_repo = if crate_obj
        .and_then(|c| c.get("repository"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty())
    {
        "1"
    } else {
        "0"
    };
    format!("{age_secs}\t{downloads}\t{has_repo}\t{age_str}\n")
}

struct AdvGroup {
    ids: HashSet<String>,
    summary: String,
    worst: f64,
}

fn cvss_score(v: &Value) -> f64 {
    let mut best = 0.0f64;
    if let Some(arr) = v.get("severity").and_then(Value::as_array) {
        for s in arr {
            if let Some(score) = s
                .get("score")
                .and_then(Value::as_str)
                .and_then(|t| t.parse::<f64>().ok())
            {
                best = best.max(score);
            } else if let Some(score) = s.get("score").and_then(Value::as_f64) {
                best = best.max(score);
            }
        }
    }
    best
}

fn rank_id(id: &str) -> (u8, &str) {
    let r = if id.starts_with("RUSTSEC-") {
        0
    } else if id.starts_with("CVE-") {
        1
    } else if id.starts_with("GHSA-") {
        2
    } else {
        3
    };
    (r, id)
}

fn url_for(id: &str) -> String {
    if id.starts_with("RUSTSEC-") {
        format!("https://rustsec.org/advisories/{id}.html")
    } else if id.starts_with("GHSA-") {
        format!("https://github.com/advisories/{id}")
    } else if id.starts_with("CVE-") {
        format!("https://nvd.nist.gov/vuln/detail/{id}")
    } else {
        format!("https://osv.dev/vulnerability/{id}")
    }
}

pub fn advisory_check(raw_path: &Path) -> Result<String, String> {
    let data = validate_osv(raw_path)?;
    let vulns = data
        .get("vulns")
        .and_then(Value::as_array)
        .map(Vec::as_slice)
        .unwrap_or(&[]);

    let mut groups: Vec<AdvGroup> = Vec::new();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for v in vulns {
        if v.get("withdrawn")
            .is_some_and(|w| !w.is_null() && w.as_str() != Some(""))
        {
            continue;
        }
        let mut idset = HashSet::new();
        if let Some(id) = v
            .get("id")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
        {
            idset.insert(id.to_string());
        }
        if let Some(aliases) = v.get("aliases").and_then(Value::as_array) {
            for a in aliases {
                if let Some(s) = a.as_str().filter(|s| !s.is_empty()) {
                    idset.insert(s.to_string());
                }
            }
        }
        let gi = idset
            .iter()
            .find_map(|id| seen.get(id).copied())
            .unwrap_or_else(|| {
                groups.push(AdvGroup {
                    ids: HashSet::new(),
                    summary: String::new(),
                    worst: 0.0,
                });
                groups.len() - 1
            });
        for id in &idset {
            seen.insert(id.clone(), gi);
            groups[gi].ids.insert(id.clone());
        }
        let summ = v
            .get("summary")
            .and_then(Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .or_else(|| v.get("details").and_then(Value::as_str))
            .unwrap_or("")
            .trim()
            .replace('\n', " ");
        if !summ.is_empty() && groups[gi].summary.is_empty() {
            groups[gi].summary = summ;
        }
        let sc = cvss_score(v);
        if sc > groups[gi].worst {
            groups[gi].worst = sc;
        }
    }

    let mut out = String::new();
    for g in groups {
        let mut ids: Vec<&str> = g.ids.iter().map(String::as_str).collect();
        ids.sort_by_key(|id| rank_id(id));
        if ids.is_empty() {
            continue;
        }
        let primary = ids[0];
        let aliases = &ids[1..];
        let mut summ = if g.summary.is_empty() {
            "(no summary)".to_string()
        } else {
            g.summary
        };
        if summ.chars().count() > 120 {
            summ = summ.chars().take(117).collect::<String>() + "...";
        }
        let tier = if g.worst >= 9.0 { "critical" } else { "high" };
        let alias_str = if aliases.is_empty() {
            String::new()
        } else {
            format!(" (aka {})", aliases.join(", "))
        };
        out.push_str(&format!(
            "{tier}\tadvisory\t[{primary}]({}){alias_str} — {summ}\n",
            url_for(primary)
        ));
    }
    Ok(out)
}

pub fn tsv_to_json(mode: &str, overall: &str, tsv_path: &Path) -> Result<String, String> {
    let val = match mode {
        "matches" => {
            let matches: Vec<Value> = read_cols(tsv_path, 2)
                .into_iter()
                .map(|c| json!({"tier": c[0], "symbol": c[1]}))
                .collect();
            json!({"tier": overall, "matches": matches})
        }
        "findings" => {
            let findings: Vec<Value> = read_cols(tsv_path, 3)
                .into_iter()
                .map(|c| json!({"tier": c[0], "kind": c[1], "detail": c[2]}))
                .collect();
            json!({"tier": overall, "findings": findings})
        }
        other => return Err(format!("unknown tsv-to-json mode: {other}")),
    };
    let mut s = serde_json::to_string(&val).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}
