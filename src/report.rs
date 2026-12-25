use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde_json::{json, Value};

use crate::util::read_cols;

fn lane_status(cdir: &Path, lane: &str) -> String {
    fs::read_to_string(cdir.join(format!("{lane}_status.txt")))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unavailable".to_string())
}

fn crate_record(cdir: &Path) -> Option<Value> {
    let meta = read_cols(&cdir.join("meta.tsv"), 5).into_iter().next()?;
    let (name, old, new, tier, reviewed) = (&meta[0], &meta[1], &meta[2], &meta[3], &meta[4]);

    let sandbox_trace: Value = fs::read_to_string(cdir.join("sandbox_summary.json"))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or(Value::Null);

    let advisories: Vec<Value> = read_cols(&cdir.join("advisory.filtered"), 3)
        .into_iter()
        .map(|c| json!({"tier": c[0], "detail": c[2]}))
        .collect();
    let provenance: Vec<Value> = read_cols(&cdir.join("provenance.filtered"), 3)
        .into_iter()
        .filter(|c| c[0] != "none")
        .map(|c| json!({"tier": c[0], "kind": c[1], "detail": c[2]}))
        .collect();
    let compile_time: Vec<Value> = read_cols(&cdir.join("source_findings.filtered"), 3)
        .into_iter()
        .map(|c| json!({"tier": c[0], "kind": c[1], "detail": c[2]}))
        .collect();
    let sandbox_findings: Vec<Value> = read_cols(&cdir.join("sandbox.filtered"), 3)
        .into_iter()
        .map(|c| json!({"tier": c[0], "kind": c[1], "detail": c[2]}))
        .collect();
    let dependencies: Vec<Value> = read_cols(&cdir.join("dep_findings.filtered"), 2)
        .into_iter()
        .map(|c| json!({"tier": c[0], "name": c[1]}))
        .collect();
    let new_dependencies: Vec<Value> = read_cols(&cdir.join("newdep.filtered"), 5)
        .into_iter()
        .map(|c| {
            json!({
                "tier": c[0],
                "kind": c[1],
                "crate": if c[2].is_empty() { Value::Null } else { Value::String(c[2].clone()) },
                "version": if c[3].is_empty() { Value::Null } else { Value::String(c[3].clone()) },
                "detail": c[4],
            })
        })
        .collect();
    let symbols: Vec<Value> = read_cols(&cdir.join("risk.filtered"), 2)
        .into_iter()
        .map(|c| json!({"tier": c[0], "symbol": c[1]}))
        .collect();

    Some(json!({
        "crate": name,
        "old": if old.is_empty() { Value::Null } else { Value::String(old.clone()) },
        "new": new,
        "tier": if tier.is_empty() { "none" } else { tier.as_str() },
        "reviewed": reviewed == "1",
        "registry_checks": {
            "advisory": lane_status(cdir, "advisory"),
            "provenance": lane_status(cdir, "provenance"),
        },
        "advisories": advisories,
        "provenance": provenance,
        "compile_time": compile_time,
        "sandbox_findings": sandbox_findings,
        "sandbox_trace": sandbox_trace,
        "dependencies": dependencies,
        "new_dependencies": new_dependencies,
        "symbols": symbols,
    }))
}

pub fn build_report(crates_dir: &Path, audited_list: Option<&Path>) -> Result<String, String> {
    let dirs: Vec<PathBuf> = if let Some(list_path) = audited_list {
        let text = fs::read_to_string(list_path)
            .map_err(|e| format!("read {}: {e}", list_path.display()))?;
        text.lines()
            .filter(|l| !l.is_empty())
            .map(PathBuf::from)
            .collect()
    } else if crates_dir.is_dir() {
        let mut names = Vec::new();
        if let Ok(entries) = fs::read_dir(crates_dir) {
            for e in entries.flatten() {
                names.push(e.path());
            }
        }
        names.sort();
        names
    } else {
        Vec::new()
    };

    let mut crates = Vec::new();
    for mut cdir in dirs {
        if !cdir.is_dir() && crates_dir.is_dir() {
            if let Some(base) = cdir
                .to_string_lossy()
                .trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()
            {
                let candidate = crates_dir.join(base);
                if candidate.is_dir() {
                    cdir = candidate;
                }
            }
        }
        if cdir.is_dir() {
            if let Some(rec) = crate_record(&cdir) {
                crates.push(rec);
            }
        }
    }

    let incomplete: Vec<String> = crates_dir
        .parent()
        .map(|p| p.join("incomplete.txt"))
        .and_then(|p| fs::read_to_string(p).ok())
        .map(|text| {
            text.lines()
                .map(str::trim)
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();

    let flagged: Vec<String> = env::var("FLAGGED")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    let audited = env::var("AUDITED")
        .ok()
        .and_then(|s| s.parse::<i64>().ok())
        .unwrap_or(0);

    let report = json!({
        "tool": "rust-symbol-audit",
        "schema": 1,
        "generated": Utc::now().to_rfc3339(),
        "overall_tier": env::var("OVERALL").unwrap_or_else(|_| "none".to_string()),
        "fail_on": env::var("FAIL_ON").unwrap_or_else(|_| "none".to_string()),
        "recommendation": env::var("RECOMMENDATION").unwrap_or_else(|_| "review".to_string()),
        "complete": incomplete.is_empty(),
        "incomplete_reasons": incomplete,
        "audited": audited,
        "flagged": flagged,
        "crates": crates,
    });
    let mut s = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}
