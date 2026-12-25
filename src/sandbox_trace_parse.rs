use std::collections::HashSet;
use std::fs;
use std::path::Path;

use serde_json::{json, Value};

use crate::util::{clean_cell, write_file_lf};

const SCHEMA_VERSION: i64 = 1;

const TOOLCHAIN_BINS: &[&str] = &[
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
];

const CRITICAL_EXEC_BINS: &[&str] = &[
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
];

fn basename_lower(path_str: &str) -> String {
    let norm = path_str.replace('\\', "/");
    norm.rsplit('/')
        .next()
        .unwrap_or(&norm)
        .to_ascii_lowercase()
}

fn is_benign_cargo_cache_write(path_str: &str) -> bool {
    let norm = path_str.replace('\\', "/");
    let (dir, base) = norm.rsplit_once('/').unwrap_or(("", &norm));
    let parent = dir.rsplit('/').next().unwrap_or(dir);
    if !(parent == ".cargo" || norm.to_ascii_lowercase().contains("/cargo")) {
        return false;
    }
    base.starts_with(".package-cache") || base.starts_with(".global-cache")
}

fn is_benign_toolchain_exec(path_str: &str) -> bool {
    let base = basename_lower(path_str);
    if TOOLCHAIN_BINS.contains(&base.as_str()) {
        return true;
    }
    for prefix in ["gcc-", "g++-", "clang-", "clang++-", "ld.", "llvm-"] {
        if base.starts_with(prefix) {
            return true;
        }
    }
    for suffix in [
        "-gcc", "-g++", "-cc", "-ld", "-ar", "-as", "-ranlib", "-nm", "-strip", "-objcopy",
    ] {
        if base.ends_with(suffix) {
            return true;
        }
    }
    let norm = path_str.replace('\\', "/");
    norm.contains("/build/") && (base.starts_with("build-script-") || base == "build_script_build")
}

pub fn validate_trace(trace: &Value) -> Result<(), String> {
    let Some(obj) = trace.as_object() else {
        return Err("sandbox trace must be a JSON object".to_string());
    };
    let schema = obj.get("schema").and_then(Value::as_i64);
    if schema != Some(SCHEMA_VERSION) {
        return Err(format!(
            "unsupported sandbox trace schema: {schema:?} (expected {SCHEMA_VERSION})"
        ));
    }
    let enforced = obj
        .get("sandbox")
        .and_then(Value::as_object)
        .and_then(|s| s.get("enforced"))
        .and_then(Value::as_bool);
    if enforced != Some(true) {
        return Err(
            "sandbox trace did not confirm kernel enforcement (sandbox.enforced !== true)"
                .to_string(),
        );
    }
    for key in ["exec", "net", "cred_read", "fs_write", "blocked"] {
        if !obj.get(key).is_some_and(Value::is_array) {
            return Err(format!("sandbox trace missing array field '{key}'"));
        }
    }
    Ok(())
}

pub fn run(trace_path: &Path, tsv_path: &Path, summary_path: Option<&Path>) -> Result<(), String> {
    let text = fs::read_to_string(trace_path).map_err(|e| format!("{e}"))?;
    let trace: Value = serde_json::from_str(&text).map_err(|e| format!("{e}"))?;
    validate_trace(&trace)?;

    let mut findings: Vec<(String, String, String)> = Vec::new();
    let mut seen: HashSet<(String, String, String)> = HashSet::new();
    let mut add = |tier: &str, kind: &str, detail: String| {
        let item = (tier.to_string(), kind.to_string(), clean_cell(&detail, 180));
        if seen.insert(item.clone()) {
            findings.push(item);
        }
    };

    let net_events = trace["net"].as_array().unwrap();
    let cred_events = trace["cred_read"].as_array().unwrap();
    let fs_writes = trace["fs_write"].as_array().unwrap();
    let exec_events = trace["exec"].as_array().unwrap();
    let blocked_events = trace["blocked"].as_array().unwrap();

    for n in net_events {
        let syscall = n
            .get("syscall")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("connect");
        let target = n
            .get("target")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .or_else(|| {
                n.get("family")
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
            })
            .unwrap_or("unknown");
        let status = if n.get("blocked").and_then(Value::as_bool) == Some(true) {
            "blocked by kernel sandbox"
        } else {
            "attempted"
        };
        add(
            "critical",
            "sandbox-net",
            format!("compile-time code attempted outbound network ({syscall} {target}; {status})"),
        );
    }

    for c in cred_events {
        let kind = c
            .get("kind")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("file");
        let name = c
            .get("name")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("unknown");
        let via = c
            .get("via")
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("canary");
        let label = if kind == "env" {
            format!("canary credential env `{name}`")
        } else {
            format!("canary credential file `{name}`")
        };
        add(
            "critical",
            "sandbox-cred-read",
            format!("compile-time code accessed {label} (detected via {via})"),
        );
    }

    let mut outside_writes = Vec::new();
    for w in fs_writes {
        if w.get("outside_workdir").and_then(Value::as_bool) == Some(true)
            || w.get("blocked").and_then(Value::as_bool) == Some(true)
        {
            let p = w
                .get("path")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("<unknown>");
            if is_benign_cargo_cache_write(p) {
                continue;
            }
            outside_writes.push(p.to_string());
            let sc = w
                .get("syscall")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or("openat");
            add(
                "critical",
                "sandbox-fs-escape",
                format!("compile-time code attempted filesystem write outside build sandbox ({sc} `{p}`; blocked by Landlock)"),
            );
        }
    }

    let mut unexpected_execs = Vec::new();
    let has_net_or_cred = !net_events.is_empty() || !cred_events.is_empty();
    for e in exec_events {
        let exe_path = e.get("path").and_then(Value::as_str).unwrap_or("");
        let argv: Vec<String> = e
            .get("argv")
            .and_then(Value::as_array)
            .map(|arr| {
                arr.iter()
                    .map(|a| {
                        a.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| a.to_string())
                    })
                    .collect()
            })
            .unwrap_or_default();
        if is_benign_toolchain_exec(exe_path) {
            continue;
        }
        let base = basename_lower(exe_path);
        let cmd_str = if argv.is_empty() {
            exe_path.to_string()
        } else {
            argv.join(" ")
        };
        unexpected_execs.push(json!({"path": exe_path, "argv": argv}));
        let tier = if CRITICAL_EXEC_BINS.contains(&base.as_str()) || has_net_or_cred {
            "critical"
        } else {
            "high"
        };
        add(
            tier,
            "sandbox-exec",
            format!(
                "compile-time code spawned unexpected process `{}`",
                clean_cell(&cmd_str, 120)
            ),
        );
    }

    if trace.get("timed_out").and_then(Value::as_bool) == Some(true) {
        let dur = trace
            .get("duration_ms")
            .and_then(Value::as_i64)
            .unwrap_or(0);
        add(
            "high",
            "sandbox-timeout",
            format!("sandboxed build timed out after {dur} ms and was terminated"),
        );
    }

    let mut tsv_out = String::new();
    for (tier, kind, detail) in &findings {
        tsv_out.push_str(&format!("{tier}\t{kind}\t{detail}\n"));
    }
    write_file_lf(tsv_path, &tsv_out).map_err(|e| format!("{e}"))?;

    if let Some(sp) = summary_path {
        let summary = json!({
            "schema": SCHEMA_VERSION,
            "enforced": true,
            "sandbox": trace["sandbox"],
            "exit_code": trace.get("exit_code").cloned().unwrap_or(Value::Null),
            "signal": trace.get("signal").cloned().unwrap_or(Value::Null),
            "timed_out": trace.get("timed_out").and_then(Value::as_bool).unwrap_or(false),
            "duration_ms": trace.get("duration_ms").cloned().unwrap_or(Value::Null),
            "counts": {
                "exec_total": exec_events.len(),
                "exec_unexpected": unexpected_execs.len(),
                "net": net_events.len(),
                "cred_read": cred_events.len(),
                "fs_write_total": fs_writes.len(),
                "fs_write_outside": outside_writes.len(),
                "blocked": blocked_events.len(),
            },
            "unexpected_exec": unexpected_execs,
            "net": net_events,
            "cred_read": cred_events,
            "outside_writes": outside_writes,
            "blocked": blocked_events,
        });
        let mut s = serde_json::to_string_pretty(&summary).map_err(|e| e.to_string())?;
        s.push('\n');
        write_file_lf(sp, &s).map_err(|e| format!("{e}"))?;
    }
    Ok(())
}
