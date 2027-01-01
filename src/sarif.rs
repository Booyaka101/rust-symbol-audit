use std::collections::HashMap;
use std::fs;
use std::path::Path;

use regex::Regex;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const SARIF_SCHEMA: &str = "https://json.schemastore.org/sarif-2.1.0.json";
const INFO_URI: &str = "https://github.com/Booyaka101/rust-symbol-audit";
pub const TOOL_VERSION: &str = "3.11.0";

const RULE_SPECS: &[(&str, &str, &str, &str, &str, &str)] = &[
    ("RSA/advisory", "KnownSecurityAdvisory", "Crate version has a known RustSec / OSV security advisory.", "The audited crate version matches a published vulnerability in the RustSec / OSV database.", "error", "9.0"),
    ("RSA/trustpub-downgrade", "TrustedPublishingDowngrade", "Crate dropped from crates.io OIDC Trusted Publishing to a manual API token.", "The previous version was published via crates.io OIDC Trusted Publishing, but the new version was published without Trusted Publishing metadata.", "error", "8.0"),
    ("RSA/trustpub-repo-changed", "TrustedPublishingRepositoryChanged", "Crate OIDC Trusted Publishing source repository changed.", "Both versions used crates.io OIDC Trusted Publishing, but the publishing provider or repository changed between versions.", "error", "8.0"),
    ("RSA/publisher-change", "PublisherAccountChanged", "Crate version was published by a different crates.io account.", "The crates.io publisher account differs from the previous version's publisher account.", "error", "7.5"),
    ("RSA/no-source-repo", "MissingSourceRepository", "Crate declares no source repository on crates.io.", "The crate has no declared repository URL on crates.io, preventing verification against a git source tree.", "error", "7.0"),
    ("RSA/yanked", "YankedVersion", "Crate version is yanked on crates.io.", "The new crate version has been yanked by its maintainer or the crates.io registry.", "error", "7.5"),
    ("RSA/version-not-on-registry", "VersionRemovedFromRegistry", "Crate version is not listed on crates.io.", "The audited version is absent from crates.io metadata, which is how crates.io responds to a malicious publish.", "error", "8.5"),
    ("RSA/crate-not-on-registry", "CrateRemovedFromRegistry", "Crate is not listed on crates.io (HTTP 404).", "The crates.io API returned HTTP 404 for the audited crate, indicating it was removed or never existed on the public registry.", "error", "8.5"),
    ("RSA/fresh-version", "FreshlyPublishedVersion", "Crate version was published within the fresh-version review window.", "The new crate version was published too recently to have passed the early detection window for compromised releases.", "error", "7.0"),
    ("RSA/provenance", "ProvenanceRisk", "Supply-chain provenance warning for crate version.", "A supply-chain provenance anomaly was detected in crates.io metadata.", "error", "7.5"),
    ("RSA/build-script-alarm", "BuildScriptAlarm", "Build script references risky compile-time APIs or remote fetch and execution.", "A newly added, changed, or transitive build script references process execution, networking, or remote payload download APIs at compile time.", "error", "9.0"),
    ("RSA/build-script", "BuildScriptChange", "Crate added or modified a build script.", "A build script executes arbitrary Rust code on the build host at compile time.", "error", "7.5"),
    ("RSA/binary-added", "PrecompiledBinaryAdded", "Crate added a precompiled binary artifact.", "The audited crate version added a precompiled binary (.so, .dll, .exe, .dylib, .wasm, .a, .lib, .o) that cannot be verified from Rust source alone.", "error", "7.5"),
    ("RSA/binary-changed", "PrecompiledBinaryChanged", "Crate modified a precompiled binary artifact.", "The audited crate version modified a precompiled binary (.so, .dll, .exe, .dylib, .wasm, .a, .lib, .o) compared to the previous version.", "error", "7.5"),
    ("RSA/build-input-changed", "BuildInputChanged", "Crate added or modified a non-Rust build or include input.", "The audited crate version added or modified a non-Rust build input (.c, .cc, .cpp, .h, .hpp, .s, .S, .sh, .ps1, .py, .bat, .cmd) or a file referenced by include_bytes!/include_str!/include!.", "error", "7.5"),
    ("RSA/proc-macro-fetch-exec", "ProcMacroFetchExec", "Proc-macro source references remote fetch and process execution.", "A proc-macro crate executes inside rustc at compile time and its source references both network fetch and command execution.", "error", "9.0"),
    ("RSA/proc-macro-alarm", "ProcMacroAlarm", "Proc-macro source references process, network, or filesystem APIs.", "A proc-macro crate executes inside rustc at compile time and its source references process, networking, or filesystem write APIs.", "error", "9.0"),
    ("RSA/proc-macro", "ProcMacroSurface", "Crate is a proc-macro executing code inside the compiler.", "The crate declares proc-macro = true and runs arbitrary Rust code inside rustc during compilation.", "error", "7.5"),
    ("RSA/native-link", "NativeLibraryLink", "Crate links a native library into the build.", "The crate declares links = ... in Cargo.toml, pulling non-Rust native code into the build.", "warning", "5.0"),
    ("RSA/compile-time", "CompileTimeSurface", "Crate introduced a compile-time execution surface.", "The crate introduced or modified compile-time execution capabilities.", "error", "7.5"),
    ("RSA/typosquat", "TyposquatCandidate", "Newly pulled dependency resembles an existing crate name.", "A newly pulled young or low-download dependency has a name within one edit of a crate already in the dependency tree.", "error", "8.0"),
    ("RSA/new-dependency", "NewDependencyRisk", "Newly pulled transitive dependency carries compile-time or provenance risk.", "Source inspection of a newly pulled transitive dependency raised a risk finding.", "warning", "5.0"),
    ("RSA/capability-dependency", "CapabilityBearingDependency", "Crate pulled in a new capability-bearing dependency.", "The dependency bump newly added a known networking, crypto, IPC, or system-interface crate to the resolved graph.", "warning", "5.0"),
    ("RSA/symbol-capability", "AddedSensitiveSymbol", "Crate version newly references a sensitive Rust symbol.", "Comparing v0-demangled .rlib symbols revealed a newly referenced process, network, filesystem, or secret-handling API.", "error", "7.5"),
    ("RSA/sandbox-net", "SandboxNetworkAttempt", "Compile-time build code attempted outbound network access inside the kernel sandbox.", "During sandboxed compilation (Landlock + seccomp-bpf + netns), build.rs or a proc-macro attempted a blocked outbound network syscall.", "error", "9.5"),
    ("RSA/sandbox-cred-read", "SandboxCredentialRead", "Compile-time build code accessed canary credential files or environment tokens.", "During sandboxed compilation, build.rs or a proc-macro read a synthetic canary credential file or leaked a canary secret token.", "error", "9.5"),
    ("RSA/sandbox-fs-escape", "SandboxFilesystemEscape", "Compile-time build code attempted to write outside the allowed build sandbox.", "During sandboxed compilation, build.rs or a proc-macro attempted a filesystem write outside allowed workdir/target paths, blocked by Landlock.", "error", "9.0"),
    ("RSA/sandbox-exec", "SandboxUnexpectedExec", "Compile-time build code spawned an unexpected subprocess inside the kernel sandbox.", "During sandboxed compilation, build.rs or a proc-macro spawned a process outside the standard Rust/C build toolchain.", "error", "8.5"),
];

fn rule_index(rule_id: &str) -> Option<usize> {
    RULE_SPECS.iter().position(|s| s.0 == rule_id)
}

fn tier_to_level(tier: &str) -> Option<&'static str> {
    match tier {
        "critical" | "high" => Some("error"),
        "medium" => Some("warning"),
        _ => None,
    }
}

fn tier_to_severity(tier: &str) -> &'static str {
    match tier {
        "critical" => "9.0",
        "high" => "7.5",
        _ => "5.0",
    }
}

fn rule_for_provenance(kind: &str) -> &'static str {
    match kind {
        "trustpub-downgrade" => "RSA/trustpub-downgrade",
        "trustpub-repo-changed" => "RSA/trustpub-repo-changed",
        "publisher-change" => "RSA/publisher-change",
        "no-source-repo" => "RSA/no-source-repo",
        "yanked" => "RSA/yanked",
        "version-not-on-registry" => "RSA/version-not-on-registry",
        "crate-not-on-registry" => "RSA/crate-not-on-registry",
        "fresh-version" => "RSA/fresh-version",
        _ => "RSA/provenance",
    }
}

fn rule_for_compile_time(kind: &str, tier: &str) -> &'static str {
    match kind {
        "build-script" if tier == "critical" => "RSA/build-script-alarm",
        "build-script" => "RSA/build-script",
        "binary-added" => "RSA/binary-added",
        "binary-changed" => "RSA/binary-changed",
        "build-input-changed" => "RSA/build-input-changed",
        "proc-macro-fetch-exec" => "RSA/proc-macro-fetch-exec",
        "proc-macro-alarm" => "RSA/proc-macro-alarm",
        "proc-macro" => "RSA/proc-macro",
        "native-link" => "RSA/native-link",
        _ => "RSA/compile-time",
    }
}

fn rule_for_newdep(kind: &str) -> &'static str {
    match kind {
        "proc-macro-fetch-exec" => "RSA/proc-macro-fetch-exec",
        "new-dep-build-script" => "RSA/build-script-alarm",
        "new-dep-typosquat" => "RSA/typosquat",
        "new-dep-no-source-repo" => "RSA/no-source-repo",
        "new-dep-proc-macro" => "RSA/proc-macro",
        "new-dep-native-link" => "RSA/native-link",
        _ => "RSA/new-dependency",
    }
}

fn rule_for_sandbox(kind: &str) -> &'static str {
    match kind {
        "sandbox-net" => "RSA/sandbox-net",
        "sandbox-cred-read" => "RSA/sandbox-cred-read",
        "sandbox-fs-escape" => "RSA/sandbox-fs-escape",
        "sandbox-exec" => "RSA/sandbox-exec",
        _ => "RSA/compile-time",
    }
}

pub fn parse_lockfile_lines(lock_path: Option<&Path>) -> HashMap<(String, String), (usize, usize)> {
    let mut locations = HashMap::new();
    let Some(path) = lock_path else {
        return locations;
    };
    if !path.is_file() {
        return locations;
    }
    let Ok(bytes) = fs::read(path) else {
        return locations;
    };
    let text = String::from_utf8_lossy(&bytes);
    let name_rx = Regex::new(r#"^name\s*=\s*"([^"]+)""#).unwrap();
    let ver_rx = Regex::new(r#"^version\s*=\s*"([^"]+)""#).unwrap();

    let mut in_pkg = false;
    let mut pkg_start = 1usize;
    let mut name: Option<String> = None;
    let mut version: Option<String> = None;
    let mut ver_line: Option<usize> = None;

    let flush = |locations: &mut HashMap<(String, String), (usize, usize)>,
                 in_pkg: bool,
                 pkg_start: usize,
                 name: &Option<String>,
                 version: &Option<String>,
                 ver_line: Option<usize>| {
        if in_pkg {
            if let (Some(n), Some(v)) = (name, version) {
                locations.entry((n.clone(), v.clone())).or_insert_with(|| {
                    let end = ver_line.filter(|&l| l >= pkg_start).unwrap_or(pkg_start);
                    (pkg_start, end)
                });
            }
        }
    };

    for (idx, raw) in text.split('\n').enumerate() {
        let lineno = idx + 1;
        let line = raw.trim();
        if line == "[[package]]" {
            flush(&mut locations, in_pkg, pkg_start, &name, &version, ver_line);
            in_pkg = true;
            pkg_start = lineno;
            name = None;
            version = None;
            ver_line = None;
        } else if line.starts_with('[') {
            flush(&mut locations, in_pkg, pkg_start, &name, &version, ver_line);
            in_pkg = false;
            name = None;
            version = None;
            ver_line = None;
        } else if in_pkg {
            if name.is_none() {
                if let Some(c) = name_rx.captures(line) {
                    name = Some(c[1].to_string());
                    continue;
                }
            }
            if version.is_none() {
                if let Some(c) = ver_rx.captures(line) {
                    version = Some(c[1].to_string());
                    ver_line = Some(lineno);
                }
            }
        }
    }
    flush(&mut locations, in_pkg, pkg_start, &name, &version, ver_line);
    locations
}

pub fn normalize_uri(lock_path: Option<&str>, explicit_uri: Option<&str>) -> String {
    let strip_dot_slash = |s: &str| {
        let mut uri = s.replace('\\', "/");
        while let Some(rest) = uri.strip_prefix("./") {
            uri = rest.to_string();
        }
        if uri.is_empty() {
            "Cargo.lock".to_string()
        } else {
            uri
        }
    };
    if let Some(exp) = explicit_uri.filter(|s| !s.is_empty()) {
        return strip_dot_slash(exp);
    }
    let Some(lp) = lock_path.filter(|s| !s.is_empty()) else {
        return "Cargo.lock".to_string();
    };
    let is_win_abs = lp.len() >= 3
        && lp.as_bytes()[0].is_ascii_alphabetic()
        && lp.as_bytes()[1] == b':'
        && (lp.as_bytes()[2] == b'\\' || lp.as_bytes()[2] == b'/');
    if Path::new(lp).is_absolute() || is_win_abs {
        return lp
            .rsplit(['/', '\\'])
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("Cargo.lock")
            .to_string();
    }
    strip_dot_slash(lp)
}

fn make_result(
    rule_id: &str,
    tier: &str,
    message: String,
    uri: &str,
    start_line: usize,
    end_line: usize,
    fp_seed: String,
) -> Option<Value> {
    let level = tier_to_level(tier)?;
    let mut region = json!({"startLine": start_line});
    if end_line > start_line {
        region["endLine"] = json!(end_line);
    }
    let mut hasher = Sha256::new();
    hasher.update(fp_seed.as_bytes());
    let digest: String = format!("{:x}", hasher.finalize())
        .chars()
        .take(32)
        .collect();

    let mut res = json!({
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [{
            "physicalLocation": {
                "artifactLocation": {"uri": uri},
                "region": region,
            }
        }],
        "partialFingerprints": {
            "primaryLocationLineHash": digest,
        },
        "properties": {
            "tier": tier,
            "security-severity": tier_to_severity(tier),
        },
    });
    if let Some(idx) = rule_index(rule_id) {
        res["ruleIndex"] = json!(idx);
    }
    Some(res)
}

fn build_rules() -> Vec<Value> {
    RULE_SPECS
        .iter()
        .map(|&(id, name, short_desc, full_desc, level, severity)| {
            json!({
                "id": id,
                "name": name,
                "shortDescription": {"text": short_desc},
                "fullDescription": {"text": full_desc},
                "helpUri": INFO_URI,
                "defaultConfiguration": {"level": level},
                "properties": {
                    "tags": ["security", "supply-chain"],
                    "security-severity": severity,
                },
            })
        })
        .collect()
}

pub fn run(args: &[String]) -> Result<String, String> {
    let mut positional = Vec::new();
    let mut lockfile_uri: Option<String> = None;
    let mut tool_version = TOOL_VERSION.to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--lockfile-uri" => {
                i += 1;
                lockfile_uri = Some(
                    args.get(i)
                        .ok_or_else(|| "--lockfile-uri requires a value".to_string())?
                        .clone(),
                );
            }
            "--tool-version" => {
                i += 1;
                tool_version = args
                    .get(i)
                    .ok_or_else(|| "--tool-version requires a value".to_string())?
                    .clone();
            }
            other => positional.push(other.to_string()),
        }
        i += 1;
    }

    let report_path = positional
        .first()
        .ok_or_else(|| "usage: build-sarif <audit-report.json> [Cargo.lock] [--lockfile-uri <uri>] [--tool-version <ver>]".to_string())?;
    let lock_arg = positional.get(1).map(String::as_str);

    let text = fs::read_to_string(report_path).map_err(|e| format!("read {report_path}: {e}"))?;
    let report: Value = serde_json::from_str(&text).map_err(|e| format!("invalid JSON: {e}"))?;
    let lock_locations = parse_lockfile_lines(lock_arg.map(Path::new));
    let uri = normalize_uri(lock_arg, lockfile_uri.as_deref());

    let mut results = Vec::new();
    if let Some(crates) = report.get("crates").and_then(Value::as_array) {
        for rec in crates {
            let crate_name = rec.get("crate").and_then(Value::as_str).unwrap_or("");
            let new_ver = rec.get("new").and_then(Value::as_str).unwrap_or("");
            let (base_start, base_end) = lock_locations
                .get(&(crate_name.to_string(), new_ver.to_string()))
                .copied()
                .unwrap_or((1, 1));

            let mut emit = |rule_id: &str,
                            tier: &str,
                            msg: String,
                            fp_extra: String,
                            start: usize,
                            end: usize| {
                let seed = format!("{rule_id}:{crate_name}:{new_ver}:{fp_extra}");
                if let Some(item) = make_result(rule_id, tier, msg, &uri, start, end, seed) {
                    results.push(item);
                }
            };

            for adv in rec
                .get("advisories")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = adv.get("tier").and_then(Value::as_str).unwrap_or("");
                let detail = adv.get("detail").and_then(Value::as_str).unwrap_or("");
                emit(
                    "RSA/advisory",
                    tier,
                    format!("{crate_name} {new_ver}: {detail}"),
                    detail.to_string(),
                    base_start,
                    base_end,
                );
            }
            for prov in rec
                .get("provenance")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = prov.get("tier").and_then(Value::as_str).unwrap_or("");
                let kind = prov.get("kind").and_then(Value::as_str).unwrap_or("");
                let detail = prov.get("detail").and_then(Value::as_str).unwrap_or("");
                emit(
                    rule_for_provenance(kind),
                    tier,
                    format!("{crate_name} {new_ver}: {detail}"),
                    format!("{kind}:{detail}"),
                    base_start,
                    base_end,
                );
            }
            for ct in rec
                .get("compile_time")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = ct.get("tier").and_then(Value::as_str).unwrap_or("");
                let kind = ct.get("kind").and_then(Value::as_str).unwrap_or("");
                let detail = ct.get("detail").and_then(Value::as_str).unwrap_or("");
                emit(
                    rule_for_compile_time(kind, tier),
                    tier,
                    format!("{crate_name} {new_ver}: [{kind}] {detail}"),
                    format!("{kind}:{detail}"),
                    base_start,
                    base_end,
                );
            }
            for sb in rec
                .get("sandbox_findings")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = sb.get("tier").and_then(Value::as_str).unwrap_or("");
                let kind = sb.get("kind").and_then(Value::as_str).unwrap_or("");
                let detail = sb.get("detail").and_then(Value::as_str).unwrap_or("");
                emit(
                    rule_for_sandbox(kind),
                    tier,
                    format!("{crate_name} {new_ver}: [{kind}] {detail}"),
                    format!("{kind}:{detail}"),
                    base_start,
                    base_end,
                );
            }
            for nd in rec
                .get("new_dependencies")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = nd.get("tier").and_then(Value::as_str).unwrap_or("");
                let kind = nd.get("kind").and_then(Value::as_str).unwrap_or("");
                let dep = nd.get("crate").and_then(Value::as_str).unwrap_or("");
                let depv = nd.get("version").and_then(Value::as_str).unwrap_or("");
                let detail = nd.get("detail").and_then(Value::as_str).unwrap_or("");
                let (ds, de) = lock_locations
                    .get(&(dep.to_string(), depv.to_string()))
                    .copied()
                    .unwrap_or((base_start, base_end));
                let prefix = if dep.is_empty() {
                    format!("{crate_name} {new_ver}")
                } else {
                    format!("{crate_name} {new_ver} -> {dep} {depv}")
                };
                emit(
                    rule_for_newdep(kind),
                    tier,
                    format!("{prefix}: {detail}"),
                    format!("{kind}:{dep}:{depv}:{detail}"),
                    ds,
                    de,
                );
            }
            for dep in rec
                .get("dependencies")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = dep.get("tier").and_then(Value::as_str).unwrap_or("");
                let dep_name = dep.get("name").and_then(Value::as_str).unwrap_or("");
                emit("RSA/capability-dependency", tier, format!("{crate_name} {new_ver}: pulled in capability-bearing dependency {dep_name}"), format!("dep:{dep_name}"), base_start, base_end);
            }
            for sym in rec
                .get("symbols")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                let tier = sym.get("tier").and_then(Value::as_str).unwrap_or("");
                let symbol = sym.get("symbol").and_then(Value::as_str).unwrap_or("");
                emit(
                    "RSA/symbol-capability",
                    tier,
                    format!("{crate_name} {new_ver}: newly added sensitive symbol {symbol}"),
                    format!("sym:{symbol}"),
                    base_start,
                    base_end,
                );
            }
        }
    }

    let sarif = json!({
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "rust-symbol-audit",
                    "version": tool_version,
                    "informationUri": INFO_URI,
                    "rules": build_rules(),
                }
            },
            "results": results,
        }],
    });
    let mut s = serde_json::to_string_pretty(&sarif).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}
