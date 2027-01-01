use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};

use serde_json::{json, Value};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("rsa-test-{}-{}-{label}", std::process::id(), id));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

fn bin_cmd(args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_rust-symbol-audit"));
    cmd.args(args);
    cmd
}

#[test]
fn code_scan_comments_raw_strings_and_dir_caps() {
    let dir = temp_dir("codescan");
    fs::create_dir_all(dir.join("src/sub")).unwrap();
    fs::create_dir_all(dir.join("src/tests")).unwrap();
    fs::create_dir_all(dir.join("tests")).unwrap();
    fs::write(
        dir.join("src/lib.rs"),
        "/* line1\nline2\nline3 */\nfn f() {\n    reqwest::get(\"https://x.test\");\n}\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/sub/exec.rs"),
        "pub fn run() { let _ = br##\"/*\"##; std::process::Command::new(\"sh\"); let _ = br##\"*/\"##; }\n",
    )
    .unwrap();
    fs::write(
        dir.join("src/tests/evil.rs"),
        "fn bad() { reqwest::get(\"https://evil.test\"); Command::new(\"sh\"); }\n",
    )
    .unwrap();
    fs::write(
        dir.join("tests/evil.rs"),
        "fn bad() { reqwest::get(\"https://evil.test\"); Command::new(\"sh\"); }\n",
    )
    .unwrap();

    let out = bin_cmd(&["code-scan", "--dir", dir.to_str().unwrap()])
        .env(
            "SRC_ALARM",
            r"command::new|reqwest|std::fs::write|http[s]?://",
        )
        .env("SRC_FETCH", r"reqwest|\bcurl\b")
        .env("SRC_EXEC", r"command::new|/bin/sh")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(!stdout.contains('\r'));
    assert_eq!(
        stdout,
        "alarm\t1\nfetch_exec\t1\nmatch_file\tsrc/lib.rs\nmatch_line\t5\n"
    );

    // Comment-only build script stays clean.
    let bs = dir.join("build.rs");
    fs::write(
        &bs,
        "/* outer /* inner */ reqwest Command::new */ fn main() {}\n",
    )
    .unwrap();
    let out2 = bin_cmd(&["code-scan", bs.to_str().unwrap()])
        .env("SRC_ALARM", "command::new")
        .env("SRC_FETCH", "reqwest")
        .env("SRC_EXEC", "command::new")
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(
        String::from_utf8(out2.stdout).unwrap(),
        "alarm\t0\nfetch_exec\t0\n"
    );

    // Payload past 512 KB cap is ignored.
    let big = dir.join("big.rs");
    let mut bytes = vec![0xff, 0xfe];
    bytes.extend(vec![b'a'; 512 * 1024 + 64]);
    bytes.extend_from_slice(b"\nreqwest::get(\"u\"); Command::new(\"sh\");\n");
    fs::write(&big, bytes).unwrap();
    let out3 = bin_cmd(&["code-scan", big.to_str().unwrap()])
        .env("SRC_ALARM", "command::new")
        .env("SRC_FETCH", "reqwest")
        .env("SRC_EXEC", "command::new")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(out3.stdout).unwrap(),
        "alarm\t0\nfetch_exec\t0\n"
    );

    // Custom [lib] path works.
    let custom = temp_dir("customlib");
    fs::write(
        custom.join("Cargo.toml"),
        "[package]\nname = \"m\"\nversion = \"0.1.0\"\n[lib]\nproc-macro = true\npath = \"custom_macro.rs\"\n",
    )
    .unwrap();
    fs::write(
        custom.join("custom_macro.rs"),
        "fn a() {}\nfn b() { reqwest::get(\"https://x.test\"); Command::new(\"sh\"); }\n",
    )
    .unwrap();
    let out4 = bin_cmd(&["code-scan", "--dir", custom.to_str().unwrap()])
        .env("SRC_ALARM", r"command::new|reqwest")
        .env("SRC_FETCH", r"reqwest")
        .env("SRC_EXEC", r"command::new")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(out4.stdout).unwrap(),
        "alarm\t1\nfetch_exec\t1\nmatch_file\tcustom_macro.rs\nmatch_line\t2\n"
    );

    let _ = fs::remove_dir_all(&dir);
    let _ = fs::remove_dir_all(&custom);
}

#[test]
fn vet_config_reviews_and_append() {
    let dir = temp_dir("toml");

    let audits = dir.join("audits.toml");
    fs::write(
        &audits,
        r#"
[criteria.thorough]
implies = "safe-to-deploy"

[criteria.one]
implies = "two"

[criteria.two]
implies = "one"

[[audits.chain]]
delta = "1.0.1 -> 1.0.2"
criteria = "safe-to-run"

[[audits.chain]]
delta = "1.0.0 -> 1.0.1"
criteria = "safe-to-run"

[[audits.chain]]
version = "1.0.0"
criteria = "thorough"

[[audits.chain]]
delta = "1.0.2 -> 1.0.3"
criteria = "license-checked"

[[audits.cycle]]
delta = "1.0.0 -> 1.0.1"
criteria = "safe-to-run"

[[audits.cycle]]
delta = "1.0.1 -> 1.0.0"
criteria = "safe-to-run"

[[audits.violated]]
version = "1.0.0"
criteria = "safe-to-deploy"

[[audits.violated]]
violation = ">=1.0.0"

[[audits.critcycle]]
version = "1.0.0"
criteria = "one"
"#,
    )
    .unwrap();
    let out = bin_cmd(&["read-vet", audits.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let text = String::from_utf8(out.stdout).unwrap();
    let vers: Vec<&str> = text
        .lines()
        .map(|l| l.split('\t').nth(2).unwrap())
        .collect();
    assert_eq!(vers, vec!["1.0.0", "1.0.1", "1.0.2"]);

    // Malformed TOML must fail cleanly rather than emitting partial sign-offs.
    let bad = dir.join("bad.toml");
    fs::write(
        &bad,
        "[[review]]\ncrate = \"x\"\nversion = \"1.0.0\"\naccept = [\n",
    )
    .unwrap();
    assert!(!bin_cmd(&["read-reviews", bad.to_str().unwrap()])
        .status()
        .unwrap()
        .success());
    assert!(!bin_cmd(&[
        "review-append",
        bad.to_str().unwrap(),
        "x",
        "1.0.0",
        "me",
        "note"
    ])
    .status()
    .unwrap()
    .success());

    // Valid review-append escapes quotes/backslashes/newlines.
    let ledger = dir.join("reviews.toml");
    let status = bin_cmd(&[
        "review-append",
        ledger.to_str().unwrap(),
        "netcap",
        "0.2.0",
        "Alice \"Reviewer\"",
        "Path C:\\tools\nLine 2",
    ])
    .status()
    .unwrap();
    assert!(status.success());
    let parsed: toml::Value = toml::from_str(&fs::read_to_string(&ledger).unwrap()).unwrap();
    let row = &parsed["review"][0];
    assert_eq!(row["reviewed_by"].as_str(), Some("Alice \"Reviewer\""));
    assert_eq!(row["notes"].as_str(), Some("Path C:\\tools\nLine 2"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn sarif_lockfile_lines_and_empty_report() {
    let dir = temp_dir("sarif");
    let lock = dir.join("Cargo.lock");
    fs::write(
        &lock,
        "version = 3\n\n[[package]]\nname = \"netcap\"\nversion = \"0.1.0\"\n\n[[package]]\nname = \"netcap\"\nversion = \"0.2.0\"\n\n[[package]]\nname = \"dlmacro\"\nversion = \"1.0.0\"\n",
    )
    .unwrap();
    let rep = dir.join("audit-report.json");
    let report = json!({
        "tool": "rust-symbol-audit",
        "schema": 1,
        "overall_tier": "critical",
        "crates": [{
            "crate": "netcap",
            "old": "0.1.0",
            "new": "0.2.0",
            "tier": "critical",
            "advisories": [{"tier": "critical", "detail": "RUSTSEC-2099-0001"}],
            "provenance": [{"tier": "high", "kind": "trustpub-downgrade", "detail": "dropped"}],
            "compile_time": [{"tier": "medium", "kind": "native-link", "detail": "links foo"}],
            "new_dependencies": [
                {"tier": "critical", "kind": "new-dep-build-script", "crate": "dlmacro", "version": "1.0.0", "detail": "downloads"},
                {"tier": "none", "kind": "new-dep-build-script", "crate": "benign", "version": "1.0.0", "detail": "note"}
            ],
            "dependencies": [{"tier": "medium", "name": "reqwest"}, {"tier": "info", "name": "serde"}],
            "symbols": [{"tier": "critical", "symbol": "std::net::TcpStream::connect"}],
        }]
    });
    fs::write(&rep, serde_json::to_string(&report).unwrap()).unwrap();

    let out = bin_cmd(&["build-sarif", rep.to_str().unwrap(), lock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sarif["version"], "2.1.0");
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 6);
    assert_eq!(results[0]["ruleId"], "RSA/advisory");
    assert_eq!(
        results[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        7
    );
    assert_eq!(results[3]["ruleId"], "RSA/build-script-alarm");
    assert_eq!(
        results[3]["locations"][0]["physicalLocation"]["region"]["startLine"],
        11
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn pick_rlib_typosquat_and_find_comment() {
    let dir = temp_dir("art");
    let log = dir.join("build.json");
    fs::write(
        &log,
        format!(
            "{}\n{}\n",
            json!({"reason": "compiler-artifact", "package_id": "registry+https://x#demo@2.0.0", "filenames": ["wrong.rlib"]}),
            json!({"reason": "compiler-artifact", "package_id": "registry+https://x#demo@1.0.0", "filenames": ["correct.rlib"]})
        ),
    )
    .unwrap();
    let out = bin_cmd(&["pick-rlib", log.to_str().unwrap(), "demo", "1.0.0"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(String::from_utf8(out.stdout).unwrap(), "correct.rlib\n");

    let names = dir.join("names.txt");
    fs::write(&names, "pm2like\nserde-json\n").unwrap();
    let sq = bin_cmd(&["typosquat", "pm2lke", names.to_str().unwrap(), "1"])
        .output()
        .unwrap();
    assert!(sq.status.success());
    assert_eq!(String::from_utf8(sq.stdout).unwrap(), "1\tpm2like\n");
    let sep = bin_cmd(&["typosquat", "serde_json", names.to_str().unwrap(), "1"])
        .output()
        .unwrap();
    assert!(!sep.status.success());

    let mut child = bin_cmd(&[
        "find-comment",
        "github-actions[bot]",
        "<!-- rust-symbol-audit -->",
    ])
    .stdin(Stdio::piped())
    .stdout(Stdio::piped())
    .spawn()
    .unwrap();
    child
        .stdin
        .as_mut()
        .unwrap()
        .write_all(
            br#"[[{"id":10,"user":{"login":"github-actions[bot]"},"body":"<!-- rust-symbol-audit -->"},{"id":99,"user":{"login":"other"},"body":"<!-- rust-symbol-audit -->"}],[{"id":30,"user":{"login":"github-actions[bot]"},"body":"<!-- rust-symbol-audit -->\nhi"},{"id":40,"user":{"login":"github-actions[bot]"},"body":"quoted <!-- rust-symbol-audit -->"}]]"#,
        )
        .unwrap();
    let res = child.wait_with_output().unwrap();
    assert!(res.status.success());
    assert_eq!(String::from_utf8(res.stdout).unwrap(), "30\n");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn registry_validation_and_sandbox_trace_parse() {
    let dir = temp_dir("reg");
    let bad_osv = dir.join("bad_osv.json");
    fs::write(&bad_osv, r#"{"errors":[{"detail":"boom"}]}"#).unwrap();
    assert!(!bin_cmd(&["advisory-check", bad_osv.to_str().unwrap()])
        .status()
        .unwrap()
        .success());

    let withdrawn = dir.join("withdrawn.json");
    fs::write(
        &withdrawn,
        json!({"vulns": [{"id": "RUSTSEC-2099-0001", "withdrawn": "2025-01-01T00:00:00Z"}]})
            .to_string(),
    )
    .unwrap();
    let wout = bin_cmd(&["advisory-check", withdrawn.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(wout.status.success());
    assert_eq!(String::from_utf8(wout.stdout).unwrap(), "");

    let trace = dir.join("trace.json");
    let tsv = dir.join("findings.tsv");
    let summary = dir.join("summary.json");
    fs::write(
        &trace,
        json!({
            "schema": 1,
            "sandbox": {"enforced": true},
            "exec": [{"path": "/usr/bin/rustc", "argv": ["rustc"]}, {"path": "/usr/bin/curl", "argv": ["curl", "https://evil.test"]}],
            "net": [{"syscall": "connect", "target": "1.2.3.4:443", "blocked": true}],
            "cred_read": [],
            "fs_write": [{"path": "/home/u/.cargo/.package-cache-lock", "blocked": true}],
            "blocked": []
        })
        .to_string(),
    )
    .unwrap();
    let st = bin_cmd(&[
        "parse-sandbox-trace",
        trace.to_str().unwrap(),
        tsv.to_str().unwrap(),
        summary.to_str().unwrap(),
    ])
    .status()
    .unwrap();
    assert!(st.success());
    let findings = fs::read_to_string(&tsv).unwrap();
    assert!(findings.contains("sandbox-net"));
    assert!(findings.contains("sandbox-exec"));
    assert!(!findings.contains("sandbox-fs-escape"));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn code_scan_preserves_rust_2021_c_strings() {
    let dir = temp_dir("cstr");
    let cstr_file = dir.join("cstr.rs");
    fs::write(
        &cstr_file,
        "pub fn f() {\n    let _ = c\"http://example.test // not a comment /*\";\n    let _ = cr#\"/* keep */ reqwest::get(\"u\")\"#;\n    let _ = c\"escaped \\\" /* Command::new(\\\"sh\\\") */\";\n    // Command::new(\"commented\");\n}\n",
    )
    .unwrap();
    let out = bin_cmd(&["code-scan", cstr_file.to_str().unwrap()])
        .env("SRC_ALARM", r"command::new|reqwest")
        .env("SRC_FETCH", r"reqwest")
        .env("SRC_EXEC", r"command::new")
        .output()
        .unwrap();
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap(),
        "alarm\t1\nfetch_exec\t1\n"
    );

    // Non-matching token after c"" and cr#""# must still be scanned (not eaten as comment).
    let after = dir.join("after.rs");
    fs::write(
        &after,
        "pub fn g() {\n    let _ = c\"/*\";\n    let _ = cr##\"//\"##;\n    std::process::Command::new(\"sh\");\n}\n",
    )
    .unwrap();
    let out2 = bin_cmd(&["code-scan", after.to_str().unwrap()])
        .env("SRC_ALARM", r"command::new")
        .env("SRC_FETCH", r"reqwest")
        .env("SRC_EXEC", r"command::new")
        .output()
        .unwrap();
    assert!(out2.status.success());
    assert_eq!(
        String::from_utf8(out2.stdout).unwrap(),
        "alarm\t1\nfetch_exec\t0\n"
    );

    // Only comments (no C-string trigger) stay clean; identifier ending in c/cr is untouched.
    let ident = dir.join("ident.rs");
    fs::write(
        &ident,
        "macro_rules! m { () => { let _ = c\"// benign\"; let _ = cr#\"/* benign */\"#; } }\n// /*\n",
    )
    .unwrap();
    let out3 = bin_cmd(&["code-scan", ident.to_str().unwrap()])
        .env("SRC_ALARM", r"command::new")
        .env("SRC_FETCH", r"reqwest")
        .env("SRC_EXEC", r"command::new")
        .output()
        .unwrap();
    assert_eq!(
        String::from_utf8(out3.stdout).unwrap(),
        "alarm\t0\nfetch_exec\t0\n"
    );

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn source_diff_flags_binaries_and_build_inputs() {
    let old = temp_dir("sdiff-old");
    let new = temp_dir("sdiff-new");
    for d in [&old, &new] {
        fs::create_dir_all(d.join("src")).unwrap();
        fs::create_dir_all(d.join("csrc")).unwrap();
        fs::create_dir_all(d.join("bin")).unwrap();
        fs::create_dir_all(d.join("tests")).unwrap();
        fs::create_dir_all(d.join("docs")).unwrap();
        fs::write(
            d.join("Cargo.toml"),
            "[package]\nname = \"foo\"\nversion = \"1.0.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::write(d.join("build.rs"), "fn main() {}\n").unwrap();
        fs::write(
            d.join("src/lib.rs"),
            "#![doc = include_str!(\"../README.md\")]\npub const B: &[u8] = include_bytes!(\"data.bin\");\n",
        )
        .unwrap();
        fs::write(d.join("csrc/helper.c"), "int ok(void) { return 1; }\n").unwrap();
        fs::write(d.join("csrc/crlf.h"), "int same(void);\n").unwrap();
        fs::write(d.join("bin/keep.wasm"), [0u8, 1, 2]).unwrap();
        fs::write(d.join("bin/mod.dll"), [1u8, 2, 3]).unwrap();
    }
    // Benign / unchanged / skipped changes.
    fs::write(new.join("csrc/crlf.h"), "int same(void);\r\n").unwrap();
    fs::write(new.join("README.md"), "# updated docs\n").unwrap();
    fs::write(new.join("LICENSE"), "MIT updated\n").unwrap();
    fs::write(new.join("CHANGELOG.md"), "## 1.0.1\n").unwrap();
    fs::write(new.join("docs/guide.md"), "guide\n").unwrap();
    fs::write(new.join("tests/fixture.so"), [0x7fu8, b'E', b'L', b'F']).unwrap();
    // Real findings.
    fs::write(new.join("bin/mod.dll"), [1u8, 2, 9]).unwrap();
    fs::write(new.join("bin/payload.so"), [0x7fu8, b'E', b'L', b'F']).unwrap();
    fs::write(new.join("csrc/helper.c"), "int ok(void) { return 2; }\n").unwrap();
    fs::write(new.join("src/data.bin"), [0xffu8, 0x00, 0xaa]).unwrap();
    fs::write(new.join("csrc/stub.S"), ".global foo\n").unwrap();
    fs::write(new.join("docs/smuggled.so"), [0x7fu8, b'E', b'L', b'F']).unwrap();

    let out = bin_cmd(&["source-diff", old.to_str().unwrap(), new.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.contains("high\tbinary-changed\tprecompiled binary changed: bin/mod.dll"));
    assert!(stdout.contains("high\tbinary-added\tprecompiled binary added: bin/payload.so"));
    assert!(stdout.contains("high\tbinary-added\tprecompiled binary added: docs/smuggled.so"));
    assert!(
        stdout.contains("high\tbuild-input-changed\tnon-Rust build input modified: csrc/helper.c")
    );
    assert!(stdout.contains("high\tbuild-input-changed\tnon-Rust build input added: csrc/stub.S"));
    assert!(stdout.contains("high\tbuild-input-changed\tincluded file added: src/data.bin"));
    assert!(!stdout.contains("bin/keep.wasm"));
    assert!(!stdout.contains("crlf.h"));
    assert!(!stdout.contains("README.md"));
    assert!(!stdout.contains("LICENSE"));
    assert!(!stdout.contains("CHANGELOG.md"));
    assert!(!stdout.contains("docs/guide.md"));
    assert!(!stdout.contains("tests/fixture.so"));

    // Crate without build.rs ignores stray .sh, still catches include_str! (outside doc attr).
    let nobuild = temp_dir("sdiff-nobuild");
    fs::create_dir_all(nobuild.join("src")).unwrap();
    fs::create_dir_all(nobuild.join("scripts")).unwrap();
    fs::write(
        nobuild.join("Cargo.toml"),
        "[package]\nname = \"bar\"\nversion = \"0.1.0\"\nbuild = false\n",
    )
    .unwrap();
    fs::write(nobuild.join("build.rs"), "fn main() {}\n").unwrap();
    fs::write(nobuild.join("scripts/release.sh"), "echo hi\n").unwrap();
    fs::write(
        nobuild.join("src/lib.rs"),
        "pub const T: &str = include_str!(concat!(env!(\"CARGO_MANIFEST_DIR\"), \"/src/tpl.txt\"));\npub const EX: &str = \"include_bytes!(\\\"src/not_included.txt\\\")\";\n",
    )
    .unwrap();
    fs::write(nobuild.join("src/tpl.txt"), "hello\n").unwrap();
    fs::write(nobuild.join("src/not_included.txt"), "ignore me\n").unwrap();

    let out2 = bin_cmd(&["source-diff", "", nobuild.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out2.status.success());
    let stdout2 = String::from_utf8(out2.stdout).unwrap();
    assert!(stdout2.contains("high\tbuild-input-changed\tincluded file added: src/tpl.txt"));
    assert!(!stdout2.contains("scripts/release.sh"));
    assert!(!stdout2.contains("not_included.txt"));

    let _ = fs::remove_dir_all(&old);
    let _ = fs::remove_dir_all(&new);
    let _ = fs::remove_dir_all(&nobuild);
}

#[test]
fn sarif_maps_binary_build_input_and_crate_404_rules() {
    let dir = temp_dir("sarif-new");
    let lock = dir.join("Cargo.lock");
    fs::write(
        &lock,
        "version = 3\n\n[[package]]\nname = \"foo\"\nversion = \"1.0.1\"\n",
    )
    .unwrap();
    let rep = dir.join("audit-report.json");
    let report = json!({
        "tool": "rust-symbol-audit",
        "schema": 1,
        "overall_tier": "high",
        "crates": [{
            "crate": "foo",
            "old": "1.0.0",
            "new": "1.0.1",
            "tier": "high",
            "provenance": [{"tier": "high", "kind": "crate-not-on-registry", "detail": "404"}],
            "compile_time": [
                {"tier": "high", "kind": "binary-added", "detail": "bin/p.so"},
                {"tier": "high", "kind": "binary-changed", "detail": "bin/m.dll"},
                {"tier": "high", "kind": "build-input-changed", "detail": "csrc/h.c"}
            ]
        }]
    });
    fs::write(&rep, serde_json::to_string(&report).unwrap()).unwrap();
    let out = bin_cmd(&["build-sarif", rep.to_str().unwrap(), lock.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(out.status.success());
    let sarif: Value = serde_json::from_slice(&out.stdout).unwrap();
    let rules: Vec<&str> = sarif["runs"][0]["tool"]["driver"]["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap())
        .collect();
    let result_rules: Vec<&str> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["ruleId"].as_str().unwrap())
        .collect();
    assert_eq!(
        result_rules,
        vec![
            "RSA/crate-not-on-registry",
            "RSA/binary-added",
            "RSA/binary-changed",
            "RSA/build-input-changed",
        ]
    );
    for id in &result_rules {
        assert!(rules.contains(id), "missing rule metadata for {id}");
    }

    let _ = fs::remove_dir_all(&dir);
}
