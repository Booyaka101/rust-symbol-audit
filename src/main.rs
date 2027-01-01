mod artifacts;
mod code_scan;
mod registry;
mod report;
mod sandbox_trace;
#[cfg(target_os = "linux")]
mod sandbox_trace_linux;
mod sandbox_trace_parse;
mod sarif;
mod toml_inputs;
mod util;

use std::env;
use std::path::Path;
use std::process::ExitCode;

use util::write_stdout_lf;

fn dispatch() -> Result<Option<String>, (u8, String)> {
    let args: Vec<String> = env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        return Err((
            2,
            "usage: rust-symbol-audit <subcommand> [args...]".to_string(),
        ));
    };

    match cmd.as_str() {
        "--version" | "-V" => Ok(Some(format!("rust-symbol-audit {}\n", sarif::TOOL_VERSION))),
        "code-scan" => code_scan::run(rest).map(Some).map_err(|e| (1, e)),
        "source-diff" => {
            if rest.len() < 2 {
                return Err((
                    2,
                    "usage: source-diff <old_dir_or_empty> <new_dir>".to_string(),
                ));
            }
            let old = if rest[0].is_empty() {
                None
            } else {
                Some(Path::new(&rest[0]))
            };
            code_scan::source_diff(old, Path::new(&rest[1]))
                .map(Some)
                .map_err(|e| (1, e))
        }
        "build-sarif" => sarif::run(rest).map(Some).map_err(|e| (1, e)),
        "build-report" => {
            let crates_dir = rest.first().map(String::as_str).unwrap_or(".");
            let audited = rest.get(1).map(Path::new);
            report::build_report(Path::new(crates_dir), audited)
                .map(Some)
                .map_err(|e| (1, e))
        }
        "sandbox-trace" => sandbox_trace::run(rest).map(|()| None),
        "parse-sandbox-trace" => {
            if rest.len() < 2 {
                return Err((
                    2,
                    "Usage: parse-sandbox-trace <sandbox_trace.json> <findings_tsv> [summary_json]"
                        .to_string(),
                ));
            }
            sandbox_trace_parse::run(
                Path::new(&rest[0]),
                Path::new(&rest[1]),
                rest.get(2).map(Path::new),
            )
            .map(|()| None)
            .map_err(|e| (1, format!("parse_sandbox_trace: {e}")))
        }
        "read-config" => {
            let Some(p) = rest.first() else {
                return Ok(Some(String::new()));
            };
            toml_inputs::read_config(Path::new(p))
                .map(Some)
                .map_err(|e| (1, e))
        }
        "read-reviews" => {
            let Some(p) = rest.first() else {
                return Ok(Some(String::new()));
            };
            toml_inputs::read_reviews(Path::new(p))
                .map(Some)
                .map_err(|e| (1, e))
        }
        "read-vet" => {
            let Some(p) = rest.first() else {
                return Ok(Some(String::new()));
            };
            toml_inputs::read_vet(Path::new(p))
                .map(Some)
                .map_err(|e| (1, e))
        }
        "manifest-facts" => {
            let p = rest
                .first()
                .ok_or_else(|| (2, "usage: manifest-facts <crate_dir>".to_string()))?;
            toml_inputs::manifest_facts(Path::new(p))
                .map(Some)
                .map_err(|e| (1, e))
        }
        "review-append" => {
            if rest.len() < 5 {
                return Err((
                    2,
                    "usage: review-append <ledger> <crate> <version> <reviewed_by> <notes>"
                        .to_string(),
                ));
            }
            let msg = toml_inputs::review_append(
                Path::new(&rest[0]),
                &rest[1],
                &rest[2],
                &rest[3],
                &rest[4],
            )
            .map_err(|e| (1, e))?;
            eprintln!("{msg}");
            Ok(None)
        }
        "pick-rlib" => {
            if rest.len() < 2 {
                return Err((
                    2,
                    "usage: pick-rlib <build.json> <crate> [version]".to_string(),
                ));
            }
            let ver = rest.get(2).map(String::as_str).unwrap_or("");
            match artifacts::pick_rlib(Path::new(&rest[0]), &rest[1], ver) {
                Ok(Some(rlib)) => Ok(Some(format!("{rlib}\n"))),
                Ok(None) => Err((1, String::new())),
                Err(e) => Err((1, e)),
            }
        }
        "typosquat" => {
            if rest.len() < 2 {
                return Err((
                    2,
                    "usage: typosquat <candidate> <names_file> [max_distance]".to_string(),
                ));
            }
            let limit = rest
                .get(2)
                .and_then(|s| s.parse::<usize>().ok())
                .unwrap_or(1);
            match artifacts::typosquat(&rest[0], Path::new(&rest[1]), limit) {
                Some(line) => Ok(Some(line)),
                None => Err((1, String::new())),
            }
        }
        "find-comment" => {
            if rest.len() < 2 {
                return Err((2, "usage: find-comment <author> <marker>".to_string()));
            }
            artifacts::find_comment_from_stdin(&rest[0], &rest[1])
                .map(Some)
                .map_err(|e| (1, e))
        }
        "provenance-check" => {
            if rest.len() < 5 {
                return Err((
                    2,
                    "usage: provenance-check <raw_json> <crate> <old_ver> <new_ver> <out_dir>"
                        .to_string(),
                ));
            }
            registry::provenance_check(
                Path::new(&rest[0]),
                &rest[1],
                &rest[2],
                &rest[3],
                Path::new(&rest[4]),
            )
            .map(Some)
            .map_err(|e| (1, e))
        }
        "advisory-check" => {
            let p = rest
                .first()
                .ok_or_else(|| (2, "usage: advisory-check <raw_json>".to_string()))?;
            registry::advisory_check(Path::new(p))
                .map(Some)
                .map_err(|e| (1, e))
        }
        "depmeta-check" => {
            if rest.len() < 2 {
                return Err((2, "usage: depmeta-check <meta_json> <dep>".to_string()));
            }
            Ok(Some(registry::depmeta_check(Path::new(&rest[0]), &rest[1])))
        }
        "tsv-to-json" => {
            if rest.len() < 3 {
                return Err((
                    2,
                    "usage: tsv-to-json <findings|matches> <overall_tier> <tsv_path>".to_string(),
                ));
            }
            registry::tsv_to_json(&rest[0], &rest[1], Path::new(&rest[2]))
                .map(Some)
                .map_err(|e| (1, e))
        }
        other => Err((2, format!("unknown subcommand: {other}"))),
    }
}

fn main() -> ExitCode {
    match dispatch() {
        Ok(Some(output)) => {
            if let Err(e) = write_stdout_lf(&output) {
                eprintln!("error: {e}");
                return ExitCode::from(1);
            }
            ExitCode::SUCCESS
        }
        Ok(None) => ExitCode::SUCCESS,
        Err((code, msg)) => {
            if !msg.is_empty() {
                eprintln!("{msg}");
            }
            ExitCode::from(code)
        }
    }
}
