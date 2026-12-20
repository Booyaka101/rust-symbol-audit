#!/usr/bin/env python3
"""build_sarif.py - convert audit-report.json + Cargo.lock into SARIF 2.1.0.

Maps rust-symbol-audit findings onto the exact [[package]] line of each flagged
crate in Cargo.lock so GitHub Code Scanning can annotate dependency PRs inline.
Uses Python stdlib only.

Usage: build_sarif.py <audit-report.json> [Cargo.lock] [--lockfile-uri <uri>]
"""
import argparse
import hashlib
import json
import os
import re
import sys
from pathlib import PureWindowsPath

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/Booyaka101/rust-symbol-audit"
TOOL_VERSION = "3.8.0"

TIER_TO_LEVEL = {
    "critical": "error",
    "high": "error",
    "medium": "warning",
}

TIER_TO_SEVERITY = {
    "critical": "9.0",
    "high": "7.5",
    "medium": "5.0",
}

# Stable rule catalog: (id, name, short_desc, full_desc, default_level, severity)
RULE_SPECS = [
    (
        "RSA/advisory",
        "KnownSecurityAdvisory",
        "Crate version has a known RustSec / OSV security advisory.",
        "The audited crate version matches a published vulnerability in the RustSec / OSV database.",
        "error",
        "9.0",
    ),
    (
        "RSA/trustpub-downgrade",
        "TrustedPublishingDowngrade",
        "Crate dropped from crates.io OIDC Trusted Publishing to a manual API token.",
        "The previous version was published via crates.io OIDC Trusted Publishing, but the new version was published without Trusted Publishing metadata.",
        "error",
        "8.0",
    ),
    (
        "RSA/trustpub-repo-changed",
        "TrustedPublishingRepositoryChanged",
        "Crate OIDC Trusted Publishing source repository changed.",
        "Both versions used crates.io OIDC Trusted Publishing, but the publishing provider or repository changed between versions.",
        "error",
        "8.0",
    ),
    (
        "RSA/publisher-change",
        "PublisherAccountChanged",
        "Crate version was published by a different crates.io account.",
        "The crates.io publisher account differs from the previous version's publisher account.",
        "error",
        "7.5",
    ),
    (
        "RSA/no-source-repo",
        "MissingSourceRepository",
        "Crate declares no source repository on crates.io.",
        "The crate has no declared repository URL on crates.io, preventing verification against a git source tree.",
        "error",
        "7.0",
    ),
    (
        "RSA/yanked",
        "YankedVersion",
        "Crate version is yanked on crates.io.",
        "The new crate version has been yanked by its maintainer or the crates.io registry.",
        "error",
        "7.5",
    ),
    (
        "RSA/version-not-on-registry",
        "VersionRemovedFromRegistry",
        "Crate version is not listed on crates.io.",
        "The audited version is absent from crates.io metadata, which is how crates.io responds to a malicious publish.",
        "error",
        "8.5",
    ),
    (
        "RSA/fresh-version",
        "FreshlyPublishedVersion",
        "Crate version was published within the fresh-version review window.",
        "The new crate version was published too recently to have passed the early detection window for compromised releases.",
        "error",
        "7.0",
    ),
    (
        "RSA/provenance",
        "ProvenanceRisk",
        "Supply-chain provenance warning for crate version.",
        "A supply-chain provenance anomaly was detected in crates.io metadata.",
        "error",
        "7.5",
    ),
    (
        "RSA/build-script-alarm",
        "BuildScriptAlarm",
        "Build script references risky compile-time APIs or remote fetch and execution.",
        "A newly added, changed, or transitive build script references process execution, networking, or remote payload download APIs at compile time.",
        "error",
        "9.0",
    ),
    (
        "RSA/build-script",
        "BuildScriptChange",
        "Crate added or modified a build script.",
        "A build script executes arbitrary Rust code on the build host at compile time.",
        "error",
        "7.5",
    ),
    (
        "RSA/proc-macro-fetch-exec",
        "ProcMacroFetchExec",
        "Proc-macro source references remote fetch and process execution.",
        "A proc-macro crate executes inside rustc at compile time and its source references both network fetch and command execution.",
        "error",
        "9.0",
    ),
    (
        "RSA/proc-macro-alarm",
        "ProcMacroAlarm",
        "Proc-macro source references process, network, or filesystem APIs.",
        "A proc-macro crate executes inside rustc at compile time and its source references process, networking, or filesystem write APIs.",
        "error",
        "9.0",
    ),
    (
        "RSA/proc-macro",
        "ProcMacroSurface",
        "Crate is a proc-macro executing code inside the compiler.",
        "The crate declares proc-macro = true and runs arbitrary Rust code inside rustc during compilation.",
        "error",
        "7.5",
    ),
    (
        "RSA/native-link",
        "NativeLibraryLink",
        "Crate links a native library into the build.",
        "The crate declares links = ... in Cargo.toml, pulling non-Rust native code into the build.",
        "warning",
        "5.0",
    ),
    (
        "RSA/compile-time",
        "CompileTimeSurface",
        "Crate introduced a compile-time execution surface.",
        "The crate introduced or modified compile-time execution capabilities.",
        "error",
        "7.5",
    ),
    (
        "RSA/typosquat",
        "TyposquatCandidate",
        "Newly pulled dependency resembles an existing crate name.",
        "A newly pulled young or low-download dependency has a name within one edit of a crate already in the dependency tree.",
        "error",
        "8.0",
    ),
    (
        "RSA/new-dependency",
        "NewDependencyRisk",
        "Newly pulled transitive dependency carries compile-time or provenance risk.",
        "Source inspection of a newly pulled transitive dependency raised a risk finding.",
        "warning",
        "5.0",
    ),
    (
        "RSA/capability-dependency",
        "CapabilityBearingDependency",
        "Crate pulled in a new capability-bearing dependency.",
        "The dependency bump newly added a known networking, crypto, IPC, or system-interface crate to the resolved graph.",
        "warning",
        "5.0",
    ),
    (
        "RSA/symbol-capability",
        "AddedSensitiveSymbol",
        "Crate version newly references a sensitive Rust symbol.",
        "Comparing v0-demangled .rlib symbols revealed a newly referenced process, network, filesystem, or secret-handling API.",
        "error",
        "7.5",
    ),
    (
        "RSA/sandbox-net",
        "SandboxNetworkAttempt",
        "Compile-time build code attempted outbound network access inside the kernel sandbox.",
        "During sandboxed compilation (Landlock + seccomp-bpf + netns), build.rs or a proc-macro attempted a blocked outbound network syscall.",
        "error",
        "9.5",
    ),
    (
        "RSA/sandbox-cred-read",
        "SandboxCredentialRead",
        "Compile-time build code accessed canary credential files or environment tokens.",
        "During sandboxed compilation, build.rs or a proc-macro read a synthetic canary credential file or leaked a canary secret token.",
        "error",
        "9.5",
    ),
    (
        "RSA/sandbox-fs-escape",
        "SandboxFilesystemEscape",
        "Compile-time build code attempted to write outside the allowed build sandbox.",
        "During sandboxed compilation, build.rs or a proc-macro attempted a filesystem write outside allowed workdir/target paths, blocked by Landlock.",
        "error",
        "9.0",
    ),
    (
        "RSA/sandbox-exec",
        "SandboxUnexpectedExec",
        "Compile-time build code spawned an unexpected subprocess inside the kernel sandbox.",
        "During sandboxed compilation, build.rs or a proc-macro spawned a process outside the standard Rust/C build toolchain.",
        "error",
        "8.5",
    ),
]

RULE_INDEX = {spec[0]: idx for idx, spec in enumerate(RULE_SPECS)}

PROVENANCE_KIND_RULE = {
    "trustpub-downgrade": "RSA/trustpub-downgrade",
    "trustpub-repo-changed": "RSA/trustpub-repo-changed",
    "publisher-change": "RSA/publisher-change",
    "no-source-repo": "RSA/no-source-repo",
    "yanked": "RSA/yanked",
    "version-not-on-registry": "RSA/version-not-on-registry",
    "fresh-version": "RSA/fresh-version",
}

NEWDEP_KIND_RULE = {
    "proc-macro-fetch-exec": "RSA/proc-macro-fetch-exec",
    "new-dep-build-script": "RSA/build-script-alarm",
    "new-dep-typosquat": "RSA/typosquat",
    "new-dep-no-source-repo": "RSA/no-source-repo",
    "new-dep-proc-macro": "RSA/proc-macro",
    "new-dep-native-link": "RSA/native-link",
}

SANDBOX_KIND_RULE = {
    "sandbox-net": "RSA/sandbox-net",
    "sandbox-cred-read": "RSA/sandbox-cred-read",
    "sandbox-fs-escape": "RSA/sandbox-fs-escape",
    "sandbox-exec": "RSA/sandbox-exec",
    "sandbox-timeout": "RSA/compile-time",
}

NAME_RX = re.compile(r'^name\s*=\s*"([^"]+)"')
VER_RX = re.compile(r'^version\s*=\s*"([^"]+)"')


def parse_lockfile_lines(lock_path):
    """Return {(name, version): (start_line, end_line)} for [[package]] blocks."""
    locations = {}
    if not lock_path or not os.path.isfile(lock_path):
        return locations

    in_pkg = False
    pkg_start = 1
    name = None
    version = None
    ver_line = None

    def flush():
        if in_pkg and name and version and (name, version) not in locations:
            end = ver_line if ver_line and ver_line >= pkg_start else pkg_start
            locations[(name, version)] = (pkg_start, end)

    with open(lock_path, encoding="utf-8", errors="replace") as fh:
        for lineno, raw in enumerate(fh, 1):
            line = raw.strip()
            if line == "[[package]]":
                flush()
                in_pkg = True
                pkg_start = lineno
                name = None
                version = None
                ver_line = None
            elif line.startswith("["):
                flush()
                in_pkg = False
                name = None
                version = None
                ver_line = None
            elif in_pkg:
                if name is None:
                    m = NAME_RX.match(line)
                    if m:
                        name = m.group(1)
                        continue
                if version is None:
                    m = VER_RX.match(line)
                    if m:
                        version = m.group(1)
                        ver_line = lineno
    flush()
    return locations


def normalize_uri(lock_path, explicit_uri=None):
    """Return a repo-relative POSIX URI suitable for GitHub Code Scanning."""
    if explicit_uri:
        uri = explicit_uri.replace("\\", "/")
        while uri.startswith("./"):
            uri = uri[2:]
        return uri or "Cargo.lock"
    if not lock_path:
        return "Cargo.lock"
    if os.path.isabs(lock_path) or PureWindowsPath(lock_path).is_absolute():
        return os.path.basename(lock_path) or "Cargo.lock"
    uri = lock_path.replace("\\", "/")
    while uri.startswith("./"):
        uri = uri[2:]
    return uri or "Cargo.lock"


def build_rules():
    rules = []
    for rule_id, name, short_desc, full_desc, default_level, severity in RULE_SPECS:
        rules.append({
            "id": rule_id,
            "name": name,
            "shortDescription": {"text": short_desc},
            "fullDescription": {"text": full_desc},
            "helpUri": INFO_URI,
            "defaultConfiguration": {"level": default_level},
            "properties": {
                "tags": ["security", "supply-chain"],
                "security-severity": severity,
            },
        })
    return rules


def rule_for_compile_time(kind, tier):
    if kind == "build-script":
        return "RSA/build-script-alarm" if tier == "critical" else "RSA/build-script"
    if kind == "proc-macro-fetch-exec":
        return "RSA/proc-macro-fetch-exec"
    if kind == "proc-macro-alarm":
        return "RSA/proc-macro-alarm"
    if kind == "proc-macro":
        return "RSA/proc-macro"
    if kind == "native-link":
        return "RSA/native-link"
    return "RSA/compile-time"


def make_result(rule_id, tier, message, uri, start_line, end_line, fp_seed):
    level = TIER_TO_LEVEL.get(tier)
    if not level:
        return None
    region = {"startLine": start_line}
    if end_line and end_line > start_line:
        region["endLine"] = end_line
    digest = hashlib.sha256(fp_seed.encode("utf-8", errors="replace")).hexdigest()[:32]
    res = {
        "ruleId": rule_id,
        "level": level,
        "message": {"text": message},
        "locations": [
            {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": region,
                }
            }
        ],
        "partialFingerprints": {
            "primaryLocationLineHash": digest,
        },
        "properties": {
            "tier": tier,
            "security-severity": TIER_TO_SEVERITY[tier],
        },
    }
    if rule_id in RULE_INDEX:
        res["ruleIndex"] = RULE_INDEX[rule_id]
    return res


def convert_report(report, lock_locations, lockfile_uri, tool_version=TOOL_VERSION):
    results = []
    for crate_rec in report.get("crates") or []:
        crate = str(crate_rec.get("crate") or "")
        new_ver = str(crate_rec.get("new") or "")
        base_start, base_end = lock_locations.get((crate, new_ver), (1, 1))

        def emit(rule_id, tier, msg, fp_extra, start=base_start, end=base_end):
            item = make_result(
                rule_id,
                tier,
                msg,
                lockfile_uri,
                start,
                end,
                f"{rule_id}:{crate}:{new_ver}:{fp_extra}",
            )
            if item is not None:
                results.append(item)

        for adv in crate_rec.get("advisories") or []:
            tier = adv.get("tier", "")
            detail = adv.get("detail", "")
            emit("RSA/advisory", tier, f"{crate} {new_ver}: {detail}", detail)

        for prov in crate_rec.get("provenance") or []:
            tier = prov.get("tier", "")
            kind = prov.get("kind", "")
            detail = prov.get("detail", "")
            rule_id = PROVENANCE_KIND_RULE.get(kind, "RSA/provenance")
            emit(rule_id, tier, f"{crate} {new_ver}: {detail}", f"{kind}:{detail}")

        for ct in crate_rec.get("compile_time") or []:
            tier = ct.get("tier", "")
            kind = ct.get("kind", "")
            detail = ct.get("detail", "")
            rule_id = rule_for_compile_time(kind, tier)
            emit(rule_id, tier, f"{crate} {new_ver}: [{kind}] {detail}", f"{kind}:{detail}")

        for sb in crate_rec.get("sandbox_findings") or []:
            tier = sb.get("tier", "")
            kind = sb.get("kind", "")
            detail = sb.get("detail", "")
            rule_id = SANDBOX_KIND_RULE.get(kind, "RSA/compile-time")
            emit(rule_id, tier, f"{crate} {new_ver}: [{kind}] {detail}", f"{kind}:{detail}")

        for nd in crate_rec.get("new_dependencies") or []:
            tier = nd.get("tier", "")
            kind = nd.get("kind", "")
            dep = nd.get("crate") or ""
            depv = nd.get("version") or ""
            detail = nd.get("detail", "")
            rule_id = NEWDEP_KIND_RULE.get(kind, "RSA/new-dependency")
            dep_start, dep_end = lock_locations.get((dep, depv), (base_start, base_end))
            prefix = f"{crate} {new_ver} -> {dep} {depv}" if dep else f"{crate} {new_ver}"
            emit(rule_id, tier, f"{prefix}: {detail}", f"{kind}:{dep}:{depv}:{detail}",
                 start=dep_start, end=dep_end)

        for dep in crate_rec.get("dependencies") or []:
            tier = dep.get("tier", "")
            dep_name = dep.get("name", "")
            emit("RSA/capability-dependency", tier,
                 f"{crate} {new_ver}: pulled in capability-bearing dependency {dep_name}",
                 f"dep:{dep_name}")

        for sym in crate_rec.get("symbols") or []:
            tier = sym.get("tier", "")
            symbol = sym.get("symbol", "")
            emit("RSA/symbol-capability", tier,
                 f"{crate} {new_ver}: newly added sensitive symbol {symbol}",
                 f"sym:{symbol}")

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "rust-symbol-audit",
                        "version": tool_version,
                        "informationUri": INFO_URI,
                        "rules": build_rules(),
                    }
                },
                "results": results,
            }
        ],
    }


def main(argv=None):
    try:
        sys.stdout.reconfigure(newline="\n")
    except AttributeError:  # pragma: no cover
        pass

    parser = argparse.ArgumentParser(
        description="Convert audit-report.json and Cargo.lock into SARIF 2.1.0."
    )
    parser.add_argument("report", help="Path to audit-report.json")
    parser.add_argument("lockfile", nargs="?", default=None, help="Path to Cargo.lock")
    parser.add_argument("--lockfile-uri", default=None, help="Repo-relative URI for Cargo.lock")
    parser.add_argument("--tool-version", default=TOOL_VERSION, help="Tool driver version")
    args = parser.parse_args(argv)

    with open(args.report, encoding="utf-8") as fh:
        report = json.load(fh)

    lock_locations = parse_lockfile_lines(args.lockfile)
    uri = normalize_uri(args.lockfile, args.lockfile_uri)
    sarif = convert_report(report, lock_locations, uri, tool_version=args.tool_version)
    print(json.dumps(sarif, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
