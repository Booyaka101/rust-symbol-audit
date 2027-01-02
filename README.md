<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/banner-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/banner-light.svg" />
  <img alt="rust-symbol-audit: A capability-creep triage gate for Rust dependency PRs with a review ratchet you can block merges on." src=".github/assets/banner-dark.svg" width="100%" />
</picture>

<p align="center">
  <a href="#quick-start">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-1-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-1-light.svg" />
      <img alt="QUICK START" src=".github/assets/btn-1-dark.svg" height="34" />
    </picture>
  </a>
  &nbsp;
  <a href="https://github.com/marketplace/actions/rust-symbol-audit">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-2-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-2-light.svg" />
      <img alt="MARKETPLACE" src=".github/assets/btn-2-dark.svg" height="34" />
    </picture>
  </a>
  &nbsp;
  <a href="https://github.com/Booyaka101/rust-symbol-audit/releases">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/btn-3-dark.svg" />
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/btn-3-light.svg" />
      <img alt="RELEASE v3.11.1" src=".github/assets/btn-3-dark.svg" height="34" />
    </picture>
  </a>
</p>

<p align="center">
  <a href="https://github.com/Booyaka101/rust-symbol-audit/actions/workflows/tests.yml"><img alt="tests" src="https://img.shields.io/github/actions/workflow/status/Booyaka101/rust-symbol-audit/tests.yml?branch=main&style=flat-square&label=tests&labelColor=181816&color=1f6f4a" /></a>
  <a href="https://github.com/Booyaka101/rust-symbol-audit/actions/workflows/guards.yml"><img alt="guards" src="https://img.shields.io/github/actions/workflow/status/Booyaka101/rust-symbol-audit/guards.yml?branch=main&style=flat-square&label=guards&labelColor=181816&color=1f6f4a" /></a>
  <a href="https://github.com/Booyaka101/rust-symbol-audit/releases"><img alt="release" src="https://img.shields.io/github/v/release/Booyaka101/rust-symbol-audit?sort=semver&style=flat-square&label=release&labelColor=181816&color=c24d2c" /></a>
  <a href="https://github.com/marketplace/actions/rust-symbol-audit"><img alt="marketplace" src="https://img.shields.io/badge/marketplace-rust--symbol--audit-1f6f4a?style=flat-square&labelColor=181816" /></a>
  <a href="LICENSE"><img alt="license" src="https://img.shields.io/github/license/Booyaka101/rust-symbol-audit?style=flat-square&label=license&labelColor=181816&color=5c5a54" /></a>
</p>

<p align="center">
  <a href="#quick-start">Quick Start</a>
  &nbsp;&middot;&nbsp;
  <a href="#pipeline">Pipeline</a>
  &nbsp;&middot;&nbsp;
  <a href="#the-five-lanes">The Five Lanes</a>
  &nbsp;&middot;&nbsp;
  <a href="#the-ratchet">Ratchet</a>
  &nbsp;&middot;&nbsp;
  <a href="#telemetry">Telemetry</a>
  &nbsp;&middot;&nbsp;
  <a href="#reference">Reference</a>
</p>

A GitHub Action that turns a Rust dependency bump into a **capability-creep review you can actually gate on**. On PRs that change `Cargo.lock`, for every crate whose version changed it runs five checks inside a Linux kernel build sandbox, merges them into one **sticky PR comment**, and, once you sign a version off, only ever alarms again on the **unreviewed delta**.

It answers what a version number can't: *did this bump start opening sockets, spawning processes, running code on my build machine, change who publishes it, or ship a known vuln?* See it live on **[rust-symbol-audit-demo #1](https://github.com/Booyaka101/rust-symbol-audit-demo/pull/1)**.

<img src="images/pr-comment.png" alt="The sticky PR comment rust-symbol-audit posts on a Cargo.lock bump. Headline verdict HIGH, three crates audited and two flagged, recommendation review. arrayref 0.3.9 to 0.3.10 is flagged because crates.io no longer lists the version; cap-std 3.4.5 to 3.4.6 is flagged because it was published four minutes earlier; once_cell is folded into a collapsed clean list showing its publish age." width="100%" />

<sub>A real run against live crates.io, rendered as GitHub shows it. `arrayref 0.3.10` is the version [deleted in the 2026-08-20 supply-chain attack](https://blog.rust-lang.org/2026/08/20/supply-chain-attack-on-arrayref/). `cap-std 3.4.6` was a perfectly legitimate release that happened to be four minutes old when this ran, so the finding says *young*, not *malicious*. That distinction is the point: it tells you what it actually knows.</sub>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="images/new-dependency-finding.png" alt="The PR comment for a bump that pulls in a new dependency. Headline verdict CRITICAL, recommendation review. dlmacro 1.0.0 was first published 54 minutes ago with 0 total downloads and ships a build script that downloads and executes a remote payload." width="100%" />
      <br />
      <sub><b>New transitive build-script payload (3.4.0+):</b> reconstruction of the 2026-08-20 attack shape (`arrayref 0.3.10` and `proc-macro1 1.0.107` were deleted within 107 minutes). The audited crate's own source is byte-identical; the payload sits in a new dependency's `build.rs`.</sub>
    </td>
    <td width="50%" valign="top">
      <img src="images/typosquat-finding.png" alt="The PR comment for a typosquatted dependency. Headline verdict HIGH, recommendation review. pm2lke 1.0.0 was first published 6 hours ago with 3 total downloads and is 1 character from pm2like, which the tree already depends on." width="100%" />
      <br />
      <sub><b>Typosquat detection (no build script):</b> `pm2lke` is one edit from `pm2like`, hours old with three downloads, matching the asymmetry `proc-macro1` had beside `proc-macro2`. Gated by age and adoption so pairs like `sha1`/`sha2` stay quiet.</sub>
    </td>
  </tr>
</table>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/demo-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/demo-light.svg" />
  <img alt="rust-symbol-audit terminal replay" src=".github/assets/demo-dark.svg" width="100%" />
</picture>

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg" />
  <img alt="" src=".github/assets/divider-dark.svg" width="100%" />
</picture>

## Quick Start

Copy [`examples/pr-audit.yml`](examples/pr-audit.yml) to `.github/workflows/pr-audit.yml`:

```yaml
on:
  pull_request:
    paths: ["Cargo.lock"]
permissions:
  contents: read
  pull-requests: write        # post/update the comment
jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0, persist-credentials: false }
      - uses: booyaka101/rust-symbol-audit@v3
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
          fail-on: "none"          # or critical/high/medium to block merges
```

To auto-merge boring Dependabot bumps and hold risky ones, see [`examples/auto-merge.yml`](examples/auto-merge.yml) (gates GitHub auto-merge on the `recommendation` output).

The action compiles a small Rust helper binary (`rust-symbol-audit`) once per run for manifest parsing, code scanning, TOML/vet/review parsing, registry validation, kernel-enforced build sandboxing, reporting, and SARIF 2.1.0. On Linux (`ubuntu-latest`), probe builds are automatically sandboxed with Landlock + seccomp-bpf + unprivileged `CLONE_NEWNET` + canary credentials via `rust-symbol-audit sandbox-trace` (`sandbox: auto`), with no Python runtime dependency in the action itself.

To run the offline verification suite locally (requires `rustup`/`cargo`, `rustfilt` via `cargo install rustfilt`, and GNU `nm` or `rustup component add llvm-tools` -> `llvm-nm`, auto-detected on Windows) in Git Bash:

```bash
bash test/run_local.sh      # -> RESULT: 169 passed, 0 failed / ALL GREEN
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg" />
  <img alt="" src=".github/assets/divider-dark.svg" width="100%" />
</picture>

## Pipeline

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/pipeline-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/pipeline-light.svg" />
  <img alt="rust-symbol-audit architecture pipeline" src=".github/assets/pipeline-dark.svg" width="100%" />
</picture>

## The five lanes

1. **Symbols**: builds old and new, diffs the **v0-demangled** `.rlib` symbols, and flags newly-referenced sensitive APIs (`std::process::Command`, `TcpStream`, `std::fs`, `env::var`, secret-ish names, `reqwest`/`rustls`, etc.).
2. **Compile-time surface**: a newly-added or changed **`build.rs`**, a switch to **`proc-macro = true`**, a new **`links =`** native lib, newly added or changed **precompiled binaries** (`.so`, `.dll`, `.exe`, `.dylib`, `.wasm`, `.a`, `.lib`, `.o` -> `binary-added` / `binary-changed`), and newly added or modified **non-Rust build or include inputs** (`.c`, `.cc`, `.cpp`, `.h`, `.hpp`, `.s`, `.S`, `.sh`, `.ps1`, `.py`, `.bat`, `.cmd`, and `include_bytes!`/`include_str!`/`include!` literal targets outside doc attributes -> `build-input-changed`). Code that runs on your build machine at compile time, with the **actual build-script diff** shown inline. Severity (`high` or `critical`) is decided by reading the code with comments stripped (preserving Rust 2021 `c""`/`cr#""#` C-string literals; 23 of 224 real build scripts were previously escalated just for linking to a rust-lang issue in a comment). For `proc-macro = true` crates, `rust-symbol-audit code-scan` also scans `src/**/*.rs` (and any custom `[lib] path`, skipping `tests/`, `benches/`, and `examples/`) with comments stripped and escalates fetch+exec or alarm APIs to `critical` with a bounded 12-line inline excerpt.
3. **Dependency tree**: crates the bump newly pulls into your build, inspecting each crate's actual source: a **`build.rs`** or **`proc-macro = true`** crate source (`src/**/*.rs`) that both fetches something remote and executes it, a switch to **`proc-macro = true`**, a **`links =`** native lib, plus the crate's **age and download count** from crates.io. A downloader build script or proc-macro in a young or barely-downloaded crate is `critical` with the excerpt inline; the same pattern in an established crate tiers `medium` (`proc-macro-fetch-exec` / `new-dep-build-script`); a build script with neither tell (`proc-macro2`, `libc`, `serde`) is a plain note. Also flags a **typosquat** (brand-new, barely-downloaded crate within `typosquat-distance` edits of one already in your tree) and a new dependency that declares **no source repository** on crates.io while young or barely downloaded. Runs for newly-added crates as well, using the pre-PR lockfile.
4. **Provenance** *(network)*: via the crates.io API: a version published by a **different account**, a **crates.io OIDC Trusted Publishing downgrade** (`trustpub-downgrade`, OIDC dropping back to a manual API token) or **Trusted Publishing source change** (`trustpub-repo-changed`), **no source repository**, a **yanked** version, a version **crates.io no longer lists** (`version-not-on-registry`), a crate returning **HTTP 404 from crates.io** (`crate-not-on-registry`), or a version **published within the last 24 hours** (`min-publish-age-hours`, `fresh-version`). The 2026-08-20 malicious versions of `arrayref`/`internment`/`append-only-vec` were caught and removed within 86 to 107 minutes. None of these provenance findings can be suppressed by a review-ledger sign-off. Non-crates.io `Cargo.lock` bumps (workspace/path, `git+...`, alternate registries) are skipped cleanly into `skipped_non_registry.tsv` instead of failing provenance or builds.
5. **Advisories** *(network)*: via OSV.dev (RustSec): known vulnerabilities against the exact new version.

## The ratchet

A per-PR heuristic that re-alarms on every bump gets muted. rust-symbol-audit is **stateful**: sign a version off once in `.rust-symbol-audit/reviews.toml` and future audits stay green for it, so every red is genuinely **new and unreviewed**. That is what makes `fail-on` trustworthy enough to block merges.

```toml
# .rust-symbol-audit/reviews.toml - capability sign-offs
[[review]]
crate = "reqwest"
version = "0.12.0"
reviewed_by = "alice"
notes = "http client; network capability expected"
```

```diff
# What a reviews.toml sign-off suppresses vs never hides
- [suppressed]   symbols / compile-time / new-dep capability on signed (crate, version)
+ [never hidden] advisories (OSV.dev / RustSec)
+ [never hidden] provenance: publisher change, trustpub-downgrade, trustpub-repo-changed
+ [never hidden] registry state: yanked, version-not-on-registry, crate-not-on-registry, fresh-version
+ [never hidden] sandbox trace: RSA/sandbox-net, RSA/sandbox-cred-read, RSA/sandbox-fs-escape, RSA/sandbox-exec
```

The PR comment includes a copy-paste sign-off snippet for each unreviewed crate (or run `scripts/review.sh <crate> <version>`).

Already using [**cargo-vet**](https://mozilla.github.io/cargo-vet/)? Its `supply-chain/audits.toml` certifications are imported automatically as sign-offs (configurable via `vet`). Only `safe-to-run` / `safe-to-deploy` audits (or custom criteria that imply them) qualify, and delta audits must be reachable from a full safety audit through safety-preserving deltas. License-only audits and unrooted deltas do not approve a version, crates with violation entries are conservatively excluded, and this helper does not replace `cargo vet check`, resolve dependency-specific criteria, or import publisher-range trust.

> **What this is, and isn't.** A *triage gate*, not a sandbox proof. It reliably surfaces the realistic "this dependency's surface changed, look" case and stays quiet enough to leave on. It does **not** catch capability reached only through generics never instantiated in the crate's own rlib, and a determined attacker can evade static symbol tells. A flag is a prompt to review.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg" />
  <img alt="" src=".github/assets/divider-dark.svg" width="100%" />
</picture>

## Telemetry

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/metrics-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/metrics-light.svg" />
  <img alt="rust-symbol-audit measured telemetry" src=".github/assets/metrics-dark.svg" width="100%" />
</picture>

**Build-script rule false-positive rate.** Over the resolved trees of 19 popular crates (**1,810 unique crate versions, 224 with a build script**), the new-dependency build-script rule fired on **0** of them while catching the curl-based payload fixture. A naive "any `http(s)://`" rule fired on 61 of those crates (`serde`, `proc-macro2`, `quote`, `thiserror`, `libc`, `anyhow`), every one a URL in a comment or error string; stripping comments and requiring both a network client (`reqwest`/`ureq`/`curl`/`wget`/raw sockets) and execution fixed that (23 of 224 were escalated purely for rust-lang issue links in comments). `proc-macro2`, `libc`, and `serde` all shell out to rustc from `build.rs`; that is execution without a fetch, and renders as a note rather than an alarm.

**Typosquat rule false-positive rate.** Across **1,155 real crate names**, **21 distance-1 pairs** appeared, and every one is a legitimate pair (`sha1`/`sha2`, `libc`/`libm`, `mime`/`time`, `hyper`/`hypher`). Name proximity alone would fire in nearly every Rust project. Requiring the newcomer to be young or barely downloaded eliminates every false positive: checked against crates.io, the youngest of those 39 crates is 509 days old and the least downloaded has 369,664 downloads, so **none of them trips the gate**. An established near-miss still renders as a note naming what it resembles.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/divider-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset=".github/assets/divider-light.svg" />
  <img alt="" src=".github/assets/divider-dark.svg" width="100%" />
</picture>

## Reference

<details>
<summary><strong>Action Inputs</strong></summary>

| Input | Default | Description |
|---|---|---|
| `github-token` | none | Usually `secrets.GITHUB_TOKEN`. Posts/updates the comment. |
| `max-crates` | `10` | Audit at most this many changed crates; the rest are listed as "not audited". |
| `max-new-deps` | `10` | Source-inspect at most this many crates newly pulled into the tree per audited crate (`build.rs` / `proc-macro` / `links` + crates.io age and downloads). Any beyond the cap are listed as not inspected, never silently skipped. |
| `typosquat-distance` | `1` | Flag a newly-pulled crate whose name is within this many edits of one already in your tree, *and* which is itself young or barely downloaded. `0` disables it. Raising it above `1` is not recommended: distance-2 covers many legitimate pairs. |
| `fail-on` | `none` | Fail the check at `medium`/`high`/`critical`. `none` = advisory only. |
| `config` | `.rust-symbol-audit.toml` | Allow/ignore rules to suppress known-benign signals. |
| `reviews` | `.rust-symbol-audit/reviews.toml` | The review ledger (the ratchet). |
| `vet` | `supply-chain/audits.toml` | A [cargo-vet](https://mozilla.github.io/cargo-vet/) audits file, if present; its certified versions are imported as sign-offs. |
| `check-provenance` | `true` | Query crates.io for publisher/repo/yank changes (needs network). |
| `check-advisories` | `true` | Query OSV.dev for RustSec advisories (needs network). |
| `min-publish-age-hours` | `24` | Tier a bumped version published less than this many hours ago as `high` (`fresh-version`). `0` keeps the publish-age note in the comment but never tiers it. |
| `comment` | `true` | Post the report as a PR comment. `false` = summary-only mode (still writes the job summary, sets outputs, and can `fail-on`). |
| `manifest-dir` | `.` | Directory holding the `Cargo.lock` to watch, for monorepos / non-root workspaces (e.g. `backend`). Also point the workflow's `paths:` filter at `<dir>/Cargo.lock`. |
| `sarif-file` | `audit-report.sarif` | Filename (under the runner temp work dir, or an absolute path) for the SARIF 2.1.0 report. |
| `sandbox` | `auto` | Linux kernel build sandbox mode (`auto`, `require`, or `off`). Enforces Landlock + seccomp-bpf + netns on Linux and records unified capability traces. |

</details>

<details>
<summary><strong>Action Outputs &amp; Evidence Contract</strong></summary>

| Output | Description |
|---|---|
| `changed` | Did any crate version change in `Cargo.lock`. |
| `tier` | Highest risk tier: `critical`/`high`/`medium`/`none`. |
| `flagged` | Comma-separated crates with a flagged signal. |
| `build-script-changes` | Count of crates whose build script was added/changed. |
| `advisories` | Count of known RustSec/OSV advisories found. |
| `recommendation` | `auto-merge` (tier none and complete inspection) or `review`. Capped or failed inspection always requires review, without changing risk tiers. |
| `complete` | `true` when all non-ignored changes received build, symbol, source and enabled registry checks within the caps; otherwise `false`. Not a guarantee of detection completeness. |
| `report` | Path to the machine-readable `audit-report.json` evidence file. |
| `sarif` | Path to the SARIF 2.1.0 report (`audit-report.sarif`) mapped to exact `Cargo.lock` lines for GitHub Code Scanning. |

The JSON report includes `complete` and `incomplete_reasons`. Evidence is uploaded even when `fail-on` makes the audit step fail. Explicitly ignored crates do not make an audit incomplete. Disabled registry lanes are intentionally excluded from coverage requirements. An enabled lane that is unavailable or returns malformed data requires review rather than recommending auto-merge; it does not invent a risk tier or make `fail-on` fail without a detected finding. Each crate's JSON `registry_checks` records `checked`, `disabled`, or `unavailable` separately for advisories and provenance. Test fixtures without registry data skip these lanes.

</details>

<details>
<summary><strong>Runner Safety &amp; Kernel Build Sandbox</strong></summary>

Symbol analysis builds dependencies, which executes their `build.rs` scripts and proc-macros. On Linux (`ubuntu-latest`), `scripts/build_crate.sh` splits resolution (`cargo fetch` outside the sandbox, without compiling or running untrusted code) from compilation (`cargo build --offline` inside `rust-symbol-audit sandbox-trace`):

- **Landlock LSM** (ABI v1..v6+): confines filesystem writes to the probe workdir and shared target dir, mounts `$CARGO_HOME`, `$RUSTUP_HOME`, and system paths read-only, denies TCP bind/connect at ABI >= 4, and scopes IPC at ABI >= 6.
- **seccomp-bpf** (`PR_SET_NO_NEW_PRIVS` + `SECCOMP_MODE_FILTER`): verifies syscall architecture, blocks `io_uring_setup`/`ptrace`/raw sockets and `AF_UNIX` `SOCK_DGRAM` creation, denies `connect`, `sendmmsg`, and non-netlink `bind`/`sendto`/`sendmsg` (covering IPv4, IPv6, pathname/abstract `AF_UNIX`, `AF_PACKET`, and `AF_VSOCK`) with `EACCES`, and traces `execve`, network, and write-intent syscalls.
- **Unprivileged `CLONE_NEWUSER | CLONE_NEWNET`** when permitted by the host kernel.
- **Allowlisted env + canary credentials**: forwards only a minimal allowlist of non-secret host environment variables (dropping `SSH_AUTH_SOCK`, `DOCKER_HOST`, `DBUS_*`, and host tokens), places synthetic credential files in a temporary `$HOME` watched via `inotify`, and injects synthetic canary env tokens.

Observed `build.rs` and proc-macro activity is recorded in the unified schema v1 JSON capability trace (`{ schema, exec, net, cred_read, fs_write, blocked, sandbox }`, shared with `npm-script-lens`) and surfaced in the PR comment, `audit-report.json`, and SARIF (`RSA/sandbox-net`, `RSA/sandbox-cred-read`, `RSA/sandbox-fs-escape`, `RSA/sandbox-exec`).

Sandboxing is enforced automatically on Linux (`sandbox: auto`, failing closed if the kernel lacks Landlock or seccomp-bpf unless `--allow-unsandboxed` / `sandbox: off` is set). Set `sandbox: require` (`--sandbox`) to fail closed on non-Linux hosts as well. Still use disposable, unprivileged runners, avoid exposing secrets to the audit job, and never run untrusted dependency changes with `pull_request_target` privileges.

</details>

<details>
<summary><strong>Suppressing False Positives (<code>.rust-symbol-audit.toml</code>)</strong></summary>

See [`examples/rust-symbol-audit.toml`](examples/rust-symbol-audit.toml):

```toml
ignore_crates = ["libc", "windows-sys"]     # never flag these

[allow]
reqwest = ["TcpStream", "hyper", "rustls"]  # suppress these findings for this crate
```

`ignore`/`allow` silence a signal forever; the **ledger** signs off one version at a time (and still surfaces future advisories). Use `allow` for "this crate is allowed this capability always", the ledger for "I reviewed exactly this version".

Invalid TOML or invalid allow/review regexes never count as approval. The audit preserves unsuppressed findings, sets `complete=false`, and recommends `review`. The report's `incomplete_reasons` describes the problem; `config.log` in the audit work directory contains parser and regex diagnostics. A valid rule that matches every finding still works as an intentional suppression.

</details>

<details>
<summary><strong>Compliance / SLSA Evidence &amp; GitHub Code Scanning (SARIF 2.1.0)</strong></summary>

Every run writes `audit-report.json` (overall verdict + every finding, per crate and lane) and `audit-report.sarif` (SARIF 2.1.0 mapped to the exact `[[package]]` line of each flagged crate in `Cargo.lock`), uploading both as a workflow artifact. To surface alerts directly in GitHub Security Code Scanning, pass `steps.audit.outputs.sarif` to `github/codeql-action/upload-sarif@v3`:

```yaml
permissions:
  contents: read
  pull-requests: write
  security-events: write        # upload SARIF to GitHub Code Scanning

jobs:
  audit:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0, persist-credentials: false }
      - id: audit
        uses: booyaka101/rust-symbol-audit@v3
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
      - if: always() && steps.audit.outputs.sarif != ''
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: ${{ steps.audit.outputs.sarif }}
```

</details>

<details>
<summary><strong>Publish Age: Prior Art &amp; What This Adds</strong></summary>

Cooldown is not a new idea and this tool didn't invent it. Dependabot ships a default 3-day cooldown (July 2026), Renovate has `minimumReleaseAge`, [cargo-cooldown](https://crates.io/crates/cargo-cooldown) exists, and Cargo's own [RFC 3923 min-publish-age](https://rust-lang.github.io/rfcs/3923-cargo-min-publish-age.html) is stabilizing: the stabilization PR (rust-lang/cargo#17335, tracking issue #17009) is in final comment period with disposition-merge, so it lands in a coming release, and the Cargo team has said they're considering enabling it by default. Treat that as the real fix for the resolution side.

What none of them cover is the same carve-out. They all act at *resolution* time, and the RFC is explicit that the resolver ignores too-young versions "unless they already exist in the `Cargo.lock` file". A version already pinned in the diff you're reviewing is exactly that case: it arrived in a bot's PR or a teammate's branch, and resolution is over by the time you're looking at it.

What this adds: rust-symbol-audit is a review gate that reads the lockfile diff *after* resolution and emits a merge recommendation, and until 3.3.0 it did so with no idea how old the version was. Now every audited bump carries its publish age, a version inside the `min-publish-age-hours` window is a `high`-tier `fresh-version` finding, and a version crates.io no longer lists at all (the registry's response to a malicious publish, as with `arrayref 0.3.10`) is a `high`-tier `version-not-on-registry` finding. Like advisories and the other provenance findings, **neither can be suppressed by a review-ledger sign-off**; the local suite asserts that property for both.

</details>

<details>
<summary><strong>Local Testing, Capabilities &amp; Limits</strong></summary>

Run the offline suite in Git Bash:

```bash
bash test/run_local.sh      # -> RESULT: 169 passed, 0 failed / ALL GREEN
```

Exercises all five lanes, the ledger ratchet, config suppression, gating, the Dependabot recommendation, and the evidence report offline, using fixtures and mock crates.io / OSV responses (plus one real crates.io bump). See [`TESTING.md`](TESTING.md) for the live-PR checklist.

**Catches well:** a crate that starts directly calling `std::net`/`process`/`fs`; a new or changed **build script** / **proc-macro** (even when the crate won't build as a lib); a **native lib** newly linked; **new crates** in the tree, each with its **build script read** (a download-and-execute `build.rs` in a young or barely-downloaded crate is the `arrayref`/`proc-macro1` shape); a **publisher/repo/yank** change; a version **younger than the review window** or **deleted from crates.io** (the arrayref-incident shapes); a **known advisory** on the new version.

**Misses / limits (inherent to static analysis):** capability via generics never instantiated in the crate's own rlib, or via an unchanged dependency; runtime behavior (the symbol lane reads surface; kernel tracing runs on Linux probe builds); crates that can't build standalone (symbol lane only; other lanes still apply); network lanes need connectivity and retain other findings offline while requiring review when enabled data is unavailable. Tune noise with the config + ledger.

**Distribution:** published on the **[GitHub Marketplace](https://github.com/marketplace/actions/rust-symbol-audit)** (Security category) under the [MIT License](LICENSE).

</details>
