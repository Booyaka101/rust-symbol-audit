# Testing rust-symbol-audit

Two levels of verification: the **local suite** (already passing on this machine)
and the **live GitHub Action** (for the owner to run in a real repo).

---

## 1. Local suite — no GitHub, no network required (except one crates.io fetch)

### Prerequisites (all present on this dev box)
- `rustup` / `cargo` (any toolchain ≥ 1.59; v0 mangling is forced explicitly).
- `rustfilt`:  `cargo install rustfilt`
- A symbol lister:
  - Linux/macOS: GNU `nm` (usually already installed).
  - Windows: `rustup component add llvm-tools` provides `llvm-nm.exe`, which
    `test/run_local.sh` auto-detects from the toolchain sysroot.
- Python 3.10+ (used only by the local `test/test_*.py` regression harness, not by the GitHub Action runtime).

### Run
In **Git Bash** (not PowerShell — these are bash scripts):

```bash
cd /d/Repos/ideas/rust-symbol-audit
bash test/run_local.sh
```

Expected result: **`RESULT: 169 passed, 0 failed` / `ALL GREEN`**.
The suite runs `cargo test --locked` (3 unit + 8 CLI tests) plus the Python
scanner and pipeline regressions (37 unittest cases, 2 Linux-only skipped on
Windows). Run the Python suite alone with
`python3 -m unittest discover -s test -p 'test_*.py'`. They exercise literal
and nested-comment handling, lockfile additions, non-crates.io source filtering,
parallel versions, Cargo build-script rules, incomplete audit recommendations,
evidence isolation, HTTP 404 vs 5xx/429 provenance status handling, and artifact
identity. Suppression regressions cover malformed config/ledger/vet TOML, invalid
regexes (including empty finding sets), preserved `fail-on` gates, intentional
valid suppressions, and reruns with disabled registry lanes. Pipeline tests use
the local fixture crates and toolchain.

The deeper review cases cover rooted cargo-vet delta chains and criteria,
violation exclusions, malformed registry data and withdrawn advisories,
review-helper string round trips, and paginated author-scoped sticky comments.
These tests do not post a live GitHub comment.

### What each test proves
| Test | Proves | Acceptance |
|---|---|---|
| A | Build old+new fixture, diff symbols, a bump gaining `std::net::TcpStream` + `Command` tiers **critical**; the two versions stay apart in the shared target dir | #3, #6 |
| B | `parse_lockdiff.sh` emits the bump row on a real git repo; a no-change diff → `changed=false`, empty TSV | #1, #4 |
| C | Full pipeline `parse → run_audit → post_comment` (dry-run) produces a Markdown comment with a symbol table naming the crate | #1, #2 |
| D | `build_crate.sh` fetches & builds **real crates.io versions** (`once_cell` 1.19.0 → 1.20.2) and the whole single-crate bump runs in **~2 s** | #5 |
| E | Compile-time lane flags a newly-added **`build.rs`** that shells out (`netcap` 0.2.0 → 0.3.0) as **critical** — even though the bump adds **zero** new rlib symbols | new |
| F | Compile-time lane flags a crate switching to **`proc-macro = true`** (`procm` 0.1.0 → 0.2.0) as **high** | new |
| G | `.rust-symbol-audit.toml` `ignore_crates` drops a crate to `tier=none`; `[allow]` regexes suppress the critical symbols | new |
| H | Dependency-tree diff detects a crate (`reqwest`) newly pulled into the resolved tree | new |
| I | `fail-on: critical` makes the run exit non-zero (comment still posted) on a critical bump; `fail-on: none` stays advisory | new |
| J | The PR comment carries the hidden sticky-comment marker used to update it in place | new |
| K | **Review-ledger ratchet**: signing off `netcap` 0.2.0 drops the overall tier to `none` with a "reviewed ✅" badge | new |
| L | A stale sign-off does **not** hide a provenance change — publisher swap still tiers **high** | new |
| M | `provenance.sh` detects a publisher change against a mock crates.io response | new |
| N | `advisories.sh` detects a RustSec/OSV advisory against a mock OSV response | new |
| O | Dependabot triage: risky bump → `recommendation=review` + bot banner; clean bump → `auto-merge` | new |
| P | `audit-report.json` evidence file is well-formed with the verdict + per-crate findings | new |
| Q | The comment shows the **actual build.rs code** (not just "it changed") in a `<details>` block | new |
| R | `read_reviews.py` normalizes whole-version (`ALL`) vs per-capability (`ACCEPT`) sign-offs | new |
| Y | A crate whose old version carries **zero v0 symbols** (`facade` 0.1.0, the `thiserror` shape) still gets diffed, so a bump that gains `TcpStream` + `Command` tiers **critical** instead of coming back clean | #14 |
| Z | `fresh-version`: a version published 41 minutes ago tiers **high**, renders its age inline, flips the recommendation to review, and is not hidden by a sign-off; `min-publish-age-hours=0` restores the old tier and keeps the note | 3.3.0 |
| AA | A years-old version gets a **none**-tier age note and nothing else | 3.3.0 |
| AB | `version-not-on-registry`: a version crates.io no longer lists tiers **high** (the `arrayref 0.3.10` shape), including for newly-added crates, and survives a sign-off | 3.3.0 |
| AC | The offline / disabled provenance path emits exactly the `provenance-unknown` note, byte-identical, and manufactures no publish age | 3.3.0 |
| AD | **The 2026-08-20 arrayref shape**: an audited crate whose lib source is byte-identical across the bump, adding one dependency whose `build.rs` downloads and executes a payload, tiers **critical** end to end, renders the excerpt inline, and offers the dependency sign-off snippet | 3.4.0 |
| AE | A new dependency whose `build.rs` only shells out to rustc (the `proc-macro2`/`serde`/`libc` shape) stays a **none**-tier note; signing off the **dependency** suppresses the finding, signing off the **audited crate** does not | 3.4.0 |
| AF | New-dep edge cases: offline degrades a downloader script to **medium** rather than clearing it, and a dependency with no extracted source (path/git/workspace member) is a **logged skip**, never a silent pass | 3.4.0 |
| AG | **Typosquat**: a brand-new, barely-downloaded crate one edit from one already in the tree (`pm2lke` beside `pm2like`) tiers **high** with **no build script at all**, naming the crate it shadows; the same near-miss when **established** is a note, not an alarm (the `sha1`/`sha2` case); a separator-only variant is never a squat, since crates.io cannot host both | 3.4.0 |
| AH | A `build.rs` whose only alarming token is a **URL in a comment** (`urlnote`, the `icu_*_data` shape) is **high**, not critical, and is still reported as an added build script; a script that genuinely shells out stays **critical**; `code_scan.py` emits LF only | 3.5.0 |
| AI | A **newly-added** crate (empty old version) now gets a dependency lane and its downloader dependency is caught end to end; a dependency the repo **already had** is not re-reported as new | 3.5.0 |
| AJ | A new dependency with **no source repository** is **high** when young or barely downloaded, and a note when established (the `serde_regex` shape) | 3.5.0 |
| AO | `parse_lockdiff.sh` filters workspace/path, `git+...`, and alternate-registry bumps to `skipped_non_registry.tsv` while emitting crates.io bumps and keeping all pre-PR names in `base_pkgs.tsv` | 3.11.0 |
| AP | `source-diff` via `inspect_source.sh` and `run_audit.sh` catches added `.so` binaries and modified `.c` build inputs even when `build.rs` is unchanged, keeps `README.md` silent, and pins SARIF rules to exact `Cargo.lock` lines | 3.11.0 |
| AQ | `provenance.sh` HTTP 404 sentinel (`<crate>.404`) emits unsuppressible `high` `crate-not-on-registry` with `provenance_status=checked` | 3.11.0 |

`test/fixtures/netcap-0.1.0` (pure compute) vs `netcap-0.2.0` (adds
`TcpStream::connect` + `Command::spawn`) is the "real version bump that gains
std::net usage" test case, built through the real toolchain.

### Verify a specific claim by hand
```bash
# Build the "malicious" fixture and see the raw v0 symbols demangle:
NM="$(rustc --print sysroot)/lib/rustlib/$(rustc -vV | sed -n 's/host: //p')/bin/llvm-nm"   # or just: nm
WORK=/d/tmp/probe; rm -rf "$WORK"; mkdir -p "$WORK"; cd "$WORK"
cargo init --lib --name probe -q
echo 'netcap = { path = "D:/Repos/ideas/rust-symbol-audit/test/fixtures/netcap-0.2.0" }' >> Cargo.toml
RUSTFLAGS="-C symbol-mangling-version=v0" cargo build --release -q
RLIB=$(find target/release/deps -name 'libnetcap-*.rlib' | head -1)
"$NM" "$RLIB" | awk '{print $NF}' | grep '^_R' | rustfilt | grep -iE 'TcpStream|Command'
# -> <std::process::Command>::spawn ,  <...TcpStream>::connect::inner , ...
```

---

## 2. Live GitHub Action — run this in a real repo (owner's step)

The local suite proves everything except the final `gh pr comment` POST, which
needs a real PR. Do this once to confirm the Marketplace-facing behavior.

### Option A — test inside this action's own repo (fastest)
1. Create a GitHub repo and push this project to it (root contains `action.yml`).
2. Add a tiny Rust crate that depends on something, so it has a `Cargo.lock`.
   The simplest self-contained demo:
   ```bash
   mkdir demo && cd demo
   cargo init --lib --name demo -q
   echo 'netcap = { path = "../test/fixtures/netcap-0.1.0" }' >> Cargo.toml
   cargo generate-lockfile
   git add -A && git commit -m "demo base with netcap 0.1.0"
   ```
   > Path-deps don't hit crates.io; for a truer test use a published crate, e.g.
   > pin `once_cell = "=1.19.0"`, commit the lockfile, then bump to `=1.20.2`.
3. Add `.github/workflows/pr-audit.yml` from
   [`examples/pr-audit.yml`](examples/pr-audit.yml), but point `uses:` at `./`.
4. Open a PR that **bumps the dependency** in `demo/Cargo.toml` and regenerates
   `demo/Cargo.lock` (change `netcap-0.1.0` → `netcap-0.2.0`, or `once_cell`
   `=1.19.0` → `=1.20.2`). Note: the action diffs the repo-root `Cargo.lock`; if
   your lockfile lives in `demo/`, run the action from that dir or move the demo
   crate to the repo root.
5. Confirm the Action run is green and a **capability-diff comment** appears on the
   PR. A `netcap` 0.1.0→0.2.0 bump must show a 🔴 CRITICAL table.

### Option B — drop it into a real existing Rust repo
1. Push this action to a repo, tag it (e.g. `v3`).
2. In the target repo add `.github/workflows/pr-audit.yml` with
   `uses: booyaka101/rust-symbol-audit@v3` and `permissions: pull-requests: write`.
3. Open a PR that bumps a dependency (`cargo update -p <crate> --precise <ver>`
   then commit `Cargo.lock`). The comment should appear within a few minutes.

### Checklist for the live run
- [ ] Action completes green on a one-dependency bump PR. *(acc #1)*
- [ ] A PR comment is posted containing a table of added symbols. *(acc #2)*
- [ ] A dep that gains `std::net::TcpStream` is tiered **critical**. *(acc #3)*
- [ ] A PR that does **not** change `Cargo.lock` → job is skipped / exits 0 with
      no comment. *(acc #4)*  (The `paths: ["Cargo.lock"]` filter also gates this.)
- [ ] A single-crate bump finishes well under 4 minutes. *(acc #5)*
- [ ] **Sticky comment**: push a second commit to the PR → the *same* comment is
      updated, not a new one posted. *(v2)*
- [ ] **Ratchet**: sign the version off (paste the comment's snippet into
      `.rust-symbol-audit/reviews.toml`, or run `scripts/review.sh`), push → the
      next run shows "reviewed ✅" and drops the tier. *(v3, ledger)*
- [ ] **Network lanes** *(v3, live-only — mocked in the local suite)*: on a real
      crates.io bump the comment includes any OSV/RustSec **advisory** and, if the
      publisher/repo/yank changed, a **provenance** finding. Try a crate+version
      with a known RustSec advisory to confirm the advisory lane fires.
- [ ] **Evidence artifact**: the run uploads `rust-symbol-audit-report` containing
      `audit-report.json`. *(v3)*

### Gotchas
- **`fetch-depth: 0`** in `actions/checkout` (or at least a fetch of `base.sha`) —
  the action best-effort-fetches the base commit, but full history removes doubt.
- **`permissions: pull-requests: write`** — without it `gh pr comment` gets 403.
- The action installs `rustfilt` via `cargo install` on first run (~30–60 s),
  cached thereafter by the `actions/cache` step.
- **Network lanes**: provenance (crates.io) and advisories (OSV.dev) need outbound
  HTTPS. They degrade gracefully (a "unavailable" note, tier none) if the runner
  is offline; disable with `check-provenance`/`check-advisories: "false"`.
