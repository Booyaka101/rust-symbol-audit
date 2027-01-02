#[cfg(any(target_os = "linux", test))]
use std::collections::BTreeMap;
#[cfg(target_os = "linux")]
use std::collections::HashSet;
use std::env;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(any(target_os = "linux", test))]
use std::path::Component;
use std::path::Path;
#[cfg(target_os = "linux")]
use std::path::PathBuf;

use serde_json::{json, Value};

use crate::util::{write_file_lf, write_stdout_lf};

#[cfg(target_os = "linux")]
pub const SCHEMA_VERSION: i64 = 1;
#[cfg(target_os = "linux")]
pub const MAX_EVENTS: usize = 500;
#[cfg(target_os = "linux")]
pub const MAX_SCAN_FILE_BYTES: usize = 1024 * 1024;
#[cfg(target_os = "linux")]
pub const MAX_SCANNED_FILES: usize = 200;

#[cfg(target_os = "linux")]
pub const CANARY_ENV_NAMES: &[&str] = &[
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "NPM_AUTH_TOKEN",
    "GITHUB_TOKEN",
    "GH_TOKEN",
    "GITLAB_TOKEN",
    "CI_JOB_TOKEN",
    "CARGO_REGISTRY_TOKEN",
    "AWS_SECRET_ACCESS_KEY",
    "AWS_SESSION_TOKEN",
    "OPENAI_API_KEY",
    "ANTHROPIC_API_KEY",
];

// Allowlist of non-secret host environment variables forwarded to the sandboxed
// child. Everything else (secrets, SSH_AUTH_SOCK, DOCKER_HOST, DBUS_*, etc.) is
// dropped by default; callers pass extra variables explicitly via `--env`.
#[cfg(any(target_os = "linux", test))]
pub const ALLOWED_ENV_EXACT: &[&str] = &[
    "PATH",
    "LANG",
    "LANGUAGE",
    "TZ",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "FORCE_COLOR",
    "CI",
    "USER",
    "LOGNAME",
    "SHELL",
    "NODE_ENV",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "CC",
    "CXX",
    "AR",
    "LD",
    "RANLIB",
    "CFLAGS",
    "CXXFLAGS",
    "LDFLAGS",
    "CPPFLAGS",
    "MAKE",
    "PKG_CONFIG",
    "PKG_CONFIG_PATH",
    "PKG_CONFIG_LIBDIR",
    "RUSTFLAGS",
    "RUSTC",
    "CARGO",
    "CARGO_TERM_COLOR",
    "CARGO_BUILD_JOBS",
];

#[cfg(any(target_os = "linux", test))]
pub const ALLOWED_ENV_PREFIXES: &[&str] = &["LC_"];

#[cfg(target_os = "linux")]
pub const CANARY_FILES: &[(&str, &str)] = &[
    (".npmrc", "//registry.npmjs.org/:_authToken={tok}\n"),
    (".yarnrc.yml", "npmAuthToken: {tok}\n"),
    (
        ".netrc",
        "machine api.github.com login canary password {tok}\n",
    ),
    (".git-credentials", "https://canary:{tok}@github.com\n"),
    (
        ".aws/credentials",
        "[default]\naws_access_key_id = AKIACANARY0000000000\naws_secret_access_key = {tok}\n",
    ),
    (
        ".ssh/id_rsa",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{tok}\n-----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        ".ssh/id_ed25519",
        "-----BEGIN OPENSSH PRIVATE KEY-----\n{tok}\n-----END OPENSSH PRIVATE KEY-----\n",
    ),
    (
        ".docker/config.json",
        "{{\"auths\":{{\"https://index.docker.io/v1/\":{{\"auth\":\"{tok}\"}}}}}}\n",
    ),
    (
        ".kube/config",
        "apiVersion: v1\nkind: Config\nusers:\n- name: canary\n  user:\n    token: {tok}\n",
    ),
    (
        ".config/gh/hosts.yml",
        "github.com:\n  oauth_token: {tok}\n  user: canary\n",
    ),
    (".cargo/credentials.toml", "[registry]\ntoken = \"{tok}\"\n"),
];

#[cfg(target_os = "linux")]
pub const DEFAULT_RO_PATHS: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/lib32", "/etc", "/proc", "/sys", "/opt", "/dev",
];

#[cfg(any(target_os = "linux", test))]
pub const DEV_RW_PATHS: &[&str] = &[
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/urandom",
    "/dev/random",
];

#[derive(Debug, Default)]
pub struct SandboxArgs {
    pub probe: bool,
    pub workdir: String,
    pub ro_paths: Vec<String>,
    pub rw_paths: Vec<String>,
    pub extra_env: Vec<String>,
    pub timeout_secs: f64,
    pub trace_out: Option<String>,
    pub stdout_path: Option<String>,
    pub stderr_path: Option<String>,
    pub propagate_exit: bool,
    pub require_netns: bool,
    pub command: Vec<String>,
}

fn take_opt_value(
    args: &[String],
    idx: &mut usize,
    inline: Option<&str>,
    flag: &str,
) -> Result<String, String> {
    if let Some(v) = inline {
        return Ok(v.to_string());
    }
    *idx += 1;
    args.get(*idx)
        .cloned()
        .ok_or_else(|| format!("sandbox-trace: option {flag} requires a value"))
}

pub fn parse_args(raw: &[String]) -> Result<SandboxArgs, String> {
    let mut out = SandboxArgs {
        workdir: ".".to_string(),
        timeout_secs: 30.0,
        ..Default::default()
    };
    let mut i = 0;
    while i < raw.len() {
        let arg = &raw[i];
        if arg == "--" {
            out.command = raw[i + 1..].to_vec();
            break;
        }
        if !arg.starts_with('-') || arg == "-" {
            out.command = raw[i..].to_vec();
            break;
        }
        let (flag, inline) = match arg.split_once('=') {
            Some((f, v)) => (f, Some(v)),
            None => (arg.as_str(), None),
        };
        match flag {
            "--probe" => out.probe = true,
            "--propagate-exit" => out.propagate_exit = true,
            "--require-netns" => out.require_netns = true,
            "--workdir" => out.workdir = take_opt_value(raw, &mut i, inline, flag)?,
            "--ro-path" => out
                .ro_paths
                .push(take_opt_value(raw, &mut i, inline, flag)?),
            "--rw-path" => out
                .rw_paths
                .push(take_opt_value(raw, &mut i, inline, flag)?),
            "--env" => out
                .extra_env
                .push(take_opt_value(raw, &mut i, inline, flag)?),
            "--trace-out" => out.trace_out = Some(take_opt_value(raw, &mut i, inline, flag)?),
            "--stdout" => out.stdout_path = Some(take_opt_value(raw, &mut i, inline, flag)?),
            "--stderr" => out.stderr_path = Some(take_opt_value(raw, &mut i, inline, flag)?),
            "--timeout" => {
                let s = take_opt_value(raw, &mut i, inline, flag)?;
                let val: f64 = s
                    .parse()
                    .map_err(|_| format!("sandbox-trace: invalid --timeout value '{s}'"))?;
                if !val.is_finite() {
                    return Err(format!("sandbox-trace: invalid --timeout value '{s}'"));
                }
                out.timeout_secs = val;
            }
            other => return Err(format!("sandbox-trace: unknown option '{other}'")),
        }
        i += 1;
    }
    Ok(out)
}

#[cfg(any(target_os = "linux", test))]
pub fn norm_path(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    let mut parts: Vec<String> = Vec::new();
    let is_abs = path.starts_with('/');
    for comp in Path::new(path).components() {
        match comp {
            Component::RootDir => {}
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = parts.last() {
                    if last != ".." {
                        parts.pop();
                        continue;
                    }
                }
                if !is_abs {
                    parts.push("..".to_string());
                }
            }
            Component::Normal(s) => parts.push(s.to_string_lossy().into_owned()),
            Component::Prefix(p) => parts.push(p.as_os_str().to_string_lossy().into_owned()),
        }
    }
    if is_abs {
        if parts.is_empty() {
            "/".to_string()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_string()
    } else {
        parts.join("/")
    }
}

#[cfg(target_os = "linux")]
pub fn realpath_best_effort(path: &str) -> String {
    if path.is_empty() {
        return String::new();
    }
    match fs::canonicalize(path) {
        Ok(p) => p.to_string_lossy().into_owned(),
        Err(_) => norm_path(path),
    }
}

#[cfg(any(target_os = "linux", test))]
pub fn is_within(path: &str, roots: &[String]) -> bool {
    if path.is_empty() {
        return false;
    }
    let norm = norm_path(path);
    for root in roots {
        let r = norm_path(root);
        if r.is_empty() {
            continue;
        }
        if norm == r {
            return true;
        }
        if r == "/" {
            if norm.starts_with('/') {
                return true;
            }
        } else if norm.len() > r.len()
            && norm.starts_with(&r)
            && norm.as_bytes().get(r.len()) == Some(&b'/')
        {
            return true;
        }
    }
    false
}

#[cfg(any(target_os = "linux", test))]
pub fn is_noise_write(path: &str) -> bool {
    path.is_empty()
        || DEV_RW_PATHS.contains(&path)
        || path == "/dev/tty"
        || path.starts_with("/dev/pts/")
        || path.starts_with("/dev/fd/")
        || path.starts_with("/proc/")
}

#[cfg(any(target_os = "linux", test))]
pub fn is_allowed_env_key(key: &str) -> bool {
    ALLOWED_ENV_EXACT.contains(&key) || ALLOWED_ENV_PREFIXES.iter().any(|p| key.starts_with(p))
}

#[cfg(any(target_os = "linux", test))]
pub fn build_child_env(
    base_env: &[(String, String)],
    canary_home: &str,
    env_tokens: &BTreeMap<String, String>,
    sandbox_tmp: &str,
    extra_env: &[String],
) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for (k, v) in base_env {
        if is_allowed_env_key(k) {
            env.insert(k.clone(), v.clone());
        }
    }
    env.insert("HOME".to_string(), canary_home.to_string());
    env.insert("USERPROFILE".to_string(), canary_home.to_string());
    env.insert(
        "XDG_CONFIG_HOME".to_string(),
        format!("{canary_home}/.config"),
    );
    env.insert("TMPDIR".to_string(), sandbox_tmp.to_string());
    env.insert("TEMP".to_string(), sandbox_tmp.to_string());
    env.insert("TMP".to_string(), sandbox_tmp.to_string());
    for (k, v) in env_tokens {
        env.insert(k.clone(), v.clone());
    }
    for item in extra_env {
        if let Some((k, v)) = item.split_once('=') {
            env.insert(k.to_string(), v.to_string());
        }
    }
    env
}

#[cfg(target_os = "linux")]
pub fn which_in_path(cmd: &str, path_var: Option<&str>) -> Option<PathBuf> {
    if cmd.is_empty() {
        return None;
    }
    if cmd.contains('/') {
        let p = PathBuf::from(cmd);
        return if is_executable_file(&p) {
            Some(p)
        } else {
            None
        };
    }
    let search = path_var?;
    for dir in env::split_paths(search) {
        let cand = dir.join(cmd);
        if is_executable_file(&cand) {
            return Some(cand);
        }
    }
    None
}

#[cfg(target_os = "linux")]
fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        (meta.permissions().mode() & 0o111) != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

#[cfg(target_os = "linux")]
pub fn infer_exec_ro_paths(cmd: &[String], path_var: Option<&str>) -> Vec<String> {
    let Some(first) = cmd.first() else {
        return Vec::new();
    };
    let exe = which_in_path(first, path_var).unwrap_or_else(|| PathBuf::from(first));
    if !exe.exists() {
        return Vec::new();
    }
    let real = fs::canonicalize(&exe).unwrap_or(exe);
    let Some(parent) = real.parent() else {
        return Vec::new();
    };
    let chosen = if parent.file_name().and_then(|n| n.to_str()) == Some("bin") {
        parent.parent().unwrap_or(parent)
    } else {
        parent
    };
    vec![chosen.to_string_lossy().into_owned()]
}

#[cfg(any(target_os = "linux", test))]
pub fn hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

#[cfg(target_os = "linux")]
fn scan_dir_for_canaries(
    dir: &Path,
    scanned: &mut usize,
    blobs: &mut Vec<String>,
) -> std::io::Result<()> {
    if *scanned >= MAX_SCANNED_FILES {
        return Ok(());
    }
    for entry in fs::read_dir(dir)? {
        if *scanned >= MAX_SCANNED_FILES {
            break;
        }
        let Ok(entry) = entry else {
            continue;
        };
        let path = entry.path();
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_dir() {
            if entry.file_name() == ".git" {
                continue;
            }
            let _ = scan_dir_for_canaries(&path, scanned, blobs);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let Ok(meta) = fs::metadata(&path) else {
            continue;
        };
        let len = meta.len() as usize;
        if len == 0 || len > MAX_SCAN_FILE_BYTES {
            continue;
        }
        if let Ok(chunk) = read_bounded(&path, MAX_SCAN_FILE_BYTES) {
            if chunk.windows(7).any(|w| w == b"CANARY_") {
                blobs.push(String::from_utf8_lossy(&chunk).into_owned());
            }
            *scanned += 1;
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn read_bounded(path: &Path, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let file = fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take(limit as u64).read_to_end(&mut buf)?;
    Ok(buf)
}

#[cfg(target_os = "linux")]
pub fn scan_canary_leaks(
    text_blobs: &[String],
    rw_dirs: &[String],
    env_tokens: &BTreeMap<String, String>,
    file_tokens: &BTreeMap<String, String>,
    cred_reads: &mut Vec<Value>,
    seen_creds: &mut HashSet<(String, String)>,
) {
    let mut blobs = text_blobs.to_vec();
    let mut scanned = 0usize;
    for d in rw_dirs {
        let p = Path::new(d);
        if p.is_dir() {
            let _ = scan_dir_for_canaries(p, &mut scanned, &mut blobs);
        }
    }
    let joined = blobs.join("\n");
    if !joined.contains("CANARY_") {
        return;
    }
    for (name, tok) in env_tokens {
        if joined.contains(tok.as_str()) {
            let key = ("env".to_string(), name.clone());
            if seen_creds.insert(key) && cred_reads.len() < MAX_EVENTS {
                cred_reads.push(json!({
                    "kind": "env",
                    "name": name,
                    "via": "canary_leak",
                }));
            }
        }
    }
    for (rel, tok) in file_tokens {
        if joined.contains(tok.as_str()) {
            let key = ("file".to_string(), rel.clone());
            if seen_creds.insert(key) && cred_reads.len() < MAX_EVENTS {
                cred_reads.push(json!({
                    "kind": "file",
                    "name": rel,
                    "via": "canary_leak",
                }));
            }
        }
    }
}

#[cfg(target_os = "linux")]
pub fn is_canary_file(rel: &str) -> bool {
    CANARY_FILES.iter().any(|(name, _)| *name == rel)
}

#[cfg(any(target_os = "linux", test))]
pub fn parse_sockaddr(raw: &[u8]) -> (u16, String, String) {
    const AF_UNIX: u16 = 1;
    const AF_INET: u16 = 2;
    const AF_INET6: u16 = 10;
    const AF_PACKET: u16 = 17;
    const AF_VSOCK: u16 = 40;

    if raw.len() < 2 {
        return (0, "AF_UNSPEC".to_string(), String::new());
    }
    let fam = u16::from_le_bytes([raw[0], raw[1]]);
    if fam == AF_INET && raw.len() >= 8 {
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        let ip = std::net::Ipv4Addr::new(raw[4], raw[5], raw[6], raw[7]);
        return (fam, "AF_INET".to_string(), format!("{ip}:{port}"));
    }
    if fam == AF_INET6 && raw.len() >= 24 {
        let port = u16::from_be_bytes([raw[2], raw[3]]);
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&raw[8..24]);
        let ip = std::net::Ipv6Addr::from(octets);
        return (fam, "AF_INET6".to_string(), format!("[{ip}]:{port}"));
    }
    if fam == AF_UNIX {
        let tail = &raw[2..];
        let target = if tail.first() == Some(&0) && tail.len() > 1 {
            let slice = &tail[1..];
            let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
            format!("@{}", String::from_utf8_lossy(&slice[..end]))
        } else {
            let end = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
            String::from_utf8_lossy(&tail[..end]).into_owned()
        };
        return (fam, "AF_UNIX".to_string(), target);
    }
    if fam == AF_PACKET {
        return (fam, "AF_PACKET".to_string(), "raw-packet".to_string());
    }
    if fam == AF_VSOCK {
        return (fam, "AF_VSOCK".to_string(), "vsock".to_string());
    }
    (fam, format!("AF_{fam}"), String::new())
}

#[cfg(not(target_os = "linux"))]
fn probe_sandbox() -> Value {
    let os = env::consts::OS;
    json!({
        "available": false,
        "os": os,
        "arch": env::consts::ARCH,
        "landlock_abi": 0,
        "landlock_fs": false,
        "landlock_net": false,
        "seccomp": false,
        "netns": false,
        "reason": format!("Linux kernel sandbox requires Linux (current platform: {os})"),
    })
}

#[cfg(not(target_os = "linux"))]
fn run_sandboxed(_args: &SandboxArgs) -> Result<(Value, u8), String> {
    let probe = probe_sandbox();
    let reason = probe["reason"].as_str().unwrap_or("unsupported platform");
    Err(format!("Linux kernel sandbox unavailable: {reason}"))
}

#[cfg(target_os = "linux")]
use crate::sandbox_trace_linux::{probe_sandbox, run_sandboxed};

fn format_pretty_json(value: &Value) -> Result<String, String> {
    let mut s = serde_json::to_string_pretty(value).map_err(|e| e.to_string())?;
    s.push('\n');
    Ok(s)
}

pub fn run(raw: &[String]) -> Result<(), (u8, String)> {
    let args = parse_args(raw).map_err(|e| (2, e))?;
    if args.probe {
        let info = probe_sandbox();
        let text = format_pretty_json(&info).map_err(|e| (2, format!("sandbox-trace: {e}")))?;
        write_stdout_lf(&text).map_err(|e| (2, format!("sandbox-trace: {e}")))?;
        return if info["available"].as_bool() == Some(true) {
            Ok(())
        } else {
            Err((1, String::new()))
        };
    }

    if args.command.is_empty() {
        return Err((
            2,
            "sandbox-trace: no command specified (pass -- <cmd> ...)".to_string(),
        ));
    }

    let (trace, child_rc) = run_sandboxed(&args).map_err(|e| (2, format!("sandbox-trace: {e}")))?;
    let payload = format_pretty_json(&trace).map_err(|e| (2, format!("sandbox-trace: {e}")))?;
    if let Some(ref out_path) = args.trace_out {
        write_file_lf(Path::new(out_path), &payload)
            .map_err(|e| (2, format!("sandbox-trace: {e}")))?;
    } else {
        write_stdout_lf(&payload).map_err(|e| (2, format!("sandbox-trace: {e}")))?;
    }

    if args.propagate_exit && child_rc != 0 {
        Err((child_rc, String::new()))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_args_handles_flags_and_remainder() {
        let raw: Vec<String> = [
            "--workdir",
            "/tmp/w",
            "--rw-path=/tmp/t",
            "--ro-path",
            "/opt/rust",
            "--env",
            "FOO=bar=baz",
            "--timeout",
            "45.5",
            "--propagate-exit",
            "--require-netns",
            "--trace-out",
            "/tmp/out.json",
            "--stdout",
            "/tmp/o",
            "--stderr",
            "/tmp/e",
            "--",
            "cargo",
            "build",
            "--offline",
        ]
        .into_iter()
        .map(String::from)
        .collect();
        let a = parse_args(&raw).unwrap();
        assert_eq!(a.workdir, "/tmp/w");
        assert_eq!(a.rw_paths, vec!["/tmp/t"]);
        assert_eq!(a.ro_paths, vec!["/opt/rust"]);
        assert_eq!(a.extra_env, vec!["FOO=bar=baz"]);
        assert_eq!(a.timeout_secs, 45.5);
        assert!(a.propagate_exit);
        assert!(a.require_netns);
        assert_eq!(a.trace_out.as_deref(), Some("/tmp/out.json"));
        assert_eq!(a.stdout_path.as_deref(), Some("/tmp/o"));
        assert_eq!(a.stderr_path.as_deref(), Some("/tmp/e"));
        assert_eq!(a.command, vec!["cargo", "build", "--offline"]);
    }

    #[test]
    fn path_helpers_and_env_scrub() {
        assert_eq!(norm_path("/a/b/../c/./d"), "/a/c/d");
        assert!(is_within("/tmp/work/sub/file", &["/tmp/work".to_string()]));
        assert!(!is_within("/tmp/work2/file", &["/tmp/work".to_string()]));
        assert!(is_noise_write("/dev/null"));
        assert!(is_noise_write("/dev/fd/5"));
        assert!(is_noise_write("/proc/self/fd/1"));
        assert!(!is_noise_write("/etc/passwd"));

        let base = vec![
            ("PATH".to_string(), "/usr/bin".to_string()),
            ("LC_ALL".to_string(), "C.UTF-8".to_string()),
            ("GITHUB_TOKEN".to_string(), "real-secret".to_string()),
            ("AWS_ACCESS_KEY_ID".to_string(), "real-aws".to_string()),
            (
                "SSH_AUTH_SOCK".to_string(),
                "/tmp/ssh-agent.sock".to_string(),
            ),
            (
                "DOCKER_HOST".to_string(),
                "unix:///var/run/docker.sock".to_string(),
            ),
            (
                "DBUS_SESSION_BUS_ADDRESS".to_string(),
                "unix:path=/run/user/1000/bus".to_string(),
            ),
            (
                "STRIPE_SECRET_KEY".to_string(),
                "sk_live_secret".to_string(),
            ),
            ("RUSTFLAGS".to_string(), "-C opt-level=2".to_string()),
        ];
        let mut tokens = BTreeMap::new();
        tokens.insert("GITHUB_TOKEN".to_string(), "CANARY_GITHUB_1234".to_string());
        let child = build_child_env(
            &base,
            "/tmp/canary",
            &tokens,
            "/tmp/stmp",
            &["X=1=2".into()],
        );
        assert_eq!(child.get("PATH").map(String::as_str), Some("/usr/bin"));
        assert_eq!(child.get("LC_ALL").map(String::as_str), Some("C.UTF-8"));
        assert_eq!(
            child.get("RUSTFLAGS").map(String::as_str),
            Some("-C opt-level=2")
        );
        assert_eq!(
            child.get("GITHUB_TOKEN").map(String::as_str),
            Some("CANARY_GITHUB_1234")
        );
        assert!(!child.contains_key("AWS_ACCESS_KEY_ID"));
        assert!(!child.contains_key("SSH_AUTH_SOCK"));
        assert!(!child.contains_key("DOCKER_HOST"));
        assert!(!child.contains_key("DBUS_SESSION_BUS_ADDRESS"));
        assert!(!child.contains_key("STRIPE_SECRET_KEY"));
        assert_eq!(child.get("HOME").map(String::as_str), Some("/tmp/canary"));
        assert_eq!(child.get("TMPDIR").map(String::as_str), Some("/tmp/stmp"));
        assert_eq!(child.get("X").map(String::as_str), Some("1=2"));
    }

    #[test]
    fn parse_sockaddr_decodes_families() {
        // AF_INET 93.184.216.34:443
        let v4 = [2, 0, 0x01, 0xbb, 93, 184, 216, 34, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            parse_sockaddr(&v4),
            (2, "AF_INET".to_string(), "93.184.216.34:443".to_string())
        );
        // AF_INET6 [::1]:8080
        let mut v6 = [0u8; 28];
        v6[0] = 10;
        v6[2..4].copy_from_slice(&8080u16.to_be_bytes());
        v6[23] = 1;
        assert_eq!(
            parse_sockaddr(&v6),
            (10, "AF_INET6".to_string(), "[::1]:8080".to_string())
        );
        // AF_UNIX abstract socket
        let mut ux = vec![1, 0, 0];
        ux.extend_from_slice(b"dbus-test\0");
        assert_eq!(
            parse_sockaddr(&ux),
            (1, "AF_UNIX".to_string(), "@dbus-test".to_string())
        );
        // AF_UNIX pathname socket
        let mut up = vec![1, 0];
        up.extend_from_slice(b"/run/systemd/resolve/io.systemd.Resolve\0");
        assert_eq!(
            parse_sockaddr(&up),
            (
                1,
                "AF_UNIX".to_string(),
                "/run/systemd/resolve/io.systemd.Resolve".to_string()
            )
        );
        assert_eq!(hex_lower(&[0x0a, 0xff]), "0aff");
    }
}
