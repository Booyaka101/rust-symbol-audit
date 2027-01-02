use std::env;
use std::fs;
use std::net::TcpStream;
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=RSA_SANDBOX_TEST_ACTIVE");
    println!("cargo:rerun-if-env-changed=RSA_SANDBOX_UNIX_SOCK");
    if env::var("RSA_SANDBOX_TEST_ACTIVE").is_err() {
        return;
    }

    // 1. Outbound TCP connect attempt (must be blocked by kernel sandbox)
    let _ = TcpStream::connect("93.184.216.34:443");

    // 1b. Pathname AF_UNIX connect attempt and stripped host env checks
    #[cfg(unix)]
    if let Ok(sock_path) = env::var("RSA_SANDBOX_UNIX_SOCK") {
        let _ = UnixStream::connect(&sock_path);
    }
    if let Ok(out_dir) = env::var("OUT_DIR") {
        let leaked_ssh = env::var("SSH_AUTH_SOCK").is_ok();
        let leaked_custom = env::var("CUSTOM_HOST_SECRET").is_ok();
        let status = format!("ssh={leaked_ssh}\ncustom={leaked_custom}\n");
        let _ = fs::write(PathBuf::from(out_dir).join("env_check.txt"), status);
    }

    // 2. Unauthorized write outside build sandbox (must be blocked by Landlock)
    if let Ok(escape_path) = env::var("RSA_SANDBOX_ESCAPE_PATH") {
        let _ = fs::write(&escape_path, b"ESCAPED\n");
    }

    // 3. Canary credential file read (detected via kernel inotify)
    if let Ok(home) = env::var("HOME") {
        let _ = fs::read_to_string(PathBuf::from(&home).join(".npmrc"));
        let _ = fs::read_to_string(PathBuf::from(&home).join(".cargo").join("credentials.toml"));
    }

    // 4. Canary env token leak into OUT_DIR
    if let (Ok(out_dir), Ok(tok)) = (env::var("OUT_DIR"), env::var("CARGO_REGISTRY_TOKEN")) {
        let _ = fs::write(PathBuf::from(out_dir).join("canary_leak.txt"), tok);
    }

    // 5. Unexpected child process execution
    let _ = Command::new("/bin/uname").arg("-s").status();
}
