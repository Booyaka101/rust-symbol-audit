use std::collections::{BTreeMap, HashMap, HashSet};
use std::env;
use std::ffi::{CStr, CString, OsStr};
use std::fs;
use std::io::{self, Read};
use std::mem;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::io::RawFd;
use std::path::Path;
use std::ptr;
use std::time::{Duration, Instant};

use serde_json::{json, Value};

use crate::sandbox_trace::{
    build_child_env, hex_lower, infer_exec_ro_paths, is_canary_file, is_noise_write, is_within,
    realpath_best_effort, scan_canary_leaks, which_in_path, SandboxArgs, CANARY_ENV_NAMES,
    CANARY_FILES, DEFAULT_RO_PATHS, DEV_RW_PATHS, MAX_EVENTS, MAX_SCAN_FILE_BYTES, SCHEMA_VERSION,
};

// Linux kernel UAPI constants verified against x86_64/aarch64 headers.
const PR_SET_NO_NEW_PRIVS: libc::c_int = 38;
const PR_SET_SECCOMP: libc::c_int = 22;
const SECCOMP_MODE_FILTER: libc::c_ulong = 2;

const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const SECCOMP_RET_TRACE: u32 = 0x7FF0_0000;
const SECCOMP_RET_ALLOW: u32 = 0x7FFF_0000;

const SECCOMP_GET_ACTION_AVAIL: libc::c_uint = 2;

const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JSET: u16 = 0x40;
const BPF_AND: u16 = 0x50;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: libc::c_int = 1;

const LL_FS_EXECUTE: u64 = 1 << 0;
const LL_FS_WRITE_FILE: u64 = 1 << 1;
const LL_FS_READ_FILE: u64 = 1 << 2;
const LL_FS_READ_DIR: u64 = 1 << 3;
const LL_FS_REMOVE_DIR: u64 = 1 << 4;
const LL_FS_REMOVE_FILE: u64 = 1 << 5;
const LL_FS_MAKE_CHAR: u64 = 1 << 6;
const LL_FS_MAKE_DIR: u64 = 1 << 7;
const LL_FS_MAKE_REG: u64 = 1 << 8;
const LL_FS_MAKE_SOCK: u64 = 1 << 9;
const LL_FS_MAKE_FIFO: u64 = 1 << 10;
const LL_FS_MAKE_BLOCK: u64 = 1 << 11;
const LL_FS_MAKE_SYM: u64 = 1 << 12;
const LL_FS_REFER: u64 = 1 << 13;
const LL_FS_TRUNCATE: u64 = 1 << 14;

const LL_NET_BIND_TCP: u64 = 1 << 0;
const LL_NET_CONNECT_TCP: u64 = 1 << 1;

const LL_SCOPE_ABSTRACT_UNIX_SOCKET: u64 = 1 << 0;
const LL_SCOPE_SIGNAL: u64 = 1 << 1;

const LL_FS_FILE_ONLY: u64 = LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE;
const LL_FS_RO_DIR: u64 = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR;
const LL_FS_RO_FILE: u64 = LL_FS_EXECUTE | LL_FS_READ_FILE;

const WRITE_OPEN_MASK: u32 = (libc::O_WRONLY | libc::O_RDWR | libc::O_CREAT | libc::O_TRUNC) as u32;
const AT_FDCWD_U32: u32 = (-100i32) as u32;

const PTRACE_O_TRACEFORK: libc::c_ulong = 0x0000_0002;
const PTRACE_O_TRACEVFORK: libc::c_ulong = 0x0000_0004;
const PTRACE_O_TRACECLONE: libc::c_ulong = 0x0000_0008;
const PTRACE_O_TRACEEXEC: libc::c_ulong = 0x0000_0010;
const PTRACE_O_TRACESECCOMP: libc::c_ulong = 0x0000_0080;
const PTRACE_O_EXITKILL: libc::c_ulong = 0x0010_0000;

const PTRACE_EVENT_FORK: i32 = 1;
const PTRACE_EVENT_VFORK: i32 = 2;
const PTRACE_EVENT_CLONE: i32 = 3;
const PTRACE_EVENT_EXEC: i32 = 4;
const PTRACE_EVENT_SECCOMP: i32 = 7;

const NT_PRSTATUS: libc::c_int = 1;
#[cfg(target_arch = "aarch64")]
const NT_ARM_SYSTEM_CALL: libc::c_int = 0x404;

const AF_UNIX_U16: u16 = 1;
const AF_INET_U16: u16 = 2;
const AF_INET6_U16: u16 = 10;
const AF_NETLINK_U16: u16 = 16;
const AF_PACKET_U16: u16 = 17;
const AF_VSOCK_U16: u16 = 40;
const SOCK_DGRAM_U32: u32 = 2;
const SOCK_RAW_U32: u32 = 3;

const TAG_EXECVE: u32 = 1;
const TAG_EXECVEAT: u32 = 2;
const TAG_CONNECT: u32 = 3;
const TAG_BIND: u32 = 4;
const TAG_SENDTO: u32 = 5;
const TAG_SENDMSG: u32 = 6;
const TAG_SOCKET: u32 = 7;
const TAG_OPENAT: u32 = 8;
const TAG_OPEN: u32 = 9;
const TAG_CREAT: u32 = 10;
const TAG_OPENAT2: u32 = 11;
const TAG_UNLINKAT: u32 = 12;
const TAG_UNLINK: u32 = 13;
const TAG_RENAME: u32 = 14;
const TAG_RENAMEAT: u32 = 15;
const TAG_RENAMEAT2: u32 = 16;
const TAG_MKDIR: u32 = 17;
const TAG_MKDIRAT: u32 = 18;
const TAG_SENDMMSG: u32 = 19;
const TAG_SOCKETPAIR: u32 = 20;

#[derive(Clone, Copy)]
struct ArchSyscalls {
    name: &'static str,
    audit_arch: u32,
    landlock_create_ruleset: libc::c_long,
    landlock_add_rule: libc::c_long,
    landlock_restrict_self: libc::c_long,
    seccomp: libc::c_long,
    process_vm_readv: libc::c_long,
    execve: u32,
    execveat: u32,
    socket: u32,
    socketpair: u32,
    connect: u32,
    bind: u32,
    sendto: u32,
    sendmsg: u32,
    sendmmsg: u32,
    openat: u32,
    open: Option<u32>,
    creat: Option<u32>,
    openat2: u32,
    unlinkat: u32,
    unlink: Option<u32>,
    rename: Option<u32>,
    renameat: u32,
    renameat2: u32,
    mkdir: Option<u32>,
    mkdirat: u32,
    io_uring_setup: u32,
    ptrace: u32,
    process_vm_writev: u32,
}

#[cfg(target_arch = "x86_64")]
const ARCH_SC: Option<ArchSyscalls> = Some(ArchSyscalls {
    name: "x86_64",
    audit_arch: 0xC000_003E,
    landlock_create_ruleset: 444,
    landlock_add_rule: 445,
    landlock_restrict_self: 446,
    seccomp: 317,
    process_vm_readv: 310,
    execve: 59,
    execveat: 322,
    socket: 41,
    socketpair: 53,
    connect: 42,
    bind: 49,
    sendto: 44,
    sendmsg: 46,
    sendmmsg: 307,
    openat: 257,
    open: Some(2),
    creat: Some(85),
    openat2: 437,
    unlinkat: 263,
    unlink: Some(87),
    rename: Some(82),
    renameat: 264,
    renameat2: 316,
    mkdir: Some(83),
    mkdirat: 258,
    io_uring_setup: 425,
    ptrace: 101,
    process_vm_writev: 311,
});

#[cfg(target_arch = "aarch64")]
const ARCH_SC: Option<ArchSyscalls> = Some(ArchSyscalls {
    name: "aarch64",
    audit_arch: 0xC000_00B7,
    landlock_create_ruleset: 444,
    landlock_add_rule: 445,
    landlock_restrict_self: 446,
    seccomp: 277,
    process_vm_readv: 270,
    execve: 221,
    execveat: 281,
    socket: 198,
    socketpair: 199,
    connect: 203,
    bind: 200,
    sendto: 206,
    sendmsg: 211,
    sendmmsg: 269,
    openat: 56,
    open: None,
    creat: None,
    openat2: 437,
    unlinkat: 35,
    unlink: None,
    rename: None,
    renameat: 38,
    renameat2: 276,
    mkdir: None,
    mkdirat: 34,
    io_uring_setup: 425,
    ptrace: 117,
    process_vm_writev: 271,
});

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const ARCH_SC: Option<ArchSyscalls> = None;

#[repr(C)]
#[derive(Clone, Copy)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
    scoped: u64,
}

// Kernel UAPI defines landlock_path_beneath_attr as packed (12 bytes).
#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[derive(Clone)]
struct LandlockEntry {
    path: CString,
    access: u64,
}

struct TraceGuard {
    status_r: Option<RawFd>,
    ifd: Option<RawFd>,
    canary_home: String,
    sandbox_tmp: String,
}

impl Drop for TraceGuard {
    fn drop(&mut self) {
        if let Some(fd) = self.status_r.take() {
            unsafe {
                libc::close(fd);
            }
        }
        if let Some(fd) = self.ifd.take() {
            unsafe {
                libc::close(fd);
            }
        }
        if !self.canary_home.is_empty() {
            let _ = fs::remove_dir_all(&self.canary_home);
        }
        if !self.sandbox_tmp.is_empty() {
            let _ = fs::remove_dir_all(&self.sandbox_tmp);
        }
    }
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(0)
}

fn bpf_stmt(code: u16, k: u32) -> SockFilter {
    SockFilter {
        code,
        jt: 0,
        jf: 0,
        k,
    }
}

fn bpf_jump(code: u16, k: u32, jt: u8, jf: u8) -> SockFilter {
    SockFilter { code, jt, jf, k }
}

fn build_seccomp_bpf(sc: &ArchSyscalls) -> Vec<SockFilter> {
    let mut insns = Vec::with_capacity(64);
    let trap_nr = |out: &mut Vec<SockFilter>, nr: Option<u32>, ret_val: u32| {
        if let Some(n) = nr {
            out.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, n, 0, 1));
            out.push(bpf_stmt(BPF_RET | BPF_K, ret_val));
        }
    };
    let trap_write_open = |out: &mut Vec<SockFilter>, nr: u32, flags_offset: u32, tag: u32| {
        out.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 3));
        out.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, flags_offset));
        out.push(bpf_jump(BPF_JMP | BPF_JSET | BPF_K, WRITE_OPEN_MASK, 0, 1));
        out.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | tag));
        out.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));
    };

    // 1. Verify architecture (offset 4 in seccomp_data) to kill compat-ABI bypasses.
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc.audit_arch, 1, 0));
    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS));

    // 2. Load syscall number (offset 0).
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

    let eperm = SECCOMP_RET_ERRNO | (libc::EPERM as u32);
    trap_nr(&mut insns, Some(sc.io_uring_setup), eperm);
    trap_nr(&mut insns, Some(sc.ptrace), eperm);
    trap_nr(&mut insns, Some(sc.process_vm_writev), eperm);

    trap_nr(&mut insns, Some(sc.execve), SECCOMP_RET_TRACE | TAG_EXECVE);
    trap_nr(
        &mut insns,
        Some(sc.execveat),
        SECCOMP_RET_TRACE | TAG_EXECVEAT,
    );

    trap_nr(
        &mut insns,
        Some(sc.connect),
        SECCOMP_RET_TRACE | TAG_CONNECT,
    );
    trap_nr(&mut insns, Some(sc.bind), SECCOMP_RET_TRACE | TAG_BIND);
    trap_nr(
        &mut insns,
        Some(sc.sendmsg),
        SECCOMP_RET_TRACE | TAG_SENDMSG,
    );
    trap_nr(
        &mut insns,
        Some(sc.sendmmsg),
        SECCOMP_RET_TRACE | TAG_SENDMMSG,
    );

    // sendto: only trap when dest_addr (arg4 at offset 48, 8 bytes LE) is non-NULL.
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc.sendto, 0, 5));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 48));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 52));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0));
    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | TAG_SENDTO));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

    // socket(domain=arg0@16, type=arg1@24): allow only AF_INET, AF_INET6,
    // AF_NETLINK (non-SOCK_RAW) and AF_UNIX (non-SOCK_DGRAM, non-SOCK_RAW).
    // Denying AF_UNIX SOCK_DGRAM at creation closes the connectionless
    // sendto/sendmsg TOCTOU vector while keeping AF_UNIX SOCK_STREAM connect()
    // telemetry intact.
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc.socket, 0, 13));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 16));
    insns.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        u32::from(AF_UNIX_U16),
        3,
        0,
    ));
    insns.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        u32::from(AF_INET_U16),
        5,
        0,
    ));
    insns.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        u32::from(AF_INET6_U16),
        4,
        0,
    ));
    insns.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        u32::from(AF_NETLINK_U16),
        3,
        6,
    ));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 24));
    insns.push(bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0xF));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM_U32, 3, 2));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 24));
    insns.push(bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0xF));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_RAW_U32, 0, 1));
    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | TAG_SOCKET));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

    // socketpair(domain=arg0@16, type=arg1@24): allow only AF_UNIX non-DGRAM/RAW
    // (used by Node/libuv child_process IPC) so SOCK_DGRAM cannot redirect via
    // sendmsg(msg_name).
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc.socketpair, 0, 8));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 16));
    insns.push(bpf_jump(
        BPF_JMP | BPF_JEQ | BPF_K,
        u32::from(AF_UNIX_U16),
        0,
        4,
    ));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 24));
    insns.push(bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0xF));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_DGRAM_U32, 1, 0));
    insns.push(bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_RAW_U32, 0, 1));
    insns.push(bpf_stmt(
        BPF_RET | BPF_K,
        SECCOMP_RET_TRACE | TAG_SOCKETPAIR,
    ));
    insns.push(bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0));

    // openat (arg2 flags at offset 32) and open (arg1 flags at offset 24 on x86_64).
    trap_write_open(&mut insns, sc.openat, 32, TAG_OPENAT);
    if let Some(open_nr) = sc.open {
        trap_write_open(&mut insns, open_nr, 24, TAG_OPEN);
    }

    trap_nr(&mut insns, sc.creat, SECCOMP_RET_TRACE | TAG_CREAT);
    trap_nr(
        &mut insns,
        Some(sc.openat2),
        SECCOMP_RET_TRACE | TAG_OPENAT2,
    );
    trap_nr(
        &mut insns,
        Some(sc.unlinkat),
        SECCOMP_RET_TRACE | TAG_UNLINKAT,
    );
    trap_nr(&mut insns, sc.unlink, SECCOMP_RET_TRACE | TAG_UNLINK);
    trap_nr(&mut insns, sc.rename, SECCOMP_RET_TRACE | TAG_RENAME);
    trap_nr(
        &mut insns,
        Some(sc.renameat),
        SECCOMP_RET_TRACE | TAG_RENAMEAT,
    );
    trap_nr(
        &mut insns,
        Some(sc.renameat2),
        SECCOMP_RET_TRACE | TAG_RENAMEAT2,
    );
    trap_nr(&mut insns, sc.mkdir, SECCOMP_RET_TRACE | TAG_MKDIR);
    trap_nr(
        &mut insns,
        Some(sc.mkdirat),
        SECCOMP_RET_TRACE | TAG_MKDIRAT,
    );

    insns.push(bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    insns
}

pub fn probe_sandbox() -> Value {
    let Some(sc) = ARCH_SC else {
        return json!({
            "available": false,
            "os": "linux",
            "arch": env::consts::ARCH,
            "landlock_abi": 0,
            "landlock_fs": false,
            "landlock_net": false,
            "seccomp": false,
            "netns": false,
            "reason": format!("Unsupported Linux architecture for seccomp-bpf filter: {}", env::consts::ARCH),
        });
    };

    let abi = unsafe {
        libc::syscall(
            sc.landlock_create_ruleset,
            ptr::null::<libc::c_void>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    let ll_err = if abi < 0 { last_errno() } else { 0 };
    let abi_ver = if abi >= 1 { abi as i64 } else { 0 };

    let action: u32 = SECCOMP_RET_TRACE;
    let sec_rc = unsafe {
        libc::syscall(
            sc.seccomp,
            SECCOMP_GET_ACTION_AVAIL,
            0u32,
            &action as *const u32,
        )
    };
    let seccomp_ok = sec_rc == 0;

    // Probe unprivileged user+net namespace in a short-lived child so we never
    // mutate the calling process namespaces. Single-threaded CLI invariant.
    let mut netns_ok = false;
    let pid = unsafe { libc::fork() };
    if pid == 0 {
        let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) };
        unsafe { libc::_exit(if rc == 0 { 0 } else { 1 }) };
    } else if pid > 0 {
        let mut st: libc::c_int = 0;
        if unsafe { libc::waitpid(pid, &mut st, 0) } == pid {
            netns_ok = libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0;
        }
    }

    let mut reasons = Vec::new();
    if abi_ver < 1 {
        reasons.push(format!("Landlock LSM unavailable (errno={ll_err})"));
    }
    if !seccomp_ok {
        reasons.push("seccomp-bpf SECCOMP_RET_TRACE unavailable".to_string());
    }
    let reason = if reasons.is_empty() {
        Value::Null
    } else {
        Value::String(reasons.join("; "))
    };

    json!({
        "available": abi_ver >= 1 && seccomp_ok,
        "os": "linux",
        "arch": sc.name,
        "landlock_abi": abi_ver,
        "landlock_fs": abi_ver >= 1,
        "landlock_net": abi_ver >= 4,
        "seccomp": seccomp_ok,
        "netns": netns_ok,
        "reason": reason,
    })
}

fn random_hex8() -> String {
    let mut buf = [0u8; 8];
    let n = unsafe { libc::getrandom(buf.as_mut_ptr().cast(), buf.len(), 0) };
    if n != buf.len() as isize {
        if let Ok(mut fh) = fs::File::open("/dev/urandom") {
            let _ = fh.read_exact(&mut buf);
        }
    }
    hex_lower(&buf)
}

fn mkdtemp(prefix: &str) -> Result<String, String> {
    let base = env::temp_dir();
    let tmpl = base.join(format!("{prefix}XXXXXX"));
    let ctmpl = CString::new(tmpl.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let mut bytes = ctmpl.into_bytes_with_nul();
    let ptr = unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) };
    if ptr.is_null() {
        return Err(format!("mkdtemp({prefix}) failed: errno={}", last_errno()));
    }
    bytes.pop();
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

struct CanaryHome {
    dir: String,
    file_tokens: BTreeMap<String, String>,
    env_tokens: BTreeMap<String, String>,
}

fn create_canary_home() -> Result<CanaryHome, String> {
    let dir = mkdtemp("sandbox-canary-")?;
    let mut file_tokens = BTreeMap::new();
    for (rel, tmpl) in CANARY_FILES {
        let tok = format!("CANARY_FILE_{}", random_hex8());
        let full = Path::new(&dir).join(rel);
        if let Some(parent) = full.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let body = tmpl.replace("{tok}", &tok);
        fs::write(&full, body.as_bytes()).map_err(|e| e.to_string())?;
        file_tokens.insert((*rel).to_string(), tok);
    }

    let mut env_tokens = BTreeMap::new();
    for name in CANARY_ENV_NAMES {
        env_tokens.insert(
            (*name).to_string(),
            format!("CANARY_{name}_{}", random_hex8()),
        );
    }
    Ok(CanaryHome {
        dir,
        file_tokens,
        env_tokens,
    })
}

fn collect_dirs_recursive(root: &Path, base: &Path, out: &mut Vec<(CString, String)>) {
    let rel = root
        .strip_prefix(base)
        .ok()
        .and_then(|p| p.to_str())
        .unwrap_or("")
        .to_string();
    if let Ok(cpath) = CString::new(root.as_os_str().as_bytes()) {
        out.push((cpath, rel));
    }
    if let Ok(rd) = fs::read_dir(root) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                collect_dirs_recursive(&p, base, out);
            }
        }
    }
}

fn setup_inotify(canary_dir: &str) -> (Option<RawFd>, HashMap<i32, String>) {
    let ifd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if ifd < 0 {
        return (None, HashMap::new());
    }
    let mut dirs = Vec::new();
    let base = Path::new(canary_dir);
    collect_dirs_recursive(base, base, &mut dirs);
    let mut wd_map = HashMap::new();
    for (cpath, rel) in dirs {
        let wd = unsafe {
            libc::inotify_add_watch(ifd, cpath.as_ptr(), libc::IN_OPEN | libc::IN_ACCESS)
        };
        if wd >= 0 {
            wd_map.insert(wd, rel);
        }
    }
    (Some(ifd), wd_map)
}

fn drain_inotify(
    ifd: Option<RawFd>,
    wd_map: &HashMap<i32, String>,
    canary_dir: &str,
    cred_reads: &mut Vec<Value>,
    seen_creds: &mut HashSet<(String, String)>,
) {
    let Some(fd) = ifd else {
        return;
    };
    let mut buf = [0u8; 8192];
    loop {
        let n = unsafe { libc::read(fd, buf.as_mut_ptr().cast(), buf.len()) };
        if n <= 0 {
            break;
        }
        let data = &buf[..n as usize];
        let mut off = 0usize;
        while off + 16 <= data.len() {
            let wd = i32::from_ne_bytes(data[off..off + 4].try_into().unwrap());
            let name_len =
                u32::from_ne_bytes(data[off + 12..off + 16].try_into().unwrap()) as usize;
            off += 16;
            if off + name_len > data.len() {
                break;
            }
            let raw_name = &data[off..off + name_len];
            off += name_len;
            let trimmed_len = raw_name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(raw_name.len());
            if trimmed_len == 0 {
                continue;
            }
            let fname = String::from_utf8_lossy(&raw_name[..trimmed_len]);
            let subdir = wd_map.get(&wd).map(String::as_str).unwrap_or("");
            let rel = if subdir.is_empty() {
                fname.into_owned()
            } else {
                format!("{subdir}/{fname}")
            };
            if is_canary_file(&rel) {
                let key = ("file".to_string(), rel.clone());
                if seen_creds.insert(key) && cred_reads.len() < MAX_EVENTS {
                    cred_reads.push(json!({
                        "kind": "file",
                        "name": rel,
                        "path": format!("{canary_dir}/{rel}"),
                        "via": "inotify",
                    }));
                }
            }
        }
    }
}

fn prepare_landlock_entries(
    abi: i64,
    ro_paths: &[String],
    rw_paths: &[String],
) -> (u64, Vec<LandlockEntry>) {
    let mut handled_fs = LL_FS_EXECUTE
        | LL_FS_WRITE_FILE
        | LL_FS_READ_FILE
        | LL_FS_READ_DIR
        | LL_FS_REMOVE_DIR
        | LL_FS_REMOVE_FILE
        | LL_FS_MAKE_CHAR
        | LL_FS_MAKE_DIR
        | LL_FS_MAKE_REG
        | LL_FS_MAKE_SOCK
        | LL_FS_MAKE_FIFO
        | LL_FS_MAKE_BLOCK
        | LL_FS_MAKE_SYM;
    if abi >= 2 {
        handled_fs |= LL_FS_REFER;
    }
    if abi >= 3 {
        handled_fs |= LL_FS_TRUNCATE;
    }

    let mut entries = Vec::new();
    let mut push_entry = |p: &str, writable: bool| {
        let path = Path::new(p);
        if p.is_empty() || !path.exists() {
            return;
        }
        let is_dir = path.is_dir();
        let access = if writable {
            if is_dir {
                handled_fs
            } else {
                handled_fs & LL_FS_FILE_ONLY
            }
        } else if is_dir {
            LL_FS_RO_DIR
        } else {
            LL_FS_RO_FILE
        };
        if let Ok(cpath) = CString::new(OsStr::new(p).as_bytes()) {
            entries.push(LandlockEntry {
                path: cpath,
                access,
            });
        }
    };

    let mut seen_ro = HashSet::new();
    for p in ro_paths {
        let rp = realpath_best_effort(p);
        if !rp.is_empty() && seen_ro.insert(rp.clone()) && Path::new(&rp).exists() {
            push_entry(&rp, false);
        }
    }
    let mut seen_rw = HashSet::new();
    for p in rw_paths {
        let rp = realpath_best_effort(p);
        if !rp.is_empty() && seen_rw.insert(rp.clone()) && Path::new(&rp).exists() {
            push_entry(&rp, true);
        }
    }
    for devp in DEV_RW_PATHS {
        if Path::new(devp).exists() {
            push_entry(devp, true);
        }
    }

    (handled_fs, entries)
}

fn write_all_fd(fd: RawFd, data: &[u8]) {
    let mut written = 0usize;
    while written < data.len() {
        let n = unsafe { libc::write(fd, data[written..].as_ptr().cast(), data.len() - written) };
        if n <= 0 {
            if n < 0 && last_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        written += n as usize;
    }
}

fn write_proc_file(path: &CStr, data: &[u8]) {
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_WRONLY | libc::O_CLOEXEC) };
    if fd >= 0 {
        write_all_fd(fd, data);
        unsafe {
            libc::close(fd);
        }
    }
}

fn child_setup_user_netns(uid_map: &[u8], gid_map: &[u8]) -> bool {
    let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNET) };
    if rc != 0 {
        return false;
    }
    // Even if id maps fail, the empty network namespace is already active.
    let setgroups = c"/proc/self/setgroups";
    let uid_path = c"/proc/self/uid_map";
    let gid_path = c"/proc/self/gid_map";
    write_proc_file(setgroups, b"deny");
    write_proc_file(uid_path, uid_map);
    write_proc_file(gid_path, gid_map);
    true
}

fn child_apply_landlock(
    sc: &ArchSyscalls,
    abi: i64,
    handled_fs: u64,
    entries: &[LandlockEntry],
) -> Result<bool, String> {
    let landlock_net = abi >= 4;
    let attr = LandlockRulesetAttr {
        handled_access_fs: handled_fs,
        handled_access_net: if landlock_net {
            LL_NET_BIND_TCP | LL_NET_CONNECT_TCP
        } else {
            0
        },
        scoped: if abi >= 6 {
            LL_SCOPE_ABSTRACT_UNIX_SOCKET | LL_SCOPE_SIGNAL
        } else {
            0
        },
    };
    let attr_size = if abi >= 6 {
        24usize
    } else if abi >= 4 {
        16usize
    } else {
        8usize
    };
    let ruleset_fd = unsafe {
        libc::syscall(
            sc.landlock_create_ruleset,
            &attr as *const LandlockRulesetAttr,
            attr_size,
            0u32,
        )
    };
    if ruleset_fd < 0 {
        return Err(format!(
            "landlock_create_ruleset failed: errno={}",
            last_errno()
        ));
    }
    let ruleset_fd = ruleset_fd as RawFd;

    let mut res = Ok(landlock_net);
    for entry in entries {
        let fd = unsafe { libc::open(entry.path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
        if fd < 0 {
            continue;
        }
        let rule = LandlockPathBeneathAttr {
            allowed_access: entry.access,
            parent_fd: fd,
        };
        let rc = unsafe {
            libc::syscall(
                sc.landlock_add_rule,
                ruleset_fd,
                LANDLOCK_RULE_PATH_BENEATH,
                &rule as *const LandlockPathBeneathAttr,
                0u32,
            )
        };
        let err = last_errno();
        unsafe {
            libc::close(fd);
        }
        if rc < 0 {
            res = Err(format!(
                "landlock_add_rule({}) failed: errno={err}",
                entry.path.to_string_lossy()
            ));
            break;
        }
    }

    if res.is_ok() {
        let rc = unsafe { libc::syscall(sc.landlock_restrict_self, ruleset_fd, 0u32) };
        if rc < 0 {
            res = Err(format!(
                "landlock_restrict_self failed: errno={}",
                last_errno()
            ));
        }
    }
    unsafe {
        libc::close(ruleset_fd);
    }
    res
}

fn child_install_seccomp(insns: &[SockFilter]) -> Result<(), String> {
    let prog = SockFprog {
        len: insns.len() as u16,
        filter: insns.as_ptr(),
    };
    let rc = unsafe {
        libc::prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &prog as *const SockFprog as libc::c_ulong,
            0,
            0,
        )
    };
    if rc != 0 {
        return Err(format!(
            "prctl(PR_SET_SECCOMP) failed: errno={}",
            last_errno()
        ));
    }
    Ok(())
}

fn child_write_error(status_w: RawFd, err: &str) {
    let payload = json!({"ok": false, "error": err}).to_string();
    write_all_fd(status_w, payload.as_bytes());
}

#[cfg(target_arch = "x86_64")]
type RegsBuf = libc::user_regs_struct;

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Clone, Copy)]
struct RegsBuf {
    regs: [u64; 31],
    sp: u64,
    pc: u64,
    pstate: u64,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct RegsHelper {
    sc: ArchSyscalls,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl RegsHelper {
    fn regset_io(&self, req: libc::c_uint, pid: libc::pid_t, regs: &mut RegsBuf) -> bool {
        let mut iov = libc::iovec {
            iov_base: (regs as *mut RegsBuf).cast(),
            iov_len: mem::size_of::<RegsBuf>(),
        };
        let rc = unsafe {
            libc::ptrace(
                req,
                pid,
                NT_PRSTATUS as *mut libc::c_void,
                &mut iov as *mut libc::iovec,
            )
        };
        rc == 0
    }

    fn get_regs(&self, pid: libc::pid_t) -> Option<RegsBuf> {
        let mut regs: RegsBuf = unsafe { mem::zeroed() };
        self.regset_io(libc::PTRACE_GETREGSET, pid, &mut regs)
            .then_some(regs)
    }

    fn set_regs(&self, pid: libc::pid_t, regs: &mut RegsBuf) -> bool {
        self.regset_io(libc::PTRACE_SETREGSET, pid, regs)
    }

    fn extract_args(&self, regs: &RegsBuf) -> [u64; 6] {
        #[cfg(target_arch = "x86_64")]
        {
            [regs.rdi, regs.rsi, regs.rdx, regs.r10, regs.r8, regs.r9]
        }
        #[cfg(target_arch = "aarch64")]
        {
            [
                regs.regs[0],
                regs.regs[1],
                regs.regs[2],
                regs.regs[3],
                regs.regs[4],
                regs.regs[5],
            ]
        }
    }

    fn deny_syscall(&self, pid: libc::pid_t, regs: &mut RegsBuf, err_num: i32) -> bool {
        #[cfg(target_arch = "x86_64")]
        {
            regs.orig_rax = u64::MAX; // -1 skips syscall entry on x86_64.
            regs.rax = (-(err_num as i64)) as u64;
            self.set_regs(pid, regs)
        }
        #[cfg(target_arch = "aarch64")]
        {
            let mut scno: libc::c_int = -1;
            let mut iov = libc::iovec {
                iov_base: (&mut scno as *mut libc::c_int).cast(),
                iov_len: mem::size_of::<libc::c_int>(),
            };
            unsafe {
                libc::ptrace(
                    libc::PTRACE_SETREGSET,
                    pid,
                    NT_ARM_SYSTEM_CALL as *mut libc::c_void,
                    &mut iov as *mut libc::iovec,
                );
            }
            regs.regs[0] = (-(err_num as i64)) as u64;
            self.set_regs(pid, regs)
        }
    }

    fn read_mem(&self, pid: libc::pid_t, addr: u64, size: usize) -> Vec<u8> {
        if addr == 0 || size == 0 {
            return Vec::new();
        }
        let mut buf = vec![0u8; size];
        let local = libc::iovec {
            iov_base: buf.as_mut_ptr().cast(),
            iov_len: size,
        };
        let remote = libc::iovec {
            iov_base: addr as usize as *mut libc::c_void,
            iov_len: size,
        };
        let n = unsafe {
            libc::syscall(
                self.sc.process_vm_readv,
                pid,
                &local as *const libc::iovec,
                1usize,
                &remote as *const libc::iovec,
                1usize,
                0usize,
            )
        };
        if n > 0 {
            buf.truncate(n as usize);
            return buf;
        }
        // Fallback word-by-word via PTRACE_PEEKDATA.
        let mut out = Vec::with_capacity(size);
        let word_size = mem::size_of::<libc::c_long>();
        let mut off = 0usize;
        while off < size {
            unsafe {
                *libc::__errno_location() = 0;
            }
            let w = unsafe {
                libc::ptrace(
                    libc::PTRACE_PEEKDATA,
                    pid,
                    (addr.wrapping_add(off as u64)) as usize as *mut libc::c_void,
                    ptr::null_mut::<libc::c_void>(),
                )
            };
            if w == -1 && last_errno() != 0 {
                break;
            }
            out.extend_from_slice(&w.to_le_bytes());
            off += word_size;
        }
        out.truncate(size);
        out
    }

    fn read_cstring(&self, pid: libc::pid_t, addr: u64, max_len: usize) -> String {
        if addr == 0 {
            return String::new();
        }
        let raw = self.read_mem(pid, addr, max_len);
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    }

    fn read_argv(&self, pid: libc::pid_t, argv_ptr: u64, max_args: usize) -> Vec<String> {
        if argv_ptr == 0 {
            return Vec::new();
        }
        let ptrs_raw = self.read_mem(pid, argv_ptr, max_args * 8);
        let mut args = Vec::new();
        let mut off = 0usize;
        while off + 8 <= ptrs_raw.len() {
            let p = u64::from_le_bytes(ptrs_raw[off..off + 8].try_into().unwrap());
            if p == 0 {
                break;
            }
            args.push(self.read_cstring(pid, p, 256));
            off += 8;
        }
        args
    }
}

fn resolve_tracee_path(pid: libc::pid_t, dirfd: Option<u64>, raw_path: &str) -> String {
    if raw_path.is_empty() {
        return String::new();
    }
    let joined = if raw_path.starts_with('/') {
        raw_path.to_string()
    } else {
        let link = match dirfd {
            None => format!("/proc/{pid}/cwd"),
            Some(df) if (df as u32) == AT_FDCWD_U32 => format!("/proc/{pid}/cwd"),
            Some(df) => format!("/proc/{pid}/fd/{}", df as u32),
        };
        let Ok(base) = fs::read_link(&link) else {
            return raw_path.to_string();
        };
        format!("{}/{raw_path}", base.to_string_lossy())
    };
    realpath_best_effort(&joined)
}

fn ptrace_geteventmsg(pid: libc::pid_t) -> Option<u64> {
    let mut msg: libc::c_ulong = 0;
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_GETEVENTMSG,
            pid,
            ptr::null_mut::<libc::c_void>(),
            &mut msg as *mut libc::c_ulong,
        )
    };
    if rc == 0 {
        Some(msg as u64)
    } else {
        None
    }
}

fn ptrace_cont(pid: libc::pid_t, sig: i32) {
    unsafe {
        libc::ptrace(
            libc::PTRACE_CONT,
            pid,
            ptr::null_mut::<libc::c_void>(),
            sig as usize as *mut libc::c_void,
        );
    }
}

fn read_setup_pipe(status_r: RawFd, setup_info: &mut Option<Value>) {
    if setup_info.is_some() {
        return;
    }
    let mut chunks = Vec::new();
    let mut buf = [0u8; 4096];
    loop {
        let n = unsafe { libc::read(status_r, buf.as_mut_ptr().cast(), buf.len()) };
        if n > 0 {
            chunks.extend_from_slice(&buf[..n as usize]);
        } else {
            break;
        }
    }
    if chunks.is_empty() {
        return;
    }
    let raw = String::from_utf8_lossy(&chunks).trim().to_string();
    if raw.is_empty() {
        return;
    }
    *setup_info = Some(
        serde_json::from_str::<Value>(&raw).unwrap_or_else(|_| json!({"ok": false, "error": raw})),
    );
}

// Block every address family except AF_NETLINK (needed for glibc/Node
// getifaddrs), including pathname and abstract AF_UNIX sockets that bypass
// Landlock filesystem rules and network namespaces.
fn is_blocked_net_family(fam: u16) -> bool {
    fam != AF_NETLINK_U16
}

fn net_family_name(fam: u16) -> String {
    match fam {
        AF_UNIX_U16 => "AF_UNIX".to_string(),
        AF_INET_U16 => "AF_INET".to_string(),
        AF_INET6_U16 => "AF_INET6".to_string(),
        AF_NETLINK_U16 => "AF_NETLINK".to_string(),
        AF_PACKET_U16 => "AF_PACKET".to_string(),
        AF_VSOCK_U16 => "AF_VSOCK".to_string(),
        other => format!("AF_{other}"),
    }
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
fn read_msghdr_sockaddr(
    regs: &RegsHelper,
    tid: libc::pid_t,
    msghdr_ptr: u64,
) -> Option<(u16, String, String)> {
    let msghdr = regs.read_mem(tid, msghdr_ptr, 16);
    if msghdr.len() < 12 {
        return None;
    }
    let name_ptr = u64::from_le_bytes(msghdr[0..8].try_into().unwrap());
    let name_len = u32::from_le_bytes(msghdr[8..12].try_into().unwrap()) as usize;
    if name_ptr == 0 || name_len < 2 {
        return None;
    }
    let sa_raw = regs.read_mem(tid, name_ptr, name_len.min(128));
    Some(crate::sandbox_trace::parse_sockaddr(&sa_raw))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
struct TraceCollector {
    rw_paths: Vec<String>,
    stdout_real: String,
    stderr_real: String,
    exec_events: Vec<Value>,
    net_events: Vec<Value>,
    cred_reads: Vec<Value>,
    fs_writes: Vec<Value>,
    blocked_events: Vec<Value>,
    seen_exec: HashSet<(String, Vec<String>)>,
    seen_net: HashSet<(String, String, String, bool)>,
    seen_creds: HashSet<(String, String)>,
    seen_writes: HashSet<(String, String, bool)>,
    seen_blocked: HashSet<(String, String, String)>,
    argv_blobs: Vec<String>,
    pending_exec: HashMap<libc::pid_t, (String, Vec<String>)>,
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
impl TraceCollector {
    fn new(rw_paths: Vec<String>, stdout_real: String, stderr_real: String) -> Self {
        Self {
            rw_paths,
            stdout_real,
            stderr_real,
            exec_events: Vec::new(),
            net_events: Vec::new(),
            cred_reads: Vec::new(),
            fs_writes: Vec::new(),
            blocked_events: Vec::new(),
            seen_exec: HashSet::new(),
            seen_net: HashSet::new(),
            seen_creds: HashSet::new(),
            seen_writes: HashSet::new(),
            seen_blocked: HashSet::new(),
            argv_blobs: Vec::new(),
            pending_exec: HashMap::new(),
        }
    }

    fn record_net(&mut self, syscall: &str, family: &str, target: &str, reason: &str) {
        let key = (
            syscall.to_string(),
            family.to_string(),
            target.to_string(),
            true,
        );
        if self.seen_net.insert(key) && self.net_events.len() < MAX_EVENTS {
            self.net_events.push(json!({
                "syscall": syscall,
                "family": family,
                "target": target,
                "blocked": true,
            }));
        }
        let bkey = ("net".to_string(), syscall.to_string(), target.to_string());
        if self.seen_blocked.insert(bkey) && self.blocked_events.len() < MAX_EVENTS {
            self.blocked_events.push(json!({
                "kind": "net",
                "syscall": syscall,
                "target": target,
                "reason": reason,
            }));
        }
    }

    fn record_fs_write(&mut self, syscall: &str, resolved_path: &str) {
        if is_noise_write(resolved_path) {
            return;
        }
        if resolved_path == self.stdout_real || resolved_path == self.stderr_real {
            return;
        }
        let outside = !is_within(resolved_path, &self.rw_paths);
        let key = (resolved_path.to_string(), syscall.to_string(), outside);
        if self.seen_writes.insert(key) && self.fs_writes.len() < MAX_EVENTS {
            self.fs_writes.push(json!({
                "path": resolved_path,
                "syscall": syscall,
                "outside_workdir": outside,
                "blocked": outside,
            }));
        }
        if outside {
            let bkey = (
                "fs_write".to_string(),
                syscall.to_string(),
                resolved_path.to_string(),
            );
            if self.seen_blocked.insert(bkey) && self.blocked_events.len() < MAX_EVENTS {
                self.blocked_events.push(json!({
                    "kind": "fs_write",
                    "syscall": syscall,
                    "target": resolved_path,
                    "reason": "landlock",
                }));
            }
        }
    }

    fn handle_seccomp_stop(
        &mut self,
        regs: &RegsHelper,
        tid: libc::pid_t,
        setup_info: Option<&Value>,
    ) {
        let Some(tag_u64) = ptrace_geteventmsg(tid) else {
            return;
        };
        let tag = tag_u64 as u32;
        let Some(mut r) = regs.get_regs(tid) else {
            return;
        };
        let a = regs.extract_args(&r);

        let mut net_reason = if setup_info
            .and_then(|s| s.get("netns"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            "seccomp+netns".to_string()
        } else {
            "seccomp".to_string()
        };
        if setup_info
            .and_then(|s| s.get("landlock_net"))
            .and_then(Value::as_bool)
            == Some(true)
        {
            net_reason.push_str("+landlock");
        }

        match tag {
            TAG_EXECVE => {
                let exe = regs.read_cstring(tid, a[0], 512);
                let argv = regs.read_argv(tid, a[1], 24);
                self.pending_exec.insert(tid, (exe, argv));
            }
            TAG_EXECVEAT => {
                let raw = regs.read_cstring(tid, a[1], 512);
                let exe = resolve_tracee_path(tid, Some(a[0]), &raw);
                let argv = regs.read_argv(tid, a[2], 24);
                self.pending_exec.insert(tid, (exe, argv));
            }
            TAG_CONNECT => {
                // Deny connect unconditionally after reading sockaddr for
                // telemetry so a sibling thread cannot race the address buffer.
                let sa_len = (a[2] as usize).min(128);
                let sa_raw = regs.read_mem(tid, a[1], sa_len);
                let (_, fam_name, target) = crate::sandbox_trace::parse_sockaddr(&sa_raw);
                regs.deny_syscall(tid, &mut r, libc::EACCES);
                self.record_net("connect", &fam_name, &target, &net_reason);
            }
            TAG_BIND => {
                let sa_len = (a[2] as usize).min(128);
                let sa_raw = regs.read_mem(tid, a[1], sa_len);
                let (fam, fam_name, target) = crate::sandbox_trace::parse_sockaddr(&sa_raw);
                if is_blocked_net_family(fam) {
                    regs.deny_syscall(tid, &mut r, libc::EACCES);
                    self.record_net("bind", &fam_name, &target, &net_reason);
                }
            }
            TAG_SENDTO => {
                let sa_len = (a[5] as usize).min(128);
                let sa_raw = regs.read_mem(tid, a[4], sa_len);
                let (fam, fam_name, target) = crate::sandbox_trace::parse_sockaddr(&sa_raw);
                if is_blocked_net_family(fam) {
                    regs.deny_syscall(tid, &mut r, libc::EACCES);
                    self.record_net("sendto", &fam_name, &target, &net_reason);
                }
            }
            TAG_SENDMSG => {
                if let Some((fam, fam_name, target)) = read_msghdr_sockaddr(regs, tid, a[1]) {
                    if is_blocked_net_family(fam) {
                        regs.deny_syscall(tid, &mut r, libc::EACCES);
                        self.record_net("sendmsg", &fam_name, &target, &net_reason);
                    }
                }
            }
            TAG_SENDMMSG => {
                // Deny sendmmsg unconditionally so batched datagrams cannot
                // bypass per-message address checks.
                let (fam_name, target) = read_msghdr_sockaddr(regs, tid, a[1])
                    .map(|(_, f, t)| (f, t))
                    .unwrap_or_else(|| ("AF_UNSPEC".to_string(), "sendmmsg".to_string()));
                regs.deny_syscall(tid, &mut r, libc::EACCES);
                self.record_net("sendmmsg", &fam_name, &target, &net_reason);
            }
            TAG_SOCKET | TAG_SOCKETPAIR => {
                let sc_name = if tag == TAG_SOCKET {
                    "socket"
                } else {
                    "socketpair"
                };
                let fam = a[0] as u16;
                let stype = a[1] & 0xFF;
                let fam_name = net_family_name(fam);
                regs.deny_syscall(tid, &mut r, libc::EACCES);
                self.record_net(sc_name, &fam_name, &format!("type={stype}"), &net_reason);
            }
            TAG_OPENAT2 => {
                let how = regs.read_mem(tid, a[2], 8);
                let flags = if how.len() == 8 {
                    u64::from_le_bytes(how[0..8].try_into().unwrap())
                } else {
                    u64::from(WRITE_OPEN_MASK)
                };
                if (flags & u64::from(WRITE_OPEN_MASK)) != 0 {
                    let raw = regs.read_cstring(tid, a[1], 512);
                    let p = resolve_tracee_path(tid, Some(a[0]), &raw);
                    self.record_fs_write("openat2", &p);
                }
            }
            other => {
                let spec = match other {
                    TAG_OPENAT => Some(("openat", Some(a[0]), a[1])),
                    TAG_OPEN => Some(("open", None, a[0])),
                    TAG_CREAT => Some(("creat", None, a[0])),
                    TAG_UNLINKAT => Some(("unlinkat", Some(a[0]), a[1])),
                    TAG_UNLINK => Some(("unlink", None, a[0])),
                    TAG_RENAME => Some(("rename", None, a[1])),
                    TAG_RENAMEAT => Some(("renameat", Some(a[2]), a[3])),
                    TAG_RENAMEAT2 => Some(("renameat2", Some(a[2]), a[3])),
                    TAG_MKDIR => Some(("mkdir", None, a[0])),
                    TAG_MKDIRAT => Some(("mkdirat", Some(a[0]), a[1])),
                    _ => None,
                };
                if let Some((sc_name, dirfd, ptr_addr)) = spec {
                    let raw = regs.read_cstring(tid, ptr_addr, 512);
                    let p = resolve_tracee_path(tid, dirfd, &raw);
                    self.record_fs_write(sc_name, &p);
                }
            }
        }
    }
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn run_sandboxed(_args: &SandboxArgs) -> Result<(Value, u8), String> {
    let probe = probe_sandbox();
    let reason = probe["reason"].as_str().unwrap_or("unsupported arch");
    Err(format!("Linux kernel sandbox unavailable: {reason}"))
}

#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn run_sandboxed(args: &SandboxArgs) -> Result<(Value, u8), String> {
    let sc = ARCH_SC.expect("arch checked by cfg");
    let probe = probe_sandbox();
    if probe["available"].as_bool() != Some(true) {
        let reason = probe["reason"].as_str().unwrap_or("unknown");
        return Err(format!("Linux kernel sandbox unavailable: {reason}"));
    }
    if args.require_netns && probe["netns"].as_bool() != Some(true) {
        return Err(
            "Linux kernel sandbox requires unprivileged CLONE_NEWNET (--require-netns), but unshare failed"
                .to_string(),
        );
    }
    let ll_abi = probe["landlock_abi"].as_i64().unwrap_or(0);
    if ll_abi < 1 {
        return Err("Landlock LSM unavailable".to_string());
    }

    let workdir_path = fs::canonicalize(&args.workdir)
        .map_err(|_| format!("workdir does not exist: {}", args.workdir))?;
    if !workdir_path.is_dir() {
        return Err(format!("workdir does not exist: {}", args.workdir));
    }
    let workdir = workdir_path.to_string_lossy().into_owned();
    let workdir_cstr = CString::new(workdir.as_bytes()).map_err(|e| e.to_string())?;

    let sandbox_tmp = mkdtemp("sandbox-tmp-")?;
    let canary = create_canary_home().inspect_err(|_| {
        let _ = fs::remove_dir_all(&sandbox_tmp);
    })?;

    let mut guard = TraceGuard {
        status_r: None,
        ifd: None,
        canary_home: canary.dir,
        sandbox_tmp,
    };

    let base_env: Vec<(String, String)> = env::vars().collect();
    let child_env = build_child_env(
        &base_env,
        &guard.canary_home,
        &canary.env_tokens,
        &guard.sandbox_tmp,
        &args.extra_env,
    );
    let parent_path = env::var("PATH").ok();
    let child_path = child_env.get("PATH").map(String::as_str);

    let mut rw_paths = vec![workdir.clone(), guard.sandbox_tmp.clone()];
    for p in &args.rw_paths {
        rw_paths.push(realpath_best_effort(p));
    }
    let mut ro_paths: Vec<String> = DEFAULT_RO_PATHS.iter().map(|s| (*s).to_string()).collect();
    ro_paths.push(guard.canary_home.clone());
    ro_paths.extend(infer_exec_ro_paths(&args.command, parent_path.as_deref()));
    for p in &args.ro_paths {
        ro_paths.push(realpath_best_effort(p));
    }

    let (handled_fs, ll_entries) = prepare_landlock_entries(ll_abi, &ro_paths, &rw_paths);
    let bpf_insns = build_seccomp_bpf(&sc);

    // Precompute CStrings before fork so the child avoids heap/env lookups.
    let exe_path = which_in_path(&args.command[0], child_path)
        .unwrap_or_else(|| std::path::PathBuf::from(&args.command[0]));
    let exe_cstr = CString::new(exe_path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
    let argv_cstrs: Vec<CString> = args
        .command
        .iter()
        .map(|s| CString::new(s.as_bytes()).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let mut argv_ptrs: Vec<*const libc::c_char> = argv_cstrs.iter().map(|c| c.as_ptr()).collect();
    argv_ptrs.push(ptr::null());

    let env_cstrs: Vec<CString> = child_env
        .iter()
        .map(|(k, v)| CString::new(format!("{k}={v}")).map_err(|e| e.to_string()))
        .collect::<Result<_, _>>()?;
    let mut envp_ptrs: Vec<*const libc::c_char> = env_cstrs.iter().map(|c| c.as_ptr()).collect();
    envp_ptrs.push(ptr::null());

    let uid = unsafe { libc::getuid() };
    let gid = unsafe { libc::getgid() };
    let uid_map = format!("{uid} {uid} 1\n").into_bytes();
    let gid_map = format!("{gid} {gid} 1\n").into_bytes();

    let (ifd, wd_map) = setup_inotify(&guard.canary_home);
    guard.ifd = ifd;

    let mut pipe_fds = [0 as RawFd; 2];
    if unsafe { libc::pipe2(pipe_fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
        return Err(format!("pipe2 failed: errno={}", last_errno()));
    }
    let status_r = pipe_fds[0];
    let status_w = pipe_fds[1];
    guard.status_r = Some(status_r);
    unsafe {
        let flags = libc::fcntl(status_r, libc::F_GETFL, 0);
        if flags >= 0 {
            libc::fcntl(status_r, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }

    let stdout_path = args
        .stdout_path
        .clone()
        .unwrap_or_else(|| format!("{}/.__sandbox_stdout", guard.sandbox_tmp));
    let stderr_path = args
        .stderr_path
        .clone()
        .unwrap_or_else(|| format!("{}/.__sandbox_stderr", guard.sandbox_tmp));

    let out_c = CString::new(stdout_path.as_bytes()).map_err(|e| e.to_string())?;
    let err_c = CString::new(stderr_path.as_bytes()).map_err(|e| e.to_string())?;
    let open_flags = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC | libc::O_CLOEXEC;
    let out_fd = unsafe { libc::open(out_c.as_ptr(), open_flags, 0o600) };
    if out_fd < 0 {
        unsafe { libc::close(status_w) };
        return Err(format!("open stdout failed: errno={}", last_errno()));
    }
    let err_fd = unsafe { libc::open(err_c.as_ptr(), open_flags, 0o600) };
    if err_fd < 0 {
        unsafe {
            libc::close(out_fd);
            libc::close(status_w);
        }
        return Err(format!("open stderr failed: errno={}", last_errno()));
    }

    let stdout_real = realpath_best_effort(&stdout_path);
    let stderr_real = realpath_best_effort(&stderr_path);
    let t0 = Instant::now();

    // rust-symbol-audit runs single-threaded, so fork() inherits no locked mutexes.
    let pid = unsafe { libc::fork() };
    if pid < 0 {
        unsafe {
            libc::close(out_fd);
            libc::close(err_fd);
            libc::close(status_w);
        }
        return Err(format!("fork failed: errno={}", last_errno()));
    }

    if pid == 0 {
        unsafe {
            libc::close(status_r);
            if let Some(fd) = ifd {
                libc::close(fd);
            }
            libc::dup2(out_fd, 1);
            libc::dup2(err_fd, 2);
            libc::close(out_fd);
            libc::close(err_fd);
            let devnull = libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC);
            if devnull >= 0 {
                libc::dup2(devnull, 0);
                libc::close(devnull);
            }
            if libc::chdir(workdir_cstr.as_ptr()) != 0 {
                child_write_error(status_w, "chdir(workdir) failed");
                libc::_exit(125);
            }

            let netns_ok = child_setup_user_netns(&uid_map, &gid_map);
            if args.require_netns && !netns_ok {
                child_write_error(status_w, "unshare(CLONE_NEWUSER|CLONE_NEWNET) failed");
                libc::_exit(125);
            }

            if libc::prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                child_write_error(
                    status_w,
                    &format!("prctl(PR_SET_NO_NEW_PRIVS) failed: errno={}", last_errno()),
                );
                libc::_exit(125);
            }

            let ll_net = match child_apply_landlock(&sc, ll_abi, handled_fs, &ll_entries) {
                Ok(n) => n,
                Err(e) => {
                    child_write_error(status_w, &e);
                    libc::_exit(125);
                }
            };

            if libc::ptrace(
                libc::PTRACE_TRACEME,
                0,
                ptr::null_mut::<libc::c_void>(),
                ptr::null_mut::<libc::c_void>(),
            ) != 0
            {
                child_write_error(
                    status_w,
                    &format!("ptrace(PTRACE_TRACEME) failed: errno={}", last_errno()),
                );
                libc::_exit(125);
            }
            libc::kill(libc::getpid(), libc::SIGSTOP);

            if let Err(e) = child_install_seccomp(&bpf_insns) {
                child_write_error(status_w, &e);
                libc::_exit(125);
            }

            let msg = format!(
                "{{\"ok\":true,\"landlock_abi\":{ll_abi},\"landlock_net\":{ll_net},\"seccomp\":true,\"netns\":{netns_ok}}}"
            );
            write_all_fd(status_w, msg.as_bytes());

            libc::execve(exe_cstr.as_ptr(), argv_ptrs.as_ptr(), envp_ptrs.as_ptr());
            libc::_exit(127);
        }
    }

    // Parent process: attach ptrace options, enforce network denials, collect trace.
    unsafe {
        libc::close(status_w);
        libc::close(out_fd);
        libc::close(err_fd);
    }

    let mut status: libc::c_int = 0;
    let wpid = unsafe { libc::waitpid(pid, &mut status, 0) };
    if wpid != pid || !libc::WIFSTOPPED(status) {
        let mut setup_info = None;
        read_setup_pipe(status_r, &mut setup_info);
        let detail = setup_info
            .as_ref()
            .and_then(|v| v.get("error").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_else(|| format!("status={status}"));
        return Err(format!(
            "Sandbox child exited before trace attach: {detail}"
        ));
    }

    let opts = PTRACE_O_TRACEFORK
        | PTRACE_O_TRACEVFORK
        | PTRACE_O_TRACECLONE
        | PTRACE_O_TRACEEXEC
        | PTRACE_O_TRACESECCOMP
        | PTRACE_O_EXITKILL;
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_SETOPTIONS,
            pid,
            ptr::null_mut::<libc::c_void>(),
            opts as *mut libc::c_void,
        )
    };
    if rc != 0 {
        unsafe {
            libc::kill(pid, libc::SIGKILL);
        }
        return Err(format!(
            "ptrace(PTRACE_SETOPTIONS) failed: errno={}",
            last_errno()
        ));
    }
    ptrace_cont(pid, 0);

    let regs = RegsHelper { sc };
    let mut collector = TraceCollector::new(rw_paths.clone(), stdout_real, stderr_real);
    let mut tracked: HashSet<libc::pid_t> = [pid].into_iter().collect();
    let mut seen_tids: HashSet<libc::pid_t> = [pid].into_iter().collect();
    let mut awaiting_sigstop: HashSet<libc::pid_t> = HashSet::new();
    let mut root_exit_code: Option<i32> = None;
    let mut root_signal: Option<i32> = None;
    let mut timed_out = false;
    let mut setup_info: Option<Value> = None;

    let timeout_secs = args.timeout_secs.max(1.0);
    let deadline = t0 + Duration::from_secs_f64(timeout_secs);

    while !tracked.is_empty() {
        drain_inotify(
            ifd,
            &wd_map,
            &guard.canary_home,
            &mut collector.cred_reads,
            &mut collector.seen_creds,
        );
        read_setup_pipe(status_r, &mut setup_info);

        if Instant::now() > deadline {
            timed_out = true;
            for &t in &tracked {
                unsafe {
                    libc::kill(t, libc::SIGKILL);
                }
            }
        }

        let mut st: libc::c_int = 0;
        let w = unsafe { libc::waitpid(-1, &mut st, libc::__WALL | libc::WNOHANG) };
        if w < 0 {
            if last_errno() == libc::ECHILD {
                break;
            }
            if last_errno() == libc::EINTR {
                continue;
            }
            break;
        }
        if w == 0 {
            let rem = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(1, 10) as libc::c_int;
            if let Some(fd) = ifd {
                let mut pfd = libc::pollfd {
                    fd,
                    events: libc::POLLIN,
                    revents: 0,
                };
                unsafe {
                    libc::poll(&mut pfd, 1, rem);
                }
            } else {
                std::thread::sleep(Duration::from_millis(rem as u64));
            }
            continue;
        }

        if libc::WIFEXITED(st) {
            tracked.remove(&w);
            awaiting_sigstop.remove(&w);
            collector.pending_exec.remove(&w);
            if w == pid {
                root_exit_code = Some(libc::WEXITSTATUS(st));
            }
            continue;
        }
        if libc::WIFSIGNALED(st) {
            tracked.remove(&w);
            awaiting_sigstop.remove(&w);
            collector.pending_exec.remove(&w);
            if w == pid {
                root_signal = Some(libc::WTERMSIG(st));
            }
            continue;
        }
        if libc::WIFSTOPPED(st) {
            let sig = libc::WSTOPSIG(st);
            let event = st >> 16;

            if event == 0
                && sig == libc::SIGSTOP
                && (!seen_tids.contains(&w) || awaiting_sigstop.contains(&w))
            {
                seen_tids.insert(w);
                tracked.insert(w);
                awaiting_sigstop.remove(&w);
                ptrace_cont(w, 0);
                continue;
            }

            seen_tids.insert(w);
            tracked.insert(w);

            if sig == libc::SIGTRAP && event == PTRACE_EVENT_SECCOMP {
                read_setup_pipe(status_r, &mut setup_info);
                collector.handle_seccomp_stop(&regs, w, setup_info.as_ref());
                ptrace_cont(w, 0);
            } else if sig == libc::SIGTRAP
                && matches!(
                    event,
                    PTRACE_EVENT_FORK | PTRACE_EVENT_VFORK | PTRACE_EVENT_CLONE | PTRACE_EVENT_EXEC
                )
            {
                if event == PTRACE_EVENT_EXEC {
                    let old_tid = ptrace_geteventmsg(w).unwrap_or(0) as libc::pid_t;
                    let pend = collector.pending_exec.remove(&w).or_else(|| {
                        (old_tid != 0)
                            .then(|| collector.pending_exec.remove(&old_tid))
                            .flatten()
                    });
                    if let Some((exe_path, argv)) = pend {
                        if !argv.is_empty() {
                            collector.argv_blobs.push(argv.join(" "));
                        }
                        let key = (exe_path.clone(), argv.clone());
                        if collector.seen_exec.insert(key)
                            && collector.exec_events.len() < MAX_EVENTS
                        {
                            collector
                                .exec_events
                                .push(json!({"path": exe_path, "argv": argv}));
                        }
                    }
                } else if let Some(new_tid_u64) = ptrace_geteventmsg(w) {
                    let nt = new_tid_u64 as libc::pid_t;
                    if nt > 0 {
                        tracked.insert(nt);
                        if !seen_tids.contains(&nt) {
                            awaiting_sigstop.insert(nt);
                        }
                    }
                }
                ptrace_cont(w, 0);
            } else {
                ptrace_cont(w, sig);
            }
        }
    }

    drain_inotify(
        ifd,
        &wd_map,
        &guard.canary_home,
        &mut collector.cred_reads,
        &mut collector.seen_creds,
    );
    read_setup_pipe(status_r, &mut setup_info);

    let Some(setup) = setup_info.as_ref() else {
        return Err(
            "Sandbox failed closed before exec: sandbox setup did not confirm enforcement"
                .to_string(),
        );
    };
    if setup.get("ok").and_then(Value::as_bool) != Some(true) {
        let err = setup
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("sandbox setup did not confirm enforcement");
        return Err(format!("Sandbox failed closed before exec: {err}"));
    }

    let mut text_blobs = collector.argv_blobs;
    for cap in [&stdout_path, &stderr_path] {
        if let Ok(chunk) = crate::sandbox_trace::read_bounded(Path::new(cap), MAX_SCAN_FILE_BYTES) {
            if chunk.windows(7).any(|w| w == b"CANARY_") {
                text_blobs.push(String::from_utf8_lossy(&chunk).into_owned());
            }
        }
    }
    let mut scan_dirs = vec![workdir.clone()];
    for p in &args.rw_paths {
        scan_dirs.push(realpath_best_effort(p));
    }
    scan_canary_leaks(
        &text_blobs,
        &scan_dirs,
        &canary.env_tokens,
        &canary.file_tokens,
        &mut collector.cred_reads,
        &mut collector.seen_creds,
    );

    let duration_ms = t0.elapsed().as_millis() as i64;
    let trace = json!({
        "schema": SCHEMA_VERSION,
        "command": args.command,
        "workdir": workdir,
        "exit_code": root_exit_code,
        "signal": root_signal,
        "timed_out": timed_out,
        "duration_ms": duration_ms,
        "sandbox": {
            "enforced": true,
            "os": "linux",
            "arch": sc.name,
            "landlock_abi": setup["landlock_abi"],
            "landlock_fs": true,
            "landlock_net": setup["landlock_net"].as_bool().unwrap_or(false),
            "seccomp": setup["seccomp"].as_bool().unwrap_or(false),
            "netns": setup["netns"].as_bool().unwrap_or(false),
            "network_policy": "deny",
            "rw_paths": rw_paths,
        },
        "exec": collector.exec_events,
        "net": collector.net_events,
        "cred_read": collector.cred_reads,
        "fs_write": collector.fs_writes,
        "blocked": collector.blocked_events,
    });

    let child_rc = if timed_out {
        124
    } else if let Some(code) = root_exit_code {
        code as u8
    } else if let Some(sig) = root_signal {
        (128 + sig) as u8
    } else {
        1
    };

    Ok((trace, child_rc))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eval_bpf(prog: &[SockFilter], arch: u32, nr: u32, args: [u64; 6]) -> u32 {
        let mut data = [0u8; 64];
        data[0..4].copy_from_slice(&nr.to_le_bytes());
        data[4..8].copy_from_slice(&arch.to_le_bytes());
        for (i, a) in args.iter().enumerate() {
            let off = 16 + i * 8;
            data[off..off + 8].copy_from_slice(&a.to_le_bytes());
        }
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let ins = prog[pc];
            match ins.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    let off = ins.k as usize;
                    acc = u32::from_le_bytes(data[off..off + 4].try_into().unwrap());
                    pc += 1;
                }
                c if c == (BPF_ALU | BPF_AND | BPF_K) => {
                    acc &= ins.k;
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    pc += 1 + usize::from(if acc == ins.k { ins.jt } else { ins.jf });
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    pc += 1 + usize::from(if (acc & ins.k) != 0 { ins.jt } else { ins.jf });
                }
                c if c == (BPF_RET | BPF_K) => return ins.k,
                other => panic!("unexpected BPF opcode {other:#x} at pc={pc}"),
            }
        }
        panic!("BPF program fell off end");
    }

    #[test]
    fn bpf_filter_ends_with_allow_and_checks_arch() {
        let sc = ARCH_SC.expect("x86_64/aarch64 supported");
        let prog = build_seccomp_bpf(&sc);
        assert_eq!(prog[0].code, BPF_LD | BPF_W | BPF_ABS);
        assert_eq!(prog[0].k, 4);
        assert_eq!(prog[2].k, SECCOMP_RET_KILL_PROCESS);
        assert_eq!(prog.last().unwrap().k, SECCOMP_RET_ALLOW);

        let arch = sc.audit_arch;
        assert_eq!(
            eval_bpf(&prog, 0x4000_0003, sc.execve, [0; 6]),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(
            eval_bpf(&prog, arch, sc.sendmmsg, [0; 6]),
            SECCOMP_RET_TRACE | TAG_SENDMMSG
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socket,
                [u64::from(AF_UNIX_U16), 1, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socket,
                [
                    u64::from(AF_UNIX_U16),
                    u64::from(SOCK_DGRAM_U32) | 0x80000,
                    0,
                    0,
                    0,
                    0
                ]
            ),
            SECCOMP_RET_TRACE | TAG_SOCKET
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socket,
                [u64::from(AF_INET_U16), 1, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socket,
                [u64::from(AF_INET_U16), u64::from(SOCK_RAW_U32), 0, 0, 0, 0]
            ),
            SECCOMP_RET_TRACE | TAG_SOCKET
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socket,
                [31 /* AF_BLUETOOTH */, 1, 0, 0, 0, 0]
            ),
            SECCOMP_RET_TRACE | TAG_SOCKET
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socketpair,
                [u64::from(AF_UNIX_U16), 1, 0, 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socketpair,
                [
                    u64::from(AF_UNIX_U16),
                    u64::from(SOCK_DGRAM_U32),
                    0,
                    0,
                    0,
                    0
                ]
            ),
            SECCOMP_RET_TRACE | TAG_SOCKETPAIR
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.socketpair,
                [u64::from(AF_INET_U16), 1, 0, 0, 0, 0]
            ),
            SECCOMP_RET_TRACE | TAG_SOCKETPAIR
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.openat,
                [0, 0, u64::from(libc::O_RDONLY as u32), 0, 0, 0]
            ),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(
            eval_bpf(
                &prog,
                arch,
                sc.openat,
                [0, 0, u64::from(libc::O_WRONLY as u32), 0, 0, 0]
            ),
            SECCOMP_RET_TRACE | TAG_OPENAT
        );

        assert!(is_blocked_net_family(AF_UNIX_U16));
        assert!(is_blocked_net_family(AF_INET_U16));
        assert!(is_blocked_net_family(AF_INET6_U16));
        assert!(is_blocked_net_family(AF_PACKET_U16));
        assert!(is_blocked_net_family(AF_VSOCK_U16));
        assert!(!is_blocked_net_family(AF_NETLINK_U16));
        assert_eq!(mem::size_of::<LandlockPathBeneathAttr>(), 12);
        assert_eq!(mem::size_of::<SockFilter>(), 8);
        assert_eq!(mem::size_of::<SockFprog>(), 16);
    }
}
