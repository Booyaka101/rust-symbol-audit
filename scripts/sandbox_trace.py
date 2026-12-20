#!/usr/bin/env python3
"""Linux kernel-enforced sandbox trace runner (Landlock + seccomp-bpf + netns + inotify).

Shared runtime trace engine for npm-script-lens and rust-symbol-audit.
Executes an untrusted command (e.g., npm lifecycle script or Cargo build) under:
  1. Unprivileged user + empty network namespace (CLONE_NEWUSER | CLONE_NEWNET)
     when permitted by the host kernel/AppArmor.
  2. Landlock LSM (ABI v1..v6+) filesystem write confinement to explicitly
     allowlisted rw paths, read-only system/toolchain paths + canary home,
     plus Landlock TCP network denial (ABI >= 4) and IPC scoping (ABI >= 6).
  3. seccomp-bpf (PR_SET_NO_NEW_PRIVS + SECCOMP_MODE_FILTER) enforcing:
     - architecture verification (blocks 32-bit compat syscall bypasses),
     - hard denial of io_uring_setup / ptrace / process_vm_writev / raw sockets,
     - SECCOMP_RET_TRACE interception of execve/execveat, network syscalls
       (connect/bind/sendto/sendmsg - actively denied with -EACCES for IP/packet
       families), and write-intent filesystem syscalls (with Landlock enforcing
       EACCES in-kernel on any path outside allowed rw paths).
  4. Synthetic canary credential files (monitored via kernel inotify) and
     scrubbed/canary credential environment variables.

Fail-closed: on non-Linux hosts or kernels lacking Landlock or seccomp-bpf,
exits non-zero without ever executing the target command.
"""
from __future__ import annotations

import argparse
import ctypes
import errno
import json
import os
import platform
import secrets
import select
import shutil
import signal
import socket
import struct
import sys
import tempfile
import time

SCHEMA_VERSION = 1

# --- Linux constants (verified against x86_64/aarch64 kernel UAPI headers) ---
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2

SECCOMP_RET_KILL_PROCESS = 0x80000000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_TRACE = 0x7FF00000
SECCOMP_RET_ALLOW = 0x7FFF0000

SECCOMP_GET_ACTION_AVAIL = 2

BPF_LD = 0x00
BPF_ALU = 0x04
BPF_W = 0x00
BPF_ABS = 0x20
BPF_JMP = 0x05
BPF_JEQ = 0x10
BPF_JSET = 0x40
BPF_AND = 0x50
BPF_K = 0x00
BPF_RET = 0x06

AUDIT_ARCH_X86_64 = 0xC000003E
AUDIT_ARCH_AARCH64 = 0xC00000B7

CLONE_NEWUSER = 0x10000000
CLONE_NEWNET = 0x40000000

LANDLOCK_CREATE_RULESET_VERSION = 1 << 0
LANDLOCK_RULE_PATH_BENEATH = 1

LL_FS_EXECUTE = 1 << 0
LL_FS_WRITE_FILE = 1 << 1
LL_FS_READ_FILE = 1 << 2
LL_FS_READ_DIR = 1 << 3
LL_FS_REMOVE_DIR = 1 << 4
LL_FS_REMOVE_FILE = 1 << 5
LL_FS_MAKE_CHAR = 1 << 6
LL_FS_MAKE_DIR = 1 << 7
LL_FS_MAKE_REG = 1 << 8
LL_FS_MAKE_SOCK = 1 << 9
LL_FS_MAKE_FIFO = 1 << 10
LL_FS_MAKE_BLOCK = 1 << 11
LL_FS_MAKE_SYM = 1 << 12
LL_FS_REFER = 1 << 13
LL_FS_TRUNCATE = 1 << 14

LL_NET_BIND_TCP = 1 << 0
LL_NET_CONNECT_TCP = 1 << 1

LL_SCOPE_ABSTRACT_UNIX_SOCKET = 1 << 0
LL_SCOPE_SIGNAL = 1 << 1

LL_FS_FILE_ONLY = LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_TRUNCATE
LL_FS_RO_DIR = LL_FS_EXECUTE | LL_FS_READ_FILE | LL_FS_READ_DIR
LL_FS_RO_FILE = LL_FS_EXECUTE | LL_FS_READ_FILE

O_WRONLY = 0o1
O_RDWR = 0o2
O_CREAT = 0o100
O_TRUNC = 0o1000
O_PATH = 0o10000000
O_CLOEXEC = 0o2000000
WRITE_OPEN_MASK = O_WRONLY | O_RDWR | O_CREAT | O_TRUNC
AT_FDCWD = -100

PTRACE_TRACEME = 0
PTRACE_PEEKDATA = 2
PTRACE_CONT = 7
PTRACE_SETOPTIONS = 0x4200
PTRACE_GETEVENTMSG = 0x4201
PTRACE_GETREGSET = 0x4204
PTRACE_SETREGSET = 0x4205

PTRACE_O_TRACEFORK = 0x00000002
PTRACE_O_TRACEVFORK = 0x00000004
PTRACE_O_TRACECLONE = 0x00000008
PTRACE_O_TRACEEXEC = 0x00000010
PTRACE_O_TRACESECCOMP = 0x00000080
PTRACE_O_EXITKILL = 0x00100000

PTRACE_EVENT_FORK = 1
PTRACE_EVENT_VFORK = 2
PTRACE_EVENT_CLONE = 3
PTRACE_EVENT_EXEC = 4
PTRACE_EVENT_SECCOMP = 7

NT_PRSTATUS = 1
NT_ARM_SYSTEM_CALL = 0x404

__WALL = 0x40000000

IN_ACCESS = 0x00000001
IN_OPEN = 0x00000020
IN_NONBLOCK = 0o4000
IN_CLOEXEC = 0o2000000

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_PACKET = 17
AF_VSOCK = 40
SOCK_RAW = 3

# Trace tags returned in SECCOMP_RET_TRACE data (0..0xFFFF)
TAG_EXECVE = 1
TAG_EXECVEAT = 2
TAG_CONNECT = 3
TAG_BIND = 4
TAG_SENDTO = 5
TAG_SENDMSG = 6
TAG_SOCKET = 7
TAG_OPENAT = 8
TAG_OPEN = 9
TAG_CREAT = 10
TAG_OPENAT2 = 11
TAG_UNLINKAT = 12
TAG_UNLINK = 13
TAG_RENAME = 14
TAG_RENAMEAT = 15
TAG_RENAMEAT2 = 16
TAG_MKDIR = 17
TAG_MKDIRAT = 18

ARCH_TABLE = {
    "x86_64": {
        "audit_arch": AUDIT_ARCH_X86_64,
        "landlock_create_ruleset": 444,
        "landlock_add_rule": 445,
        "landlock_restrict_self": 446,
        "seccomp": 317,
        "process_vm_readv": 310,
        "execve": 59,
        "execveat": 322,
        "socket": 41,
        "connect": 42,
        "bind": 49,
        "sendto": 44,
        "sendmsg": 46,
        "openat": 257,
        "open": 2,
        "creat": 85,
        "openat2": 437,
        "unlinkat": 263,
        "unlink": 87,
        "rename": 82,
        "renameat": 264,
        "renameat2": 316,
        "mkdir": 83,
        "mkdirat": 258,
        "io_uring_setup": 425,
        "ptrace": 101,
        "process_vm_writev": 311,
    },
    "aarch64": {
        "audit_arch": AUDIT_ARCH_AARCH64,
        "landlock_create_ruleset": 444,
        "landlock_add_rule": 445,
        "landlock_restrict_self": 446,
        "seccomp": 277,
        "process_vm_readv": 270,
        "execve": 221,
        "execveat": 281,
        "socket": 198,
        "connect": 203,
        "bind": 200,
        "sendto": 206,
        "sendmsg": 211,
        "openat": 56,
        "open": None,
        "creat": None,
        "openat2": 437,
        "unlinkat": 35,
        "unlink": None,
        "rename": None,
        "renameat": 38,
        "renameat2": 276,
        "mkdir": None,
        "mkdirat": 34,
        "io_uring_setup": 425,
        "ptrace": 117,
        "process_vm_writev": 271,
    },
}

CANARY_ENV_NAMES = (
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
)

SCRUB_ENV_PREFIXES = (
    "AWS_",
    "AZURE_",
    "GOOGLE_APPLICATION_",
    "ACTIONS_RUNTIME_",
    "ACTIONS_ID_TOKEN_",
    "GH_",
    "GITHUB_TOKEN",
    "NPM_TOKEN",
    "NODE_AUTH_TOKEN",
    "CARGO_REGISTRY_",
    "OPENAI_",
    "ANTHROPIC_",
    "GITLAB_",
    "CI_JOB_TOKEN",
)

CANARY_FILES = {
    ".npmrc": "//registry.npmjs.org/:_authToken={tok}\n",
    ".yarnrc.yml": "npmAuthToken: {tok}\n",
    ".netrc": "machine api.github.com login canary password {tok}\n",
    ".git-credentials": "https://canary:{tok}@github.com\n",
    ".aws/credentials": "[default]\naws_access_key_id = AKIACANARY0000000000\naws_secret_access_key = {tok}\n",
    ".ssh/id_rsa": "-----BEGIN OPENSSH PRIVATE KEY-----\n{tok}\n-----END OPENSSH PRIVATE KEY-----\n",
    ".ssh/id_ed25519": "-----BEGIN OPENSSH PRIVATE KEY-----\n{tok}\n-----END OPENSSH PRIVATE KEY-----\n",
    ".docker/config.json": '{{"auths":{{"https://index.docker.io/v1/":{{"auth":"{tok}"}}}}}}\n',
    ".kube/config": "apiVersion: v1\nkind: Config\nusers:\n- name: canary\n  user:\n    token: {tok}\n",
    ".config/gh/hosts.yml": "github.com:\n  oauth_token: {tok}\n  user: canary\n",
    ".cargo/credentials.toml": '[registry]\ntoken = "{tok}"\n',
}

DEFAULT_RO_PATHS = (
    "/usr",
    "/bin",
    "/sbin",
    "/lib",
    "/lib64",
    "/lib32",
    "/etc",
    "/proc",
    "/sys",
    "/opt",
    "/dev",
)

DEV_RW_PATHS = (
    "/dev/null",
    "/dev/zero",
    "/dev/full",
    "/dev/urandom",
    "/dev/random",
)

MAX_EVENTS = 500
MAX_SCAN_FILE_BYTES = 1024 * 1024


def normalize_arch() -> str | None:
    m = platform.machine().lower()
    if m in ("x86_64", "amd64"):
        return "x86_64"
    if m in ("aarch64", "arm64"):
        return "aarch64"
    return None


def load_libc():
    libc = ctypes.CDLL("libc.so.6", use_errno=True)
    libc.syscall.restype = ctypes.c_long
    libc.prctl.restype = ctypes.c_int
    libc.ptrace.restype = ctypes.c_long
    libc.unshare.restype = ctypes.c_int
    libc.inotify_init1.restype = ctypes.c_int
    libc.inotify_add_watch.restype = ctypes.c_int
    return libc


def probe_sandbox() -> dict:
    """Inspect kernel capabilities without executing any workload."""
    if sys.platform != "linux":
        return {
            "available": False,
            "os": sys.platform,
            "arch": platform.machine(),
            "landlock_abi": 0,
            "landlock_fs": False,
            "landlock_net": False,
            "seccomp": False,
            "netns": False,
            "reason": f"Linux kernel sandbox requires Linux (current platform: {sys.platform})",
        }
    arch = normalize_arch()
    if not arch:
        return {
            "available": False,
            "os": "linux",
            "arch": platform.machine(),
            "landlock_abi": 0,
            "landlock_fs": False,
            "landlock_net": False,
            "seccomp": False,
            "netns": False,
            "reason": f"Unsupported Linux architecture for seccomp-bpf filter: {platform.machine()}",
        }
    syscalls = ARCH_TABLE[arch]
    try:
        libc = load_libc()
    except OSError as exc:
        return {
            "available": False,
            "os": "linux",
            "arch": arch,
            "landlock_abi": 0,
            "landlock_fs": False,
            "landlock_net": False,
            "seccomp": False,
            "netns": False,
            "reason": f"Could not load libc.so.6: {exc}",
        }

    abi = libc.syscall(
        ctypes.c_long(syscalls["landlock_create_ruleset"]),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    ll_err = ctypes.get_errno() if abi < 0 else 0
    abi_ver = int(abi) if abi >= 1 else 0

    action = ctypes.c_uint32(SECCOMP_RET_TRACE)
    sec_rc = libc.syscall(
        ctypes.c_long(syscalls["seccomp"]),
        ctypes.c_uint(SECCOMP_GET_ACTION_AVAIL),
        ctypes.c_uint(0),
        ctypes.byref(action),
    )
    seccomp_ok = sec_rc == 0

    # Test unprivileged user+net namespace in a short-lived forked child so we
    # never mutate our own process namespaces.
    netns_ok = False
    pid = os.fork()
    if pid == 0:
        rc = libc.unshare(ctypes.c_int(CLONE_NEWUSER | CLONE_NEWNET))
        os._exit(0 if rc == 0 else 1)
    else:
        _, st = os.waitpid(pid, 0)
        netns_ok = os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0

    reasons = []
    if abi_ver < 1:
        reasons.append(f"Landlock LSM unavailable (errno={ll_err})")
    if not seccomp_ok:
        reasons.append("seccomp-bpf SECCOMP_RET_TRACE unavailable")

    return {
        "available": abi_ver >= 1 and seccomp_ok,
        "os": "linux",
        "arch": arch,
        "landlock_abi": abi_ver,
        "landlock_fs": abi_ver >= 1,
        "landlock_net": abi_ver >= 4,
        "seccomp": seccomp_ok,
        "netns": netns_ok,
        "reason": "; ".join(reasons) if reasons else None,
    }


def _bpf_stmt(code: int, k: int) -> bytes:
    return struct.pack("<HBBI", code, 0, 0, k & 0xFFFFFFFF)


def _bpf_jump(code: int, k: int, jt: int, jf: int) -> bytes:
    return struct.pack("<HBBI", code, jt, jf, k & 0xFFFFFFFF)


def build_seccomp_bpf(arch: str) -> bytes:
    """Assemble seccomp-bpf program enforcing arch check, bypass blocks, and selective trace."""
    sc = ARCH_TABLE[arch]
    insns: list[bytes] = []

    def emit(b: bytes) -> None:
        insns.append(b)

    # 1. Verify architecture (offset 4 in struct seccomp_data) -> kill compat bypasses
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 4))
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc["audit_arch"], 1, 0))
    emit(_bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS))

    # 2. Load syscall nr (offset 0)
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0))

    # Helper to emit: if nr == X -> return ret_val
    def trap_nr(nr: int | None, ret_val: int) -> None:
        if nr is None:
            return
        emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1))
        emit(_bpf_stmt(BPF_RET | BPF_K, ret_val))

    # Block seccomp/ptrace bypasses unconditionally in kernel
    trap_nr(sc["io_uring_setup"], SECCOMP_RET_ERRNO | errno.EPERM)
    trap_nr(sc["ptrace"], SECCOMP_RET_ERRNO | errno.EPERM)
    trap_nr(sc["process_vm_writev"], SECCOMP_RET_ERRNO | errno.EPERM)

    # Exec tracing
    trap_nr(sc["execve"], SECCOMP_RET_TRACE | TAG_EXECVE)
    trap_nr(sc["execveat"], SECCOMP_RET_TRACE | TAG_EXECVEAT)

    # Network syscalls (connect / bind / sendmsg -> trace & block IP families)
    trap_nr(sc["connect"], SECCOMP_RET_TRACE | TAG_CONNECT)
    trap_nr(sc["bind"], SECCOMP_RET_TRACE | TAG_BIND)
    trap_nr(sc["sendmsg"], SECCOMP_RET_TRACE | TAG_SENDMSG)

    # sendto(fd, buf, len, flags, dest_addr, addrlen): only trap if dest_addr != NULL (arg4 at offset 48, 8 bytes)
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc["sendto"], 0, 5))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 48))  # arg4 low 32
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 0, 2))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 52))  # arg4 high 32
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0))
    emit(_bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | TAG_SENDTO))
    # Reload nr for remaining checks
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0))

    # socket(domain, type, protocol): block AF_PACKET / AF_VSOCK or SOCK_RAW immediately via trace
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc["socket"], 0, 7))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 16))  # arg0 = domain
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_PACKET, 4, 0))
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, AF_VSOCK, 3, 0))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 24))  # arg1 = type
    emit(_bpf_stmt(BPF_ALU | BPF_AND | BPF_K, 0xF))  # mask off SOCK_CLOEXEC/SOCK_NONBLOCK
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, SOCK_RAW, 0, 1))
    emit(_bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | TAG_SOCKET))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0))

    # openat(dirfd, pathname, flags, mode): only trap if flags has write/create/trunc bits (arg2 at offset 32)
    emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc["openat"], 0, 3))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 32))  # arg2 = flags
    emit(_bpf_jump(BPF_JMP | BPF_JSET | BPF_K, WRITE_OPEN_MASK, 0, 1))
    emit(_bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | TAG_OPENAT))
    emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0))

    # open(pathname, flags, mode) on x86_64: only trap if flags has write bits (arg1 at offset 24)
    if sc["open"] is not None:
        emit(_bpf_jump(BPF_JMP | BPF_JEQ | BPF_K, sc["open"], 0, 3))
        emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 24))  # arg1 = flags
        emit(_bpf_jump(BPF_JMP | BPF_JSET | BPF_K, WRITE_OPEN_MASK, 0, 1))
        emit(_bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_TRACE | TAG_OPEN))
        emit(_bpf_stmt(BPF_LD | BPF_W | BPF_ABS, 0))

    # Other write-intent fs syscalls
    trap_nr(sc["creat"], SECCOMP_RET_TRACE | TAG_CREAT)
    trap_nr(sc["openat2"], SECCOMP_RET_TRACE | TAG_OPENAT2)
    trap_nr(sc["unlinkat"], SECCOMP_RET_TRACE | TAG_UNLINKAT)
    trap_nr(sc["unlink"], SECCOMP_RET_TRACE | TAG_UNLINK)
    trap_nr(sc["rename"], SECCOMP_RET_TRACE | TAG_RENAME)
    trap_nr(sc["renameat"], SECCOMP_RET_TRACE | TAG_RENAMEAT)
    trap_nr(sc["renameat2"], SECCOMP_RET_TRACE | TAG_RENAMEAT2)
    trap_nr(sc["mkdir"], SECCOMP_RET_TRACE | TAG_MKDIR)
    trap_nr(sc["mkdirat"], SECCOMP_RET_TRACE | TAG_MKDIRAT)

    # Default allow
    emit(_bpf_stmt(BPF_RET | BPF_K, SECCOMP_RET_ALLOW))
    return b"".join(insns)


def _setup_user_netns(libc) -> bool:
    """Attempt unprivileged CLONE_NEWUSER | CLONE_NEWNET isolation."""
    uid = os.getuid()
    gid = os.getgid()
    rc = libc.unshare(ctypes.c_int(CLONE_NEWUSER | CLONE_NEWNET))
    if rc != 0:
        return False
    try:
        with open("/proc/self/setgroups", "wb") as fh:
            fh.write(b"deny")
        with open("/proc/self/uid_map", "wb") as fh:
            fh.write(f"{uid} {uid} 1\n".encode())
        with open("/proc/self/gid_map", "wb") as fh:
            fh.write(f"{gid} {gid} 1\n".encode())
    except OSError:
        # Even if id maps fail, the empty netns is already active
        pass
    return True


def _apply_landlock(libc, arch: str, ro_paths: list[str], rw_paths: list[str]) -> tuple[int, bool]:
    """Enforce Landlock FS + (ABI>=4) TCP net denial + (ABI>=6) IPC scoping."""
    sc = ARCH_TABLE[arch]
    abi = libc.syscall(
        ctypes.c_long(sc["landlock_create_ruleset"]),
        ctypes.c_void_p(0),
        ctypes.c_size_t(0),
        ctypes.c_uint32(LANDLOCK_CREATE_RULESET_VERSION),
    )
    if abi < 1:
        raise OSError(ctypes.get_errno(), "Landlock LSM unavailable")
    abi = int(abi)

    handled_fs = (
        LL_FS_EXECUTE | LL_FS_WRITE_FILE | LL_FS_READ_FILE | LL_FS_READ_DIR
        | LL_FS_REMOVE_DIR | LL_FS_REMOVE_FILE | LL_FS_MAKE_CHAR | LL_FS_MAKE_DIR
        | LL_FS_MAKE_REG | LL_FS_MAKE_SOCK | LL_FS_MAKE_FIFO | LL_FS_MAKE_BLOCK
        | LL_FS_MAKE_SYM
    )
    if abi >= 2:
        handled_fs |= LL_FS_REFER
    if abi >= 3:
        handled_fs |= LL_FS_TRUNCATE

    landlock_net = abi >= 4
    if abi >= 6:
        attr_buf = struct.pack(
            "<QQQ",
            handled_fs,
            LL_NET_BIND_TCP | LL_NET_CONNECT_TCP,
            LL_SCOPE_ABSTRACT_UNIX_SOCKET | LL_SCOPE_SIGNAL,
        )
    elif abi >= 4:
        attr_buf = struct.pack("<QQ", handled_fs, LL_NET_BIND_TCP | LL_NET_CONNECT_TCP)
    else:
        attr_buf = struct.pack("<Q", handled_fs)

    attr_c = ctypes.create_string_buffer(attr_buf, len(attr_buf))
    ruleset_fd = libc.syscall(
        ctypes.c_long(sc["landlock_create_ruleset"]),
        ctypes.byref(attr_c),
        ctypes.c_size_t(len(attr_buf)),
        ctypes.c_uint32(0),
    )
    if ruleset_fd < 0:
        raise OSError(ctypes.get_errno(), "landlock_create_ruleset failed")
    ruleset_fd = int(ruleset_fd)

    try:
        def add_path(p: str, writable: bool) -> None:
            if not p or not os.path.exists(p):
                return
            is_dir = os.path.isdir(p)
            if writable:
                access = handled_fs if is_dir else (handled_fs & LL_FS_FILE_ONLY)
            else:
                access = LL_FS_RO_DIR if is_dir else LL_FS_RO_FILE
            try:
                fd = os.open(p, O_PATH | O_CLOEXEC)
            except OSError:
                return
            try:
                rule_buf = struct.pack("<Qi", access, fd)
                rule_c = ctypes.create_string_buffer(rule_buf, len(rule_buf))
                rc = libc.syscall(
                    ctypes.c_long(sc["landlock_add_rule"]),
                    ctypes.c_int(ruleset_fd),
                    ctypes.c_int(LANDLOCK_RULE_PATH_BENEATH),
                    ctypes.byref(rule_c),
                    ctypes.c_uint32(0),
                )
                if rc < 0:
                    err = ctypes.get_errno()
                    raise OSError(err, f"landlock_add_rule({p}) failed: errno={err}")
            finally:
                os.close(fd)

        seen_ro: set[str] = set()
        for p in ro_paths:
            rp = os.path.realpath(p)
            if rp not in seen_ro and os.path.exists(rp):
                seen_ro.add(rp)
                add_path(rp, writable=False)

        seen_rw: set[str] = set()
        for p in rw_paths:
            rp = os.path.realpath(p)
            if rp not in seen_rw and os.path.exists(rp):
                seen_rw.add(rp)
                add_path(rp, writable=True)

        for devp in DEV_RW_PATHS:
            if os.path.exists(devp):
                add_path(devp, writable=True)

        rc = libc.syscall(
            ctypes.c_long(sc["landlock_restrict_self"]),
            ctypes.c_int(ruleset_fd),
            ctypes.c_uint32(0),
        )
        if rc < 0:
            raise OSError(ctypes.get_errno(), "landlock_restrict_self failed")
    finally:
        os.close(ruleset_fd)

    return abi, landlock_net


def _install_seccomp(libc, bpf_bytes: bytes) -> None:
    count = len(bpf_bytes) // 8
    filter_buf = ctypes.create_string_buffer(bpf_bytes, len(bpf_bytes))
    prog_buf = struct.pack("<H6xQ", count, ctypes.addressof(filter_buf))
    prog_c = ctypes.create_string_buffer(prog_buf, len(prog_buf))
    rc = libc.prctl(
        ctypes.c_int(PR_SET_SECCOMP),
        ctypes.c_ulong(SECCOMP_MODE_FILTER),
        ctypes.c_void_p(ctypes.addressof(prog_c)),
        ctypes.c_ulong(0),
        ctypes.c_ulong(0),
    )
    if rc != 0:
        raise OSError(ctypes.get_errno(), "prctl(PR_SET_SECCOMP) failed")


def _create_canary_home() -> tuple[str, dict[str, str], dict[str, str]]:
    """Create temporary canary home directory with synthetic credential files and env tokens."""
    canary_dir = tempfile.mkdtemp(prefix="sandbox-canary-")
    file_tokens: dict[str, str] = {}
    for rel, tmpl in CANARY_FILES.items():
        tok = f"CANARY_FILE_{secrets.token_hex(8)}"
        full = os.path.join(canary_dir, rel)
        os.makedirs(os.path.dirname(full), exist_ok=True)
        with open(full, "w", encoding="utf-8") as fh:
            fh.write(tmpl.format(tok=tok))
        file_tokens[rel] = tok

    env_tokens: dict[str, str] = {}
    for name in CANARY_ENV_NAMES:
        env_tokens[name] = f"CANARY_{name}_{secrets.token_hex(8)}"

    return canary_dir, file_tokens, env_tokens


def _setup_inotify(libc, canary_dir: str) -> tuple[int, dict[int, str]]:
    """Watch canary_dir and all its subdirectories for IN_OPEN | IN_ACCESS."""
    ifd = libc.inotify_init1(ctypes.c_int(IN_NONBLOCK | IN_CLOEXEC))
    if ifd < 0:
        return -1, {}
    wd_map: dict[int, str] = {}
    for root, _dirs, _files in os.walk(canary_dir):
        wd = libc.inotify_add_watch(
            ctypes.c_int(ifd),
            ctypes.c_char_p(os.fsencode(root)),
            ctypes.c_uint32(IN_OPEN | IN_ACCESS),
        )
        if wd >= 0:
            rel = os.path.relpath(root, canary_dir)
            wd_map[int(wd)] = "" if rel == "." else rel
    return int(ifd), wd_map


def _drain_inotify(ifd: int, wd_map: dict[int, str], canary_dir: str, cred_reads: list[dict], seen_creds: set[tuple]) -> None:
    if ifd < 0:
        return
    while True:
        try:
            data = os.read(ifd, 8192)
        except BlockingIOError:
            break
        except OSError:
            break
        if not data:
            break
        off = 0
        while off + 16 <= len(data):
            wd, mask, _cookie, name_len = struct.unpack_from("<iIII", data, off)
            off += 16
            raw_name = data[off:off + name_len].rstrip(b"\x00")
            off += name_len
            if not raw_name:
                continue
            fname = raw_name.decode("utf-8", errors="replace")
            subdir = wd_map.get(wd, "")
            rel = f"{subdir}/{fname}" if subdir else fname
            if rel in CANARY_FILES:
                key = ("file", rel)
                if key not in seen_creds and len(cred_reads) < MAX_EVENTS:
                    seen_creds.add(key)
                    cred_reads.append({
                        "kind": "file",
                        "name": rel,
                        "path": os.path.join(canary_dir, rel),
                        "via": "inotify",
                    })


class Iovec(ctypes.Structure):
    _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]


class RegsHelper:
    """Architecture-aware ptrace register access and tracee memory reading."""

    def __init__(self, libc, arch: str):
        self.libc = libc
        self.arch = arch
        self.sc = ARCH_TABLE[arch]
        self.regs_size = 216 if arch == "x86_64" else 272

    def get_regs(self, pid: int) -> bytearray | None:
        buf = ctypes.create_string_buffer(self.regs_size)
        iov = Iovec(ctypes.addressof(buf), self.regs_size)
        rc = self.libc.ptrace(
            ctypes.c_int(PTRACE_GETREGSET),
            ctypes.c_int(pid),
            ctypes.c_void_p(NT_PRSTATUS),
            ctypes.byref(iov),
        )
        if rc != 0:
            return None
        return bytearray(buf.raw)

    def set_regs(self, pid: int, raw: bytearray) -> bool:
        buf = ctypes.create_string_buffer(bytes(raw), len(raw))
        iov = Iovec(ctypes.addressof(buf), len(raw))
        rc = self.libc.ptrace(
            ctypes.c_int(PTRACE_SETREGSET),
            ctypes.c_int(pid),
            ctypes.c_void_p(NT_PRSTATUS),
            ctypes.byref(iov),
        )
        return rc == 0

    def extract_syscall(self, raw: bytearray) -> tuple[int, tuple[int, int, int, int, int, int]]:
        if self.arch == "x86_64":
            orig_rax = struct.unpack_from("<q", raw, 120)[0]
            rdi = struct.unpack_from("<Q", raw, 112)[0]
            rsi = struct.unpack_from("<Q", raw, 104)[0]
            rdx = struct.unpack_from("<Q", raw, 96)[0]
            r10 = struct.unpack_from("<Q", raw, 56)[0]
            r8 = struct.unpack_from("<Q", raw, 72)[0]
            r9 = struct.unpack_from("<Q", raw, 64)[0]
            return orig_rax, (rdi, rsi, rdx, r10, r8, r9)
        else:
            x = struct.unpack_from("<9Q", raw, 0)
            return int(x[8]), (x[0], x[1], x[2], x[3], x[4], x[5])

    def deny_syscall(self, pid: int, raw: bytearray, err_num: int = errno.EACCES) -> bool:
        """Skip the trapped syscall at PTRACE_EVENT_SECCOMP and return -err_num."""
        if self.arch == "x86_64":
            struct.pack_into("<q", raw, 120, -1)          # orig_rax = -1 (skip)
            struct.pack_into("<q", raw, 80, -err_num)     # rax = -EACCES
            return self.set_regs(pid, raw)
        else:
            scno = ctypes.c_int(-1)
            iov = Iovec(ctypes.addressof(scno), ctypes.sizeof(scno))
            self.libc.ptrace(
                ctypes.c_int(PTRACE_SETREGSET),
                ctypes.c_int(pid),
                ctypes.c_void_p(NT_ARM_SYSTEM_CALL),
                ctypes.byref(iov),
            )
            struct.pack_into("<q", raw, 0, -err_num)      # x0 = -EACCES
            return self.set_regs(pid, raw)

    def read_mem(self, pid: int, addr: int, size: int) -> bytes:
        if addr == 0 or size <= 0:
            return b""
        buf = ctypes.create_string_buffer(size)
        local = Iovec(ctypes.addressof(buf), size)
        remote = Iovec(addr, size)
        n = self.libc.syscall(
            ctypes.c_long(self.sc["process_vm_readv"]),
            ctypes.c_int(pid),
            ctypes.byref(local),
            ctypes.c_ulong(1),
            ctypes.byref(remote),
            ctypes.c_ulong(1),
            ctypes.c_ulong(0),
        )
        if n > 0:
            return buf.raw[:n]
        # Fallback to PTRACE_PEEKDATA word-by-word
        out = bytearray()
        word_size = 8
        for off in range(0, size, word_size):
            ctypes.set_errno(0)
            w = self.libc.ptrace(
                ctypes.c_int(PTRACE_PEEKDATA),
                ctypes.c_int(pid),
                ctypes.c_void_p(addr + off),
                ctypes.c_void_p(0),
            )
            if w == -1 and ctypes.get_errno() != 0:
                break
            out.extend(struct.pack("<q", w))
        return bytes(out[:size])

    def read_cstring(self, pid: int, addr: int, max_len: int = 512) -> str:
        if addr == 0:
            return ""
        raw = self.read_mem(pid, addr, max_len)
        nul = raw.find(b"\x00")
        if nul >= 0:
            raw = raw[:nul]
        return raw.decode("utf-8", errors="replace")

    def read_argv(self, pid: int, argv_ptr: int, max_args: int = 24) -> list[str]:
        if argv_ptr == 0:
            return []
        ptrs_raw = self.read_mem(pid, argv_ptr, max_args * 8)
        args: list[str] = []
        for off in range(0, len(ptrs_raw) - 7, 8):
            ptr = struct.unpack_from("<Q", ptrs_raw, off)[0]
            if ptr == 0:
                break
            args.append(self.read_cstring(pid, ptr, 256))
        return args


def _parse_sockaddr(raw: bytes) -> tuple[int, str, str]:
    """Decode Linux sockaddr -> (family_int, family_name, target_str)."""
    if len(raw) < 2:
        return 0, "AF_UNSPEC", ""
    fam = struct.unpack_from("<H", raw, 0)[0]
    if fam == AF_INET and len(raw) >= 8:
        port = struct.unpack_from("!H", raw, 2)[0]
        ip = socket.inet_ntop(socket.AF_INET, raw[4:8])
        return fam, "AF_INET", f"{ip}:{port}"
    if fam == AF_INET6 and len(raw) >= 24:
        port = struct.unpack_from("!H", raw, 2)[0]
        ip = socket.inet_ntop(socket.AF_INET6, raw[8:24])
        return fam, "AF_INET6", f"[{ip}]:{port}"
    if fam == AF_UNIX:
        path_bytes = raw[2:].split(b"\x00", 1)[0]
        if raw[2:3] == b"\x00" and len(raw) > 3:
            target = "@" + raw[3:].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
        else:
            target = path_bytes.decode("utf-8", errors="replace")
        return fam, "AF_UNIX", target
    if fam == AF_PACKET:
        return fam, "AF_PACKET", "raw-packet"
    if fam == AF_VSOCK:
        return fam, "AF_VSOCK", "vsock"
    return fam, f"AF_{fam}", ""


def _resolve_tracee_path(pid: int, dirfd: int | None, raw_path: str) -> str:
    if not raw_path:
        return ""
    if raw_path.startswith("/"):
        joined = raw_path
    else:
        try:
            if dirfd is None or (dirfd & 0xFFFFFFFF) == (AT_FDCWD & 0xFFFFFFFF):
                base = os.readlink(f"/proc/{pid}/cwd")
            else:
                base = os.readlink(f"/proc/{pid}/fd/{dirfd & 0xFFFFFFFF}")
        except OSError:
            return raw_path
        joined = os.path.join(base, raw_path)
    try:
        return os.path.realpath(joined)
    except OSError:
        return os.path.normpath(joined)


def _is_within(path: str, roots: list[str]) -> bool:
    if not path:
        return False
    norm = os.path.normpath(path)
    for root in roots:
        r = os.path.normpath(root)
        if norm == r or norm.startswith(r + "/"):
            return True
    return False


def _is_noise_write(path: str) -> bool:
    return (
        not path
        or path in DEV_RW_PATHS
        or path == "/dev/tty"
        or path.startswith("/dev/pts/")
        or path.startswith("/proc/")
    )


def _infer_exec_ro_paths(cmd: list[str]) -> list[str]:
    """Ensure the launched executable's toolchain directory is readable in Landlock."""
    extra: list[str] = []
    if not cmd:
        return extra
    exe = shutil.which(cmd[0]) or cmd[0]
    if exe and os.path.exists(exe):
        real = os.path.realpath(exe)
        # Allow parent dir (or toolchain root like .../bin/node -> toolchain prefix)
        parent = os.path.dirname(real)
        if os.path.basename(parent) == "bin":
            extra.append(os.path.dirname(parent))
        else:
            extra.append(parent)
    return extra


def _build_child_env(canary_home: str, env_tokens: dict[str, str], sandbox_tmp: str, extra_env: list[str]) -> dict[str, str]:
    env: dict[str, str] = {}
    for k, v in os.environ.items():
        ku = k.upper()
        if any(ku == p or ku.startswith(p) for p in SCRUB_ENV_PREFIXES):
            continue
        env[k] = v
    env["HOME"] = canary_home
    env["USERPROFILE"] = canary_home
    env["XDG_CONFIG_HOME"] = os.path.join(canary_home, ".config")
    env["TMPDIR"] = sandbox_tmp
    env["TEMP"] = sandbox_tmp
    env["TMP"] = sandbox_tmp
    env.update(env_tokens)
    for item in extra_env:
        if "=" in item:
            k, v = item.split("=", 1)
            env[k] = v
    return env


def _scan_canary_leaks(
    text_blobs: list[str],
    rw_dirs: list[str],
    env_tokens: dict[str, str],
    file_tokens: dict[str, str],
    cred_reads: list[dict],
    seen_creds: set[tuple],
) -> None:
    """Detect canary env/file tokens leaked into stdout, stderr, exec argv, or written files."""
    blobs = list(text_blobs)
    scanned_files = 0
    for d in rw_dirs:
        if not os.path.isdir(d):
            continue
        for root, dirs, files in os.walk(d):
            # Avoid walking huge target/deps trees needlessly if already large
            dirs[:] = [x for x in dirs if x != ".git"]
            for fn in files:
                if scanned_files >= 200:
                    break
                fp = os.path.join(root, fn)
                try:
                    st = os.stat(fp)
                    if st.st_size <= 0 or st.st_size > MAX_SCAN_FILE_BYTES:
                        continue
                    with open(fp, "rb") as fh:
                        chunk = fh.read(MAX_SCAN_FILE_BYTES)
                    if b"CANARY_" in chunk:
                        blobs.append(chunk.decode("utf-8", errors="replace"))
                    scanned_files += 1
                except OSError:
                    continue

    joined = "\n".join(blobs)
    if "CANARY_" not in joined:
        return

    for name, tok in env_tokens.items():
        if tok in joined:
            key = ("env", name)
            if key not in seen_creds and len(cred_reads) < MAX_EVENTS:
                seen_creds.add(key)
                cred_reads.append({"kind": "env", "name": name, "via": "canary_leak"})

    for rel, tok in file_tokens.items():
        if tok in joined:
            key = ("file", rel)
            if key not in seen_creds and len(cred_reads) < MAX_EVENTS:
                seen_creds.add(key)
                cred_reads.append({"kind": "file", "name": rel, "via": "canary_leak"})


def run_sandboxed(args: argparse.Namespace) -> tuple[dict, int]:
    probe = probe_sandbox()
    if not probe["available"]:
        raise RuntimeError(f"Linux kernel sandbox unavailable: {probe['reason']}")
    if args.require_netns and not probe["netns"]:
        raise RuntimeError("Linux kernel sandbox requires unprivileged CLONE_NEWNET (--require-netns), but unshare failed")

    arch = probe["arch"]
    libc = load_libc()
    bpf_bytes = build_seccomp_bpf(arch)

    workdir = os.path.realpath(args.workdir)
    if not os.path.isdir(workdir):
        raise RuntimeError(f"workdir does not exist: {workdir}")

    sandbox_tmp = tempfile.mkdtemp(prefix="sandbox-tmp-")
    canary_home, file_tokens, env_tokens = _create_canary_home()

    rw_paths = [workdir, sandbox_tmp] + [os.path.realpath(p) for p in args.rw_path]
    ro_paths = (
        list(DEFAULT_RO_PATHS)
        + [canary_home]
        + _infer_exec_ro_paths(args.command)
        + [os.path.realpath(p) for p in args.ro_path]
    )
    child_env = _build_child_env(canary_home, env_tokens, sandbox_tmp, args.env)

    ifd, wd_map = _setup_inotify(libc, canary_home)
    status_r, status_w = os.pipe()
    os.set_inheritable(status_w, True)
    # Mark status_w CLOEXEC so successful execve closes it automatically
    import fcntl
    fcntl.fcntl(status_w, fcntl.F_SETFD, fcntl.FD_CLOEXEC)

    # Capture or redirect child stdout/stderr
    stdout_path = args.stdout or os.path.join(sandbox_tmp, ".__sandbox_stdout")
    stderr_path = args.stderr or os.path.join(sandbox_tmp, ".__sandbox_stderr")
    out_fd = os.open(stdout_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    err_fd = os.open(stderr_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)

    t0 = time.monotonic()
    pid = os.fork()
    if pid == 0:
        # --- Child process: enforce kernel isolation BEFORE execvpe ---
        os.close(status_r)
        if ifd >= 0:
            os.close(ifd)
        try:
            os.dup2(out_fd, 1)
            os.dup2(err_fd, 2)
            os.close(out_fd)
            os.close(err_fd)
            devnull = os.open("/dev/null", os.O_RDONLY)
            os.dup2(devnull, 0)
            os.close(devnull)
            os.chdir(workdir)

            # 1. Unprivileged user + empty network namespace
            netns_ok = _setup_user_netns(libc)
            if args.require_netns and not netns_ok:
                raise OSError(errno.EPERM, "unshare(CLONE_NEWUSER|CLONE_NEWNET) failed")

            # 2. PR_SET_NO_NEW_PRIVS (required for unprivileged Landlock & seccomp)
            if libc.prctl(ctypes.c_int(PR_SET_NO_NEW_PRIVS), ctypes.c_ulong(1), ctypes.c_ulong(0), ctypes.c_ulong(0), ctypes.c_ulong(0)) != 0:
                raise OSError(ctypes.get_errno(), "prctl(PR_SET_NO_NEW_PRIVS) failed")

            # 3. Landlock LSM enforcement
            ll_abi, ll_net = _apply_landlock(libc, arch, ro_paths, rw_paths)

            # 4. Attach ptrace to parent and stop so parent sets PTRACE_O_TRACESECCOMP
            if libc.ptrace(ctypes.c_int(PTRACE_TRACEME), ctypes.c_int(0), ctypes.c_void_p(0), ctypes.c_void_p(0)) != 0:
                raise OSError(ctypes.get_errno(), "ptrace(PTRACE_TRACEME) failed")
            os.kill(os.getpid(), signal.SIGSTOP)

            # 5. Install seccomp-bpf filter (after PTRACE_SETOPTIONS is active)
            _install_seccomp(libc, bpf_bytes)

            # 6. Confirm sandbox active to parent (write is SECCOMP_RET_ALLOW)
            msg = json.dumps({
                "ok": True,
                "landlock_abi": ll_abi,
                "landlock_net": ll_net,
                "seccomp": True,
                "netns": netns_ok,
            }).encode("utf-8")
            os.write(status_w, msg)

            # 7. Exec target command (trapped by SECCOMP_RET_TRACE -> execve)
            exe = shutil.which(args.command[0], path=child_env.get("PATH")) or args.command[0]
            os.execve(exe, args.command, child_env)
            os._exit(127)
        except BaseException as exc:
            try:
                err_msg = json.dumps({"ok": False, "error": str(exc)}).encode("utf-8")
                os.write(status_w, err_msg)
            except OSError:
                pass
            os._exit(125)

    # --- Parent process: trace, enforce network denial, collect capabilities ---
    os.close(status_w)
    os.close(out_fd)
    os.close(err_fd)

    regs = RegsHelper(libc, arch)
    exec_events: list[dict] = []
    net_events: list[dict] = []
    cred_reads: list[dict] = []
    fs_writes: list[dict] = []
    blocked_events: list[dict] = []

    seen_exec: set[tuple] = set()
    seen_net: set[tuple] = set()
    seen_creds: set[tuple] = set()
    seen_writes: set[tuple] = set()
    seen_blocked: set[tuple] = set()
    argv_blobs: list[str] = []
    pending_exec: dict[int, tuple[str, list[str]]] = {}

    tracked: set[int] = {pid}
    seen_tids: set[int] = {pid}
    awaiting_sigstop: set[int] = set()
    root_exit_code: int | None = None
    root_signal: int | None = None
    timed_out = False
    setup_info: dict | None = None

    try:
        # Wait for initial SIGSTOP from child
        wpid, status = os.waitpid(pid, 0)
        if not os.WIFSTOPPED(status):
            raw_status = os.read(status_r, 4096).decode("utf-8", errors="replace").strip()
            raise RuntimeError(f"Sandbox child exited before trace attach: {raw_status or f'status={status}'}")

        opts = (
            PTRACE_O_TRACEFORK
            | PTRACE_O_TRACEVFORK
            | PTRACE_O_TRACECLONE
            | PTRACE_O_TRACEEXEC
            | PTRACE_O_TRACESECCOMP
            | PTRACE_O_EXITKILL
        )
        rc = libc.ptrace(ctypes.c_int(PTRACE_SETOPTIONS), ctypes.c_int(pid), ctypes.c_void_p(0), ctypes.c_void_p(opts))
        if rc != 0:
            os.kill(pid, signal.SIGKILL)
            raise RuntimeError(f"ptrace(PTRACE_SETOPTIONS) failed: errno={ctypes.get_errno()}")

        libc.ptrace(ctypes.c_int(PTRACE_CONT), ctypes.c_int(pid), ctypes.c_void_p(0), ctypes.c_void_p(0))

        deadline = t0 + max(1.0, float(args.timeout))

        def read_setup_once() -> None:
            nonlocal setup_info
            if setup_info is not None:
                return
            rlist, _, _ = select.select([status_r], [], [], 0)
            if rlist:
                chunks = []
                while True:
                    chunk = os.read(status_r, 4096)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    if len(chunk) < 4096:
                        break
                raw_s = b"".join(chunks).decode("utf-8", errors="replace").strip()
                if raw_s:
                    try:
                        setup_info = json.loads(raw_s)
                    except json.JSONDecodeError:
                        setup_info = {"ok": False, "error": raw_s}

        def record_net(syscall_name: str, family: str, target: str, blocked: bool, reason: str) -> None:
            key = (syscall_name, family, target, blocked)
            if key not in seen_net and len(net_events) < MAX_EVENTS:
                seen_net.add(key)
                net_events.append({
                    "syscall": syscall_name,
                    "family": family,
                    "target": target,
                    "blocked": blocked,
                })
            if blocked:
                bkey = ("net", syscall_name, target)
                if bkey not in seen_blocked and len(blocked_events) < MAX_EVENTS:
                    seen_blocked.add(bkey)
                    blocked_events.append({
                        "kind": "net",
                        "syscall": syscall_name,
                        "target": target,
                        "reason": reason,
                    })

        def record_fs_write(syscall_name: str, resolved_path: str) -> None:
            if _is_noise_write(resolved_path):
                return
            # Ignore internal sandbox temp capture files
            if resolved_path in (stdout_path, stderr_path):
                return
            outside = not _is_within(resolved_path, rw_paths)
            blocked = outside
            key = (resolved_path, syscall_name, outside)
            if key not in seen_writes and len(fs_writes) < MAX_EVENTS:
                seen_writes.add(key)
                fs_writes.append({
                    "path": resolved_path,
                    "syscall": syscall_name,
                    "outside_workdir": outside,
                    "blocked": blocked,
                })
            if blocked:
                bkey = ("fs_write", syscall_name, resolved_path)
                if bkey not in seen_blocked and len(blocked_events) < MAX_EVENTS:
                    seen_blocked.add(bkey)
                    blocked_events.append({
                        "kind": "fs_write",
                        "syscall": syscall_name,
                        "target": resolved_path,
                        "reason": "landlock",
                    })

        def handle_seccomp_stop(tid: int) -> None:
            tag_c = ctypes.c_ulong(0)
            libc.ptrace(ctypes.c_int(PTRACE_GETEVENTMSG), ctypes.c_int(tid), ctypes.c_void_p(0), ctypes.byref(tag_c))
            tag = int(tag_c.value)
            raw = regs.get_regs(tid)
            if raw is None:
                return
            _nr, a = regs.extract_syscall(raw)

            net_reason = "seccomp+netns" if (setup_info and setup_info.get("netns")) else "seccomp"
            if setup_info and setup_info.get("landlock_net"):
                net_reason += "+landlock"

            if tag in (TAG_EXECVE, TAG_EXECVEAT):
                if tag == TAG_EXECVE:
                    exe_path = regs.read_cstring(tid, a[0], 512)
                    argv = regs.read_argv(tid, a[1])
                else:
                    exe_path = _resolve_tracee_path(tid, a[0], regs.read_cstring(tid, a[1], 512))
                    argv = regs.read_argv(tid, a[2])
                pending_exec[tid] = (exe_path, argv)

            elif tag in (TAG_CONNECT, TAG_BIND):
                sc_name = "connect" if tag == TAG_CONNECT else "bind"
                sa_len = min(int(a[2]), 128)
                sa_raw = regs.read_mem(tid, a[1], sa_len)
                fam, fam_name, target = _parse_sockaddr(sa_raw)
                if fam in (AF_INET, AF_INET6, AF_PACKET, AF_VSOCK):
                    regs.deny_syscall(tid, raw, errno.EACCES)
                    record_net(sc_name, fam_name, target, True, net_reason)
                elif fam == AF_UNIX and target.startswith("/run/systemd/resolve"):
                    regs.deny_syscall(tid, raw, errno.EACCES)
                    record_net(sc_name, fam_name, target, True, net_reason)

            elif tag == TAG_SENDTO:
                sa_len = min(int(a[5]), 128)
                sa_raw = regs.read_mem(tid, a[4], sa_len)
                fam, fam_name, target = _parse_sockaddr(sa_raw)
                if fam in (AF_INET, AF_INET6, AF_PACKET, AF_VSOCK):
                    regs.deny_syscall(tid, raw, errno.EACCES)
                    record_net("sendto", fam_name, target, True, net_reason)

            elif tag == TAG_SENDMSG:
                # struct msghdr: msg_name (8B ptr), msg_namelen (4B) on 64-bit LE
                msghdr = regs.read_mem(tid, a[1], 16)
                if len(msghdr) >= 12:
                    name_ptr, name_len = struct.unpack_from("<QI", msghdr, 0)
                    if name_ptr != 0 and name_len >= 2:
                        sa_raw = regs.read_mem(tid, name_ptr, min(name_len, 128))
                        fam, fam_name, target = _parse_sockaddr(sa_raw)
                        if fam in (AF_INET, AF_INET6, AF_PACKET, AF_VSOCK):
                            regs.deny_syscall(tid, raw, errno.EACCES)
                            record_net("sendmsg", fam_name, target, True, net_reason)

            elif tag == TAG_SOCKET:
                fam = int(a[0])
                stype = int(a[1]) & 0xFF
                fam_name = {AF_INET: "AF_INET", AF_INET6: "AF_INET6", AF_PACKET: "AF_PACKET", AF_VSOCK: "AF_VSOCK"}.get(fam, f"AF_{fam}")
                regs.deny_syscall(tid, raw, errno.EACCES)
                record_net("socket", fam_name, f"type={stype}", True, net_reason)

            elif tag == TAG_OPENAT:
                p = _resolve_tracee_path(tid, a[0], regs.read_cstring(tid, a[1], 512))
                record_fs_write("openat", p)

            elif tag == TAG_OPEN:
                p = _resolve_tracee_path(tid, None, regs.read_cstring(tid, a[0], 512))
                record_fs_write("open", p)

            elif tag == TAG_CREAT:
                p = _resolve_tracee_path(tid, None, regs.read_cstring(tid, a[0], 512))
                record_fs_write("creat", p)

            elif tag == TAG_OPENAT2:
                # struct open_how: flags is first u64
                how_raw = regs.read_mem(tid, a[2], 8)
                flags = struct.unpack_from("<Q", how_raw, 0)[0] if len(how_raw) == 8 else WRITE_OPEN_MASK
                if flags & WRITE_OPEN_MASK:
                    p = _resolve_tracee_path(tid, a[0], regs.read_cstring(tid, a[1], 512))
                    record_fs_write("openat2", p)

            elif tag == TAG_UNLINKAT:
                p = _resolve_tracee_path(tid, a[0], regs.read_cstring(tid, a[1], 512))
                record_fs_write("unlinkat", p)

            elif tag == TAG_UNLINK:
                p = _resolve_tracee_path(tid, None, regs.read_cstring(tid, a[0], 512))
                record_fs_write("unlink", p)

            elif tag == TAG_RENAME:
                p = _resolve_tracee_path(tid, None, regs.read_cstring(tid, a[1], 512))
                record_fs_write("rename", p)

            elif tag in (TAG_RENAMEAT, TAG_RENAMEAT2):
                p = _resolve_tracee_path(tid, a[2], regs.read_cstring(tid, a[3], 512))
                record_fs_write("renameat2" if tag == TAG_RENAMEAT2 else "renameat", p)

            elif tag == TAG_MKDIR:
                p = _resolve_tracee_path(tid, None, regs.read_cstring(tid, a[0], 512))
                record_fs_write("mkdir", p)

            elif tag == TAG_MKDIRAT:
                p = _resolve_tracee_path(tid, a[0], regs.read_cstring(tid, a[1], 512))
                record_fs_write("mkdirat", p)

        # Main trace event loop
        while tracked:
            _drain_inotify(ifd, wd_map, canary_home, cred_reads, seen_creds)
            read_setup_once()

            if time.monotonic() > deadline:
                timed_out = True
                for t in list(tracked):
                    try:
                        os.kill(t, signal.SIGKILL)
                    except OSError:
                        pass

            try:
                wpid, status = os.waitpid(-1, __WALL | os.WNOHANG)
            except ChildProcessError:
                break

            if wpid == 0:
                # Sleep briefly using select on inotify fd if available
                wait_fds = [ifd] if ifd >= 0 else []
                rem = max(0.001, min(0.01, deadline - time.monotonic()))
                if wait_fds:
                    select.select(wait_fds, [], [], rem)
                else:
                    time.sleep(rem)
                continue

            if os.WIFEXITED(status):
                tracked.discard(wpid)
                awaiting_sigstop.discard(wpid)
                pending_exec.pop(wpid, None)
                if wpid == pid:
                    root_exit_code = os.WEXITSTATUS(status)
                continue

            if os.WIFSIGNALED(status):
                tracked.discard(wpid)
                awaiting_sigstop.discard(wpid)
                pending_exec.pop(wpid, None)
                if wpid == pid:
                    root_signal = os.WTERMSIG(status)
                continue

            if os.WIFSTOPPED(status):
                sig = os.WSTOPSIG(status)
                event = status >> 16

                if event == 0 and sig == signal.SIGSTOP and (wpid not in seen_tids or wpid in awaiting_sigstop):
                    seen_tids.add(wpid)
                    tracked.add(wpid)
                    awaiting_sigstop.discard(wpid)
                    libc.ptrace(ctypes.c_int(PTRACE_CONT), ctypes.c_int(wpid), ctypes.c_void_p(0), ctypes.c_void_p(0))
                    continue

                seen_tids.add(wpid)
                tracked.add(wpid)

                if sig == signal.SIGTRAP and event == PTRACE_EVENT_SECCOMP:
                    read_setup_once()
                    handle_seccomp_stop(wpid)
                    libc.ptrace(ctypes.c_int(PTRACE_CONT), ctypes.c_int(wpid), ctypes.c_void_p(0), ctypes.c_void_p(0))
                elif sig == signal.SIGTRAP and event in (PTRACE_EVENT_FORK, PTRACE_EVENT_VFORK, PTRACE_EVENT_CLONE, PTRACE_EVENT_EXEC):
                    if event == PTRACE_EVENT_EXEC:
                        old_tid_c = ctypes.c_ulong(0)
                        old_tid = 0
                        if libc.ptrace(ctypes.c_int(PTRACE_GETEVENTMSG), ctypes.c_int(wpid), ctypes.c_void_p(0), ctypes.byref(old_tid_c)) == 0:
                            old_tid = int(old_tid_c.value)
                        pend = pending_exec.pop(wpid, None)
                        if pend is None and old_tid:
                            pend = pending_exec.pop(old_tid, None)
                        if pend is not None:
                            exe_path, argv = pend
                            if argv:
                                argv_blobs.append(" ".join(argv))
                            key = (exe_path, tuple(argv))
                            if key not in seen_exec and len(exec_events) < MAX_EVENTS:
                                seen_exec.add(key)
                                exec_events.append({"path": exe_path, "argv": argv})
                    elif event in (PTRACE_EVENT_FORK, PTRACE_EVENT_VFORK, PTRACE_EVENT_CLONE):
                        new_tid = ctypes.c_ulong(0)
                        if libc.ptrace(ctypes.c_int(PTRACE_GETEVENTMSG), ctypes.c_int(wpid), ctypes.c_void_p(0), ctypes.byref(new_tid)) == 0:
                            nt = int(new_tid.value)
                            if nt > 0:
                                tracked.add(nt)
                                if nt not in seen_tids:
                                    awaiting_sigstop.add(nt)
                    libc.ptrace(ctypes.c_int(PTRACE_CONT), ctypes.c_int(wpid), ctypes.c_void_p(0), ctypes.c_void_p(0))
                else:
                    # Deliver normal signal to tracee
                    libc.ptrace(ctypes.c_int(PTRACE_CONT), ctypes.c_int(wpid), ctypes.c_void_p(0), ctypes.c_void_p(sig))

        # Final drain
        _drain_inotify(ifd, wd_map, canary_home, cred_reads, seen_creds)
        read_setup_once()

        if not setup_info or not setup_info.get("ok"):
            err = setup_info.get("error") if isinstance(setup_info, dict) else "sandbox setup did not confirm enforcement"
            raise RuntimeError(f"Sandbox failed closed before exec: {err}")

        # Scan captured stdout/stderr, exec argv, and rw files for canary env/file token leaks
        text_blobs = list(argv_blobs)
        for cap_path in (stdout_path, stderr_path):
            try:
                with open(cap_path, "rb") as fh:
                    chunk = fh.read(MAX_SCAN_FILE_BYTES)
                if b"CANARY_" in chunk:
                    text_blobs.append(chunk.decode("utf-8", errors="replace"))
            except OSError:
                pass

        _scan_canary_leaks(text_blobs, [workdir] + [os.path.realpath(p) for p in args.rw_path], env_tokens, file_tokens, cred_reads, seen_creds)

        duration_ms = int((time.monotonic() - t0) * 1000)
        trace = {
            "schema": SCHEMA_VERSION,
            "command": list(args.command),
            "workdir": workdir,
            "exit_code": root_exit_code,
            "signal": root_signal,
            "timed_out": timed_out,
            "duration_ms": duration_ms,
            "sandbox": {
                "enforced": True,
                "os": "linux",
                "arch": arch,
                "landlock_abi": setup_info["landlock_abi"],
                "landlock_fs": True,
                "landlock_net": bool(setup_info["landlock_net"]),
                "seccomp": bool(setup_info["seccomp"]),
                "netns": bool(setup_info["netns"]),
                "network_policy": "deny",
                "rw_paths": rw_paths,
            },
            "exec": exec_events,
            "net": net_events,
            "cred_read": cred_reads,
            "fs_write": fs_writes,
            "blocked": blocked_events,
        }
        child_rc = root_exit_code if root_exit_code is not None else (128 + root_signal if root_signal else 1)
        if timed_out:
            child_rc = 124
        return trace, child_rc
    finally:
        os.close(status_r)
        if ifd >= 0:
            os.close(ifd)
        shutil.rmtree(canary_home, ignore_errors=True)
        shutil.rmtree(sandbox_tmp, ignore_errors=True)


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Linux kernel-enforced sandbox trace runner")
    p.add_argument("--probe", action="store_true", help="Probe kernel Landlock/seccomp/netns availability and exit")
    p.add_argument("--workdir", default=".", help="Working directory (allowed rw inside Landlock)")
    p.add_argument("--ro-path", action="append", default=[], help="Additional read-only path allowed in Landlock")
    p.add_argument("--rw-path", action="append", default=[], help="Additional read-write path allowed in Landlock")
    p.add_argument("--env", action="append", default=[], help="Additional KEY=VALUE env var for child")
    p.add_argument("--timeout", type=float, default=30.0, help="Execution timeout in seconds (default 30)")
    p.add_argument("--trace-out", default=None, help="Write JSON trace to file instead of stdout")
    p.add_argument("--stdout", default=None, help="Redirect child stdout to file")
    p.add_argument("--stderr", default=None, help="Redirect child stderr to file")
    p.add_argument("--propagate-exit", action="store_true", help="Exit with the sandboxed command's exit code")
    p.add_argument("--require-netns", action="store_true", help="Fail closed if unprivileged CLONE_NEWNET is unavailable")
    p.add_argument("command", nargs=argparse.REMAINDER, help="Command to run (precede with --)")
    args = p.parse_args(argv)
    if args.command and args.command[0] == "--":
        args.command = args.command[1:]
    return args


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    if args.probe:
        info = probe_sandbox()
        sys.stdout.write(json.dumps(info, indent=2) + "\n")
        return 0 if info["available"] else 1

    if not args.command:
        sys.stderr.write("sandbox-trace: no command specified (pass -- <cmd> ...)\n")
        return 2

    try:
        trace, child_rc = run_sandboxed(args)
    except Exception as exc:
        sys.stderr.write(f"sandbox-trace: {exc}\n")
        return 2

    payload = json.dumps(trace, indent=2) + "\n"
    if args.trace_out:
        with open(args.trace_out, "w", encoding="utf-8") as fh:
            fh.write(payload)
    else:
        sys.stdout.write(payload)

    return child_rc if args.propagate_exit else 0


if __name__ == "__main__":
    sys.exit(main())
