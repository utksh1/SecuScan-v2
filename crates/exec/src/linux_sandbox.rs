//! Linux per-child filesystem and network capability enforcement.
//!
//! Rulesets are assembled before `fork`; the pre-exec hook only applies the
//! already-created Landlock domain and a tiny seccomp filter.

use landlock::{
    Access, AccessFs, PathBeneath, PathFd, Ruleset, RulesetAttr, RulesetCreated,
    RulesetCreatedAttr, RulesetStatus, ABI,
};
use std::io;
use std::path::{Path, PathBuf};

pub(crate) fn prepare_ruleset(
    workdir: &Path,
    read_paths: &[PathBuf],
) -> io::Result<RulesetCreated> {
    let abi = ABI::V1;
    let read = AccessFs::from_read(abi);
    let read_file = AccessFs::from_read(abi) & AccessFs::ReadFile;
    let runtime = read | AccessFs::Execute;
    let all = AccessFs::from_all(abi);
    let dev_null = AccessFs::ReadFile | AccessFs::WriteFile;
    let ruleset = Ruleset::default()
        .handle_access(all)
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?
        .create()
        .map_err(|_| io::Error::from_raw_os_error(libc::ENOSYS))?;

    let mut ruleset = ruleset;
    let mut granted_system_paths = Vec::new();
    for path in [
        "/usr",
        "/bin",
        "/sbin",
        "/lib",
        "/lib64",
        "/etc/ssl/certs",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/gai.conf",
        "/etc/passwd",
        "/etc/group",
        "/etc/ld.so.cache",
        "/dev/null",
        "/dev/zero",
        "/dev/urandom",
        "/dev/random",
    ] {
        let path = Path::new(path);
        if !path.exists() {
            continue;
        }
        let canonical_path = path
            .canonicalize()
            .map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
        if granted_system_paths.contains(&canonical_path) {
            continue;
        }
        granted_system_paths.push(canonical_path.clone());
        let fd =
            PathFd::new(&canonical_path).map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
        let is_directory = canonical_path.is_dir();
        let access = if matches!(
            path.to_str(),
            Some("/usr" | "/bin" | "/sbin" | "/lib" | "/lib64")
        ) {
            runtime
        } else if path == Path::new("/dev/null") {
            dev_null
        } else if is_directory {
            read
        } else {
            read_file
        };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    }

    let workdir_fd =
        PathFd::new(workdir).map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
    ruleset = ruleset
        .add_rule(PathBeneath::new(workdir_fd, all))
        .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;

    for path in read_paths {
        let fd = PathFd::new(path).map_err(|_| io::Error::from_raw_os_error(libc::EACCES))?;
        let access = if path.is_dir() { read } else { read_file };
        ruleset = ruleset
            .add_rule(PathBeneath::new(fd, access))
            .map_err(|_| io::Error::from_raw_os_error(libc::EINVAL))?;
    }
    Ok(ruleset)
}

pub(crate) fn apply_ruleset(ruleset: RulesetCreated) -> io::Result<()> {
    let status = ruleset
        .restrict_self()
        .map_err(|_| io::Error::from_raw_os_error(libc::EPERM))?;
    if status.ruleset != RulesetStatus::FullyEnforced {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            format!("Landlock status: {:?}", status.ruleset),
        ));
    }
    Ok(())
}

pub(crate) fn network_deny_filter() -> Vec<libc::sock_filter> {
    const BPF_LD_W_ABS: u16 = 0x20;
    const BPF_ALU_AND_K: u16 = 0x54;
    const BPF_JMP_JEQ_K: u16 = 0x15;
    const BPF_RET_K: u16 = 0x06;
    const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
    const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
    const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
    const AUDIT_ARCH: u32 = if cfg!(target_arch = "x86_64") {
        0xc000_003e
    } else if cfg!(target_arch = "aarch64") {
        0xc000_00b7
    } else if cfg!(target_arch = "x86") {
        0x4000_0003
    } else if cfg!(target_arch = "arm") {
        0x4000_0028
    } else {
        0
    };

    #[allow(unused_mut)]
    let mut denied_syscalls = vec![
        libc::SYS_socket,
        libc::SYS_socketpair,
        libc::SYS_connect,
        libc::SYS_bind,
        libc::SYS_listen,
        libc::SYS_accept,
        libc::SYS_accept4,
        libc::SYS_sendto,
        libc::SYS_recvfrom,
        libc::SYS_sendmsg,
        libc::SYS_recvmsg,
        libc::SYS_sendmmsg,
        libc::SYS_recvmmsg,
        // io_uring submits socket operations through shared memory and would
        // otherwise bypass syscall-by-syscall seccomp checks.
        libc::SYS_io_uring_setup,
    ];
    #[cfg(target_arch = "x86")]
    denied_syscalls.push(libc::SYS_socketcall);

    let mut filter = Vec::with_capacity(denied_syscalls.len() * 2 + 9);
    filter.push(libc::sock_filter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    filter.push(libc::sock_filter {
        code: BPF_JMP_JEQ_K,
        jt: 1,
        jf: 0,
        k: AUDIT_ARCH,
    });
    filter.push(libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });
    filter.push(libc::sock_filter {
        code: BPF_LD_W_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });
    #[cfg(target_arch = "x86_64")]
    {
        // Reject the x32 syscall-number namespace, whose socket syscall
        // numbers differ from the native x86_64 table.
        filter.push(libc::sock_filter {
            code: BPF_ALU_AND_K,
            jt: 0,
            jf: 0,
            k: 0x4000_0000,
        });
        filter.push(libc::sock_filter {
            code: BPF_JMP_JEQ_K,
            jt: 1,
            jf: 0,
            k: 0,
        });
        filter.push(libc::sock_filter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_KILL_PROCESS,
        });
        filter.push(libc::sock_filter {
            code: BPF_LD_W_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        });
    }
    for syscall in denied_syscalls {
        filter.push(libc::sock_filter {
            code: BPF_JMP_JEQ_K,
            jt: 0,
            jf: 1,
            k: syscall as u32,
        });
        filter.push(libc::sock_filter {
            code: BPF_RET_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | libc::EPERM as u32,
        });
    }
    filter.push(libc::sock_filter {
        code: BPF_RET_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });
    filter
}

pub(crate) fn apply_network_deny_filter(filter: &[libc::sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr() as *mut libc::sock_filter,
    };
    if unsafe {
        libc::prctl(
            libc::PR_SET_SECCOMP,
            libc::SECCOMP_MODE_FILTER,
            &program as *const libc::sock_fprog,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
