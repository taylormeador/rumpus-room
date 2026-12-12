use crate::cgroup::CgroupManager;
use crate::config::{CapabilitiesConfig, ContainerConfig, SeccompConfig};
use crate::error::ContainerError;
use seccompiler::{
    BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch, apply_filter,
};
use std::collections::BTreeMap;

pub fn setup_resource_control(config: &ContainerConfig) -> Result<CgroupManager, ContainerError> {
    let linux = config
        .linux
        .as_ref()
        .ok_or(ContainerError::Config("No linux config".into()))?;

    let cgroup = CgroupManager::new(linux.cgroups_path.as_deref())?;
    cgroup.create()?;

    if let Some(ref resources) = linux.resources {
        cgroup.configure_resources(resources)?;
    }

    Ok(cgroup)
}

pub fn apply_security(config: &ContainerConfig) -> Result<(), ContainerError> {
    // Set no_new_privs
    if config.process.no_new_privs.unwrap_or(true) {
        unsafe {
            if libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
                return Err(ContainerError::Security(format!(
                    "Failed to set no_new_privs: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
    }

    // Apply capabilities
    if let Some(ref caps) = config.process.capabilities {
        apply_capabilities(caps)?;
    }

    // Apply seccomp
    if let Some(ref linux) = config.linux {
        if let Some(ref seccomp) = linux.seccomp {
            apply_seccomp(seccomp)?;
        }
    }

    Ok(())
}

// libc exposes neither the capget/capset wrappers nor the CAP_* constants,
// so the values from linux/capability.h are defined here. Version 3 of the
// interface carries two data elements, covering 64 bits of capability space.
const LINUX_CAPABILITY_VERSION_3: u32 = 0x20080522;
const CAP_LAST_CAP_FALLBACK: u64 = 40; // CAP_CHECKPOINT_RESTORE

pub fn apply_capabilities(config: &CapabilitiesConfig) -> Result<(), ContainerError> {
    // Start with all capabilities, then drop specified ones
    let all_caps = get_all_capabilities();

    // Calculate what to keep
    let mut keep_effective = all_caps.clone();
    let mut keep_permitted = all_caps.clone();
    let mut keep_inheritable = Vec::new();

    // Drop specified capabilities. "all" clears every capability; anything
    // else must be a known capability name, or the configuration is wrong.
    for cap_name in &config.drop {
        if cap_name.eq_ignore_ascii_case("all") {
            keep_effective.clear();
            keep_permitted.clear();
            continue;
        }
        let cap = cap_name_to_value(cap_name)?;
        keep_effective.retain(|c| *c != cap);
        keep_permitted.retain(|c| *c != cap);
    }

    // Explicit sets, when given, replace the computed ones
    if !config.effective.is_empty() {
        keep_effective = config
            .effective
            .iter()
            .map(|n| cap_name_to_value(n))
            .collect::<Result<Vec<_>, _>>()?;
    }

    if !config.permitted.is_empty() {
        keep_permitted = config
            .permitted
            .iter()
            .map(|n| cap_name_to_value(n))
            .collect::<Result<Vec<_>, _>>()?;
    }

    if !config.inheritable.is_empty() {
        keep_inheritable = config
            .inheritable
            .iter()
            .map(|n| cap_name_to_value(n))
            .collect::<Result<Vec<_>, _>>()?;
    }

    // capset(2) rejects any request whose effective set is not a subset of
    // the new permitted set, so a capability asked for in `effective` but
    // absent from `permitted` is intersected away here instead of failing
    // the whole call with EPERM
    keep_effective.retain(|c| keep_permitted.contains(c));

    // capset(2) can drop capabilities but never add them: intersect with
    // what this process actually holds
    let (_, permitted_now, _) = read_current_caps()?;
    keep_effective.retain(|c| permitted_now & (1u64 << *c) != 0);
    keep_permitted.retain(|c| permitted_now & (1u64 << *c) != 0);
    keep_inheritable.retain(|c| permitted_now & (1u64 << *c) != 0);

    // The bounding set can only shrink (PR_CAPBSET_DROP) and dropping from
    // it requires CAP_SETPCAP, so it happens before the other sets shrink
    if !config.bounding.is_empty() {
        let keep: Vec<u64> = config
            .bounding
            .iter()
            .map(|n| cap_name_to_value(n))
            .collect::<Result<Vec<_>, _>>()?;
        for cap in all_caps {
            if !keep.contains(&cap) {
                drop_from_bounding(cap)?;
            }
        }
    }

    set_capabilities(&keep_permitted, &keep_effective, &keep_inheritable)?;

    // Ambient capabilities must be present in all three other sets
    for name in &config.ambient {
        let cap = cap_name_to_value(name)?;
        raise_ambient(cap)?;
    }

    Ok(())
}

// The kernel's capability structures (linux/capability.h). Each data
// element holds the effective, permitted and inheritable masks for 32
// capabilities.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapUserHeader {
    version: u32,
    pid: i32,
}

#[repr(C)]
#[derive(Default, Clone, Copy)]
struct CapUserData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

fn capget(header: &mut CapUserHeader, data: &mut [CapUserData; 2]) -> i64 {
    unsafe {
        libc::syscall(
            libc::SYS_capget,
            header as *mut CapUserHeader,
            data.as_mut_ptr(),
        )
    }
}

fn capset(header: &CapUserHeader, data: &[CapUserData; 2]) -> i64 {
    unsafe {
        libc::syscall(
            libc::SYS_capset,
            header as *const CapUserHeader,
            data.as_ptr(),
        )
    }
}

/// (effective, permitted, inheritable) of the calling thread as 64-bit masks
fn read_current_caps() -> Result<(u64, u64, u64), ContainerError> {
    let mut header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    let mut data = [CapUserData::default(); 2];
    if capget(&mut header, &mut data) != 0 {
        return Err(ContainerError::Capability(format!(
            "capget failed: {}",
            std::io::Error::last_os_error()
        )));
    }
    let pack = |low: u32, high: u32| ((high as u64) << 32) | low as u64;
    Ok((
        pack(data[0].effective, data[1].effective),
        pack(data[0].permitted, data[1].permitted),
        pack(data[0].inheritable, data[1].inheritable),
    ))
}

fn cap_last_cap() -> u64 {
    std::fs::read_to_string("/proc/sys/kernel/cap_last_cap")
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .unwrap_or(CAP_LAST_CAP_FALLBACK)
}

fn get_all_capabilities() -> Vec<u64> {
    // Return all capabilities from CAP_CHOWN to the last one the kernel knows
    let mut caps = Vec::new();
    for i in 0..=cap_last_cap() {
        if is_cap_supported(i) {
            caps.push(i);
        }
    }
    caps
}

fn is_cap_supported(cap: u64) -> bool {
    // Check if capability is supported by the kernel
    cap <= cap_last_cap()
}

/// Capability names in kernel definition order (the value is the index)
const CAP_NAMES: [&str; 41] = [
    "CAP_CHOWN",
    "CAP_DAC_OVERRIDE",
    "CAP_DAC_READ_SEARCH",
    "CAP_FOWNER",
    "CAP_FSETID",
    "CAP_KILL",
    "CAP_SETGID",
    "CAP_SETUID",
    "CAP_SETPCAP",
    "CAP_LINUX_IMMUTABLE",
    "CAP_NET_BIND_SERVICE",
    "CAP_NET_BROADCAST",
    "CAP_NET_ADMIN",
    "CAP_NET_RAW",
    "CAP_IPC_LOCK",
    "CAP_IPC_OWNER",
    "CAP_SYS_MODULE",
    "CAP_SYS_RAWIO",
    "CAP_SYS_CHROOT",
    "CAP_SYS_PTRACE",
    "CAP_SYS_PACCT",
    "CAP_SYS_ADMIN",
    "CAP_SYS_BOOT",
    "CAP_SYS_NICE",
    "CAP_SYS_RESOURCE",
    "CAP_SYS_TIME",
    "CAP_SYS_TTY_CONFIG",
    "CAP_MKNOD",
    "CAP_LEASE",
    "CAP_AUDIT_WRITE",
    "CAP_AUDIT_CONTROL",
    "CAP_SETFCAP",
    "CAP_MAC_OVERRIDE",
    "CAP_MAC_ADMIN",
    "CAP_SYSLOG",
    "CAP_WAKE_ALARM",
    "CAP_BLOCK_SUSPEND",
    "CAP_AUDIT_READ",
    "CAP_PERFMON",
    "CAP_BPF",
    "CAP_CHECKPOINT_RESTORE",
];

fn cap_name_to_value(name: &str) -> Result<u64, ContainerError> {
    // Parse CAP_XXX (the prefix is optional) to the capability value
    let upper = name.to_uppercase();
    let full = if upper.starts_with("CAP_") {
        upper
    } else {
        format!("CAP_{}", upper)
    };
    CAP_NAMES
        .iter()
        .position(|n| *n == full)
        .map(|i| i as u64)
        .ok_or_else(|| ContainerError::Capability(format!("Unknown capability: {}", name)))
}

fn set_capabilities(
    permitted: &[u64],
    effective: &[u64],
    inheritable: &[u64],
) -> Result<(), ContainerError> {
    fn mask(caps: &[u64], half: usize) -> u32 {
        caps.iter()
            .filter(|c| (**c as usize) / 32 == half)
            .fold(0u32, |acc, c| acc | (1 << (c % 32)))
    }

    let mut data = [CapUserData::default(); 2];
    for (half, elem) in data.iter_mut().enumerate() {
        elem.effective = mask(effective, half);
        elem.permitted = mask(permitted, half);
        elem.inheritable = mask(inheritable, half);
    }

    let header = CapUserHeader {
        version: LINUX_CAPABILITY_VERSION_3,
        pid: 0,
    };
    if capset(&header, &data) != 0 {
        return Err(ContainerError::Capability(format!(
            "capset failed: {}",
            std::io::Error::last_os_error()
        )));
    }

    Ok(())
}

fn drop_from_bounding(cap: u64) -> Result<(), ContainerError> {
    unsafe {
        if libc::prctl(libc::PR_CAPBSET_DROP, cap, 0, 0, 0) != 0 {
            return Err(ContainerError::Capability(format!(
                "PR_CAPBSET_DROP({}) failed: {}",
                cap,
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

fn raise_ambient(cap: u64) -> Result<(), ContainerError> {
    unsafe {
        if libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, cap, 0, 0) != 0 {
            return Err(ContainerError::Capability(format!(
                "PR_CAP_AMBIENT_RAISE({}) failed: {}",
                cap,
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

pub fn apply_seccomp(config: &SeccompConfig) -> Result<(), ContainerError> {
    let default_action = parse_action(&config.default_action)?;

    // The filter maps syscall numbers to a single match action, so only the
    // rules whose action differs from the default end up in it
    let mut syscalls: BTreeMap<i64, Vec<SeccompRule>> = BTreeMap::new();
    let mut match_action: Option<SeccompAction> = None;

    for rule in &config.syscalls {
        let action = parse_action(&rule.action)?;
        if action == default_action {
            continue; // unlisted syscalls already get this action
        }
        match match_action {
            Some(prev) if prev != action => {
                return Err(ContainerError::Security(format!(
                    "seccomp rules mix {:?} and {:?} actions, but a filter has one match action",
                    prev, action
                )));
            }
            _ => match_action = Some(action),
        }

        // An empty rule vector matches on the syscall number alone
        for name in &rule.names {
            let nr = syscall_number(name).ok_or_else(|| {
                ContainerError::Security(format!("Unknown syscall in seccomp rule: {}", name))
            })?;
            syscalls.insert(nr, vec![]);
        }
    }

    // Nothing diverges from the default action, so there is nothing to filter
    let match_action = match match_action {
        Some(action) => action,
        None => return Ok(()),
    };

    let filter = SeccompFilter::new(
        syscalls,
        default_action,
        match_action,
        parse_arch(&config.architectures)?,
    )
    .map_err(|e| ContainerError::Security(format!("Failed to create seccomp filter: {}", e)))?;

    let bpf: BpfProgram = filter.try_into().map_err(|e| {
        ContainerError::Security(format!("Failed to compile seccomp filter: {}", e))
    })?;
    apply_filter(&bpf)
        .map_err(|e| ContainerError::Security(format!("Failed to apply seccomp filter: {}", e)))
}

fn parse_action(action: &str) -> Result<SeccompAction, ContainerError> {
    Ok(match action {
        "SCMP_ACT_KILL_PROCESS" => SeccompAction::KillProcess,
        "SCMP_ACT_KILL_THREAD" => SeccompAction::KillThread,
        "SCMP_ACT_TRAP" => SeccompAction::Trap,
        "SCMP_ACT_ERRNO" => SeccompAction::Errno(libc::EPERM as u32),
        "SCMP_ACT_ALLOW" => SeccompAction::Allow,
        "SCMP_ACT_LOG" => SeccompAction::Log,
        // Treating a typo as "kill everything" would brick the container
        other => {
            return Err(ContainerError::Security(format!(
                "Unsupported seccomp action: {}",
                other
            )));
        }
    })
}

fn parse_arch(archs: &[String]) -> Result<TargetArch, ContainerError> {
    let first = archs
        .first()
        .map(String::as_str)
        .unwrap_or("SCMP_ARCH_X86_64");
    match first {
        "SCMP_ARCH_X86_64" | "x86_64" => Ok(TargetArch::x86_64),
        other => Err(ContainerError::Security(format!(
            "Unsupported seccomp architecture: {}",
            other
        ))),
    }
}

fn syscall_number(name: &str) -> Option<i64> {
    Some(match name {
        "read" => libc::SYS_read,
        "write" => libc::SYS_write,
        "open" => libc::SYS_open,
        "close" => libc::SYS_close,
        "stat" => libc::SYS_stat,
        "fstat" => libc::SYS_fstat,
        "lstat" => libc::SYS_lstat,
        "poll" => libc::SYS_poll,
        "lseek" => libc::SYS_lseek,
        "mmap" => libc::SYS_mmap,
        "mprotect" => libc::SYS_mprotect,
        "munmap" => libc::SYS_munmap,
        "brk" => libc::SYS_brk,
        "ioctl" => libc::SYS_ioctl,
        "pread64" => libc::SYS_pread64,
        "pwrite64" => libc::SYS_pwrite64,
        "readv" => libc::SYS_readv,
        "writev" => libc::SYS_writev,
        "access" => libc::SYS_access,
        "pipe" => libc::SYS_pipe,
        "dup" => libc::SYS_dup,
        "dup2" => libc::SYS_dup2,
        "nanosleep" => libc::SYS_nanosleep,
        "getpid" => libc::SYS_getpid,
        "getppid" => libc::SYS_getppid,
        "getuid" => libc::SYS_getuid,
        "geteuid" => libc::SYS_geteuid,
        "getgid" => libc::SYS_getgid,
        "getegid" => libc::SYS_getegid,
        "gettid" => libc::SYS_gettid,
        "fork" => libc::SYS_fork,
        "vfork" => libc::SYS_vfork,
        "execve" => libc::SYS_execve,
        "exit" => libc::SYS_exit,
        "wait4" => libc::SYS_wait4,
        "kill" => libc::SYS_kill,
        "uname" => libc::SYS_uname,
        "fcntl" => libc::SYS_fcntl,
        "flock" => libc::SYS_flock,
        "fsync" => libc::SYS_fsync,
        "fdatasync" => libc::SYS_fdatasync,
        "truncate" => libc::SYS_truncate,
        "ftruncate" => libc::SYS_ftruncate,
        "getdents" => libc::SYS_getdents,
        "getcwd" => libc::SYS_getcwd,
        "chdir" => libc::SYS_chdir,
        "fchdir" => libc::SYS_fchdir,
        "rename" => libc::SYS_rename,
        "mkdir" => libc::SYS_mkdir,
        "rmdir" => libc::SYS_rmdir,
        "link" => libc::SYS_link,
        "unlink" => libc::SYS_unlink,
        "symlink" => libc::SYS_symlink,
        "readlink" => libc::SYS_readlink,
        "chmod" => libc::SYS_chmod,
        "fchmod" => libc::SYS_fchmod,
        "chown" => libc::SYS_chown,
        "fchown" => libc::SYS_fchown,
        "lchown" => libc::SYS_lchown,
        "umask" => libc::SYS_umask,
        "getrusage" => libc::SYS_getrusage,
        "sysinfo" => libc::SYS_sysinfo,
        "times" => libc::SYS_times,
        "getrlimit" => libc::SYS_getrlimit,
        "getrandom" => libc::SYS_getrandom,
        "futex" => libc::SYS_futex,
        "epoll_create1" => libc::SYS_epoll_create1,
        "epoll_ctl" => libc::SYS_epoll_ctl,
        "epoll_wait" => libc::SYS_epoll_wait,
        "eventfd2" => libc::SYS_eventfd2,
        "signalfd4" => libc::SYS_signalfd4,
        "timerfd_create" => libc::SYS_timerfd_create,
        "socket" => libc::SYS_socket,
        "connect" => libc::SYS_connect,
        "accept" => libc::SYS_accept,
        "accept4" => libc::SYS_accept4,
        "bind" => libc::SYS_bind,
        "listen" => libc::SYS_listen,
        "recvfrom" => libc::SYS_recvfrom,
        "sendto" => libc::SYS_sendto,
        "shutdown" => libc::SYS_shutdown,
        "getsockname" => libc::SYS_getsockname,
        "getpeername" => libc::SYS_getpeername,
        "setsockopt" => libc::SYS_setsockopt,
        "getsockopt" => libc::SYS_getsockopt,
        "clone" => libc::SYS_clone,
        "clone3" => libc::SYS_clone3,
        "unshare" => libc::SYS_unshare,
        "setns" => libc::SYS_setns,
        "chroot" => libc::SYS_chroot,
        "mount" => libc::SYS_mount,
        "umount2" => libc::SYS_umount2,
        "pivot_root" => libc::SYS_pivot_root,
        "openat" => libc::SYS_openat,
        "openat2" => libc::SYS_openat2,
        "mkdirat" => libc::SYS_mkdirat,
        "unlinkat" => libc::SYS_unlinkat,
        "renameat" => libc::SYS_renameat,
        "faccessat" => libc::SYS_faccessat,
        "faccessat2" => libc::SYS_faccessat2,
        "newfstatat" => libc::SYS_newfstatat,
        "readlinkat" => libc::SYS_readlinkat,
        "statx" => libc::SYS_statx,
        "pipe2" => libc::SYS_pipe2,
        "dup3" => libc::SYS_dup3,
        "close_range" => libc::SYS_close_range,
        "set_tid_address" => libc::SYS_set_tid_address,
        "set_robust_list" => libc::SYS_set_robust_list,
        "arch_prctl" => libc::SYS_arch_prctl,
        "prlimit64" => libc::SYS_prlimit64,
        "membarrier" => libc::SYS_membarrier,
        "rseq" => libc::SYS_rseq,
        "exit_group" => libc::SYS_exit_group,
        "reboot" => libc::SYS_reboot,
        "swapon" => libc::SYS_swapon,
        "swapoff" => libc::SYS_swapoff,
        "kexec_load" => libc::SYS_kexec_load,
        "init_module" => libc::SYS_init_module,
        "finit_module" => libc::SYS_finit_module,
        "delete_module" => libc::SYS_delete_module,
        "add_key" => libc::SYS_add_key,
        "request_key" => libc::SYS_request_key,
        "keyctl" => libc::SYS_keyctl,
        "personality" => libc::SYS_personality,
        "lookup_dcookie" => libc::SYS_lookup_dcookie,
        "open_by_handle_at" => libc::SYS_open_by_handle_at,
        "bpf" => libc::SYS_bpf,
        "perf_event_open" => libc::SYS_perf_event_open,
        "ptrace" => libc::SYS_ptrace,
        "clock_gettime" => libc::SYS_clock_gettime,
        "clock_nanosleep" => libc::SYS_clock_nanosleep,
        "rt_sigaction" => libc::SYS_rt_sigaction,
        "rt_sigprocmask" => libc::SYS_rt_sigprocmask,
        "rt_sigreturn" => libc::SYS_rt_sigreturn,
        _ => return None,
    } as i64)
}
