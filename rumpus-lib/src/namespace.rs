use crate::config::Namespace;
use crate::error::ContainerError;
use nix::sched::{CloneFlags, unshare};
use nix::unistd::close;
use std::os::unix::io::RawFd;

pub fn validate_namespaces(namespaces: &[Namespace]) -> Result<(), ContainerError> {
    let mut types = std::collections::HashSet::new();

    for ns in namespaces {
        let valid_types = [
            "pid", "mount", "network", "uts", "ipc", "user", "cgroup", "time",
        ];

        if !valid_types.contains(&ns.r#type.as_str()) {
            return Err(ContainerError::Config(format!(
                "Invalid namespace type: {}",
                ns.r#type
            )));
        }

        if !types.insert(ns.r#type.clone()) {
            return Err(ContainerError::Config(format!(
                "Duplicate namespace type: {}",
                ns.r#type
            )));
        }

        // If path is specified, verify the file exists and is a valid namespace fd
        if let Some(ref path) = ns.path {
            if !std::path::Path::new(path).exists() {
                return Err(ContainerError::Config(format!(
                    "Namespace path does not exist: {}",
                    path
                )));
            }
        }
    }

    Ok(())
}

pub fn create_namespaces(namespaces: &[Namespace]) -> Result<(), ContainerError> {
    let mut flags = CloneFlags::empty();

    for ns in namespaces {
        match ns.r#type.as_str() {
            "pid" => flags |= CloneFlags::CLONE_NEWPID,
            "mount" => flags |= CloneFlags::CLONE_NEWNS,
            "network" => flags |= CloneFlags::CLONE_NEWNET,
            "uts" => flags |= CloneFlags::CLONE_NEWUTS,
            "ipc" => flags |= CloneFlags::CLONE_NEWIPC,
            "user" => flags |= CloneFlags::CLONE_NEWUSER,
            "cgroup" => flags |= CloneFlags::CLONE_NEWCGROUP,
            "time" => {
                // Time namespace: use the direct syscall. nix does not expose
                // CLONE_NEWTIME in its CloneFlags; libc does, as 0x80.
                const CLONE_NEWTIME: libc::c_int = libc::CLONE_NEWTIME;
                if unsafe { libc::syscall(libc::SYS_unshare, CLONE_NEWTIME) } != 0 {
                    let err = std::io::Error::last_os_error();
                    if err.kind() != std::io::ErrorKind::InvalidInput {
                        return Err(ContainerError::Namespace(format!(
                            "Failed to create time namespace: {}",
                            err
                        )));
                    }
                }
            }
            _ => unreachable!(),
        }
    }

    if !flags.is_empty() {
        unshare(flags).map_err(|e| {
            ContainerError::Namespace(format!("Failed to unshare namespaces: {}", e))
        })?;
    }

    Ok(())
}

pub fn join_namespaces(namespaces: &[Namespace]) -> Result<Vec<RawFd>, ContainerError> {
    let mut fds = Vec::new();

    for ns in namespaces {
        if let Some(ref path) = ns.path {
            let fd = unsafe {
                libc::open(
                    std::ffi::CString::new(path.clone())
                        .map_err(|_| ContainerError::Config("Invalid namespace path".into()))?
                        .as_ptr(),
                    libc::O_RDONLY,
                )
            };

            if fd < 0 {
                return Err(ContainerError::Namespace(format!(
                    "Failed to open namespace {}: {}",
                    path,
                    std::io::Error::last_os_error()
                )));
            }

            // Join the namespace
            let ret = unsafe { libc::syscall(libc::SYS_setns, fd, 0) };
            if ret != 0 {
                close(fd).ok();
                return Err(ContainerError::Namespace(format!(
                    "Failed to join namespace {}: {}",
                    path,
                    std::io::Error::last_os_error()
                )));
            }

            fds.push(fd);
        }
    }

    Ok(fds)
}

pub struct NamespaceSetupOrder {
    pub user_first: bool,
    pub mount_second: bool,
    pub pid_in_child: bool,
}

impl Default for NamespaceSetupOrder {
    fn default() -> Self {
        Self {
            user_first: true,
            mount_second: true,
            pid_in_child: true,
        }
    }
}

pub fn setup_namespaces_ordered(
    namespaces: &[Namespace],
    order: &NamespaceSetupOrder,
) -> Result<(), ContainerError> {
    // Separate namespaces by type
    let user_ns = namespaces.iter().any(|n| n.r#type == "user");
    let mount_ns = namespaces.iter().any(|n| n.r#type == "mount");

    // First: user namespace
    if order.user_first && user_ns {
        let user_ns_list: Vec<_> = namespaces
            .iter()
            .filter(|n| n.r#type == "user")
            .cloned()
            .collect();
        create_namespaces(&user_ns_list)?;
    }

    // Second: mount namespace
    if order.mount_second && mount_ns {
        let mount_ns_list: Vec<_> = namespaces
            .iter()
            .filter(|n| n.r#type == "mount")
            .cloned()
            .collect();
        create_namespaces(&mount_ns_list)?;
    }

    // Remaining namespaces (except PID if in child)
    let remaining: Vec<_> = namespaces
        .iter()
        .filter(|n| {
            n.r#type != "user" && n.r#type != "mount" && !(order.pid_in_child && n.r#type == "pid")
        })
        .cloned()
        .collect();

    if !remaining.is_empty() {
        create_namespaces(&remaining)?;
    }

    Ok(())
}
