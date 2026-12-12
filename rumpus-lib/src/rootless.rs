use crate::config::ContainerConfig;
use crate::error::ContainerError;
use nix::sched::{CloneFlags, unshare};
use nix::unistd::{Gid, Uid, setgid, setuid};
use std::io::Write as _;
use std::process::{Command, Stdio};

/// Write the child's ID maps from the parent, BEFORE the child performs
/// any namespace or mount work. The parent still holds the capabilities of
/// the surrounding user namespace; once a process enters a user namespace
/// it can only write its own single-entry self map. setgroups is denied
/// before gid_map (mandatory for unprivileged users).
pub fn write_id_maps_for(
    pid: u32,
    host_uid: u32,
    host_gid: u32,
    username: Option<&str>,
    config: &ContainerConfig,
) -> Result<(), ContainerError> {
    let (uid_mappings, gid_mappings) = match config.linux.as_ref() {
        Some(linux) if !linux.uid_mappings.is_empty() || !linux.gid_mappings.is_empty() => {
            (linux.uid_mappings.clone(), linux.gid_mappings.clone())
        }
        // Rootless default: map root inside the container to the current
        // host user, plus any subordinate ranges from /etc/subuid
        _ => {
            let mut uid = vec![crate::config::IdMapping {
                container_id: 0,
                host_id: host_uid,
                size: 1,
            }];
            let mut gid = vec![crate::config::IdMapping {
                container_id: 0,
                host_id: host_gid,
                size: 1,
            }];
            if let Some(ref user) = username {
                if let Ok((start, count)) = get_subid_range_for("/etc/subuid", user) {
                    uid.push(crate::config::IdMapping {
                        container_id: 1,
                        host_id: start,
                        size: count,
                    });
                }
                if let Ok((start, count)) = get_subid_range_for("/etc/subgid", user) {
                    gid.push(crate::config::IdMapping {
                        container_id: 1,
                        host_id: start,
                        size: count,
                    });
                }
            }
            (uid, gid)
        }
    };

    // Disable setgroups before writing gid_map (mandatory for unprivileged
    // users, harmless for root)
    let mut f = std::fs::File::create(format!("/proc/{}/setgroups", pid))
        .map_err(|e| ContainerError::Process(format!("Failed to open setgroups: {}", e)))?;
    f.write_all(b"deny\n")
        .map_err(|e| ContainerError::Process(format!("Failed to write setgroups: {}", e)))?;
    f.flush().ok();

    let pid_u32 = pid;
    let _ = write_id_map_for_pid(pid_u32, "gid_map", &gid_mappings)?;
    let _ = write_id_map_for_pid(pid_u32, "uid_map", &uid_mappings)?;
    Ok(())
}

/// What happened when a map was written.
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum IdMapOutcome {
    /// The full table (self range + subordinate ranges) was installed
    Full,
    /// Only the self mapping could be installed: an unprivileged writer
    /// may write nothing beyond its own ID without the newuidmap /
    /// newgidmap helpers and a map can only be written once
    SelfOnly,
}

/// Write one ID mapping table for a process. Each line is
/// "inside outside count"; every line must arrive completely and only the
/// FIRST write to a map succeeds.
///
/// The order matters: an unprivileged plain write of more than the self
/// line fails mid-table - the kernel has already applied the permitted
/// first line and the one-shot map is burnt. So for an unprivileged
/// caller with subordinate ranges, the setuid-root newuidmap/newgidmap
/// helpers (which validate against /etc/subuid and /etc/subgid) run FIRST.
pub fn write_id_map_for_pid(
    pid: u32,
    map: &str,
    mappings: &[crate::config::IdMapping],
) -> Result<IdMapOutcome, ContainerError> {
    let path = format!("/proc/{}/{}", pid, map);
    let table = build_id_map_table(mappings);

    let unprivileged = !nix::unistd::Uid::effective().is_root();
    if unprivileged && mappings.len() > 1 {
        if write_map_via_helper(pid, map, mappings) {
            return Ok(IdMapOutcome::Full);
        }
    }

    // Plain write of the whole table (always works for root; single-line
    // self maps are the kernel's unprivileged special case)
    let write_err = match std::fs::File::create(&path) {
        Ok(mut f) => match f.write_all(table.as_bytes()).and_then(|_| f.flush()) {
            Ok(()) => return Ok(IdMapOutcome::Full),
            Err(e) => Some(e),
        },
        Err(e) => Some(e),
    };

    // The write failed - but it may have applied its permitted prefix
    // before failing. Read the map back to see what actually took effect.
    let got = read_id_map(&path);
    if map_lines_cover(&got, mappings) {
        return Ok(IdMapOutcome::Full);
    }
    let self_line = mappings.iter().find(|m| m.container_id == 0);
    if let Some(self_line) = self_line {
        if map_lines_cover(&got, std::slice::from_ref(self_line)) {
            return Ok(IdMapOutcome::SelfOnly);
        }
        // Nothing took effect: write the self mapping alone
        if let Ok(mut f) = std::fs::File::create(&path) {
            if f.write_all(
                format!(
                    "{} {} {}\n",
                    self_line.container_id, self_line.host_id, self_line.size
                )
                .as_bytes(),
            )
            .and_then(|_| f.flush())
            .is_ok()
            {
                return Ok(IdMapOutcome::SelfOnly);
            }
        }
    }
    Err(ContainerError::Process(format!(
        "Failed to write {}: {:?}",
        path,
        write_err
            .map(|e| e.to_string())
            .unwrap_or_else(|| "unknown".into())
    )))
}

fn build_id_map_table(mappings: &[crate::config::IdMapping]) -> String {
    let mut table = String::new();
    for mapping in mappings {
        table.push_str(&format!(
            "{} {} {}\n",
            mapping.container_id, mapping.host_id, mapping.size
        ));
    }
    table
}

fn read_id_map(path: &str) -> Vec<[u32; 3]> {
    std::fs::read_to_string(path)
        .map(|content| {
            content
                .lines()
                .filter_map(|l| {
                    let f: Vec<u32> = l
                        .split_whitespace()
                        .filter_map(|x| x.parse().ok())
                        .collect();
                    (f.len() == 3).then_some([f[0], f[1], f[2]])
                })
                .collect()
        })
        .unwrap_or_default()
}

fn map_lines_cover(got: &[[u32; 3]], want: &[crate::config::IdMapping]) -> bool {
    !want.is_empty()
        && want.iter().all(|m| {
            got.iter()
                .any(|g| g[0] == m.container_id && g[1] == m.host_id && g[2] == m.size)
        })
}

fn write_map_via_helper(pid: u32, map: &str, mappings: &[crate::config::IdMapping]) -> bool {
    let helper = match map {
        "uid_map" => "newuidmap",
        "gid_map" => "newgidmap",
        _ => return false,
    };
    let mut args: Vec<String> = vec![pid.to_string()];
    for mapping in mappings {
        args.push(mapping.container_id.to_string());
        args.push(mapping.host_id.to_string());
        args.push(mapping.size.to_string());
    }
    let ok = std::process::Command::new(helper)
        .args(&args)
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    ok && map_lines_cover(&read_id_map(&format!("/proc/{}/{}", pid, map)), mappings)
}

/// The subordinate UID range for the current user from /etc/subuid.
/// Resolve the user BEFORE entering a user namespace.
pub fn get_subuid_range() -> Result<(u32, u32), ContainerError> {
    let user = current_username()?;
    get_subid_range_for("/etc/subuid", &user)
}

/// The subordinate GID range for the current user from /etc/subgid.
pub fn get_subgid_range() -> Result<(u32, u32), ContainerError> {
    let user = current_username()?;
    get_subid_range_for("/etc/subgid", &user)
}

fn current_username() -> Result<String, ContainerError> {
    let uid = nix::unistd::Uid::effective();
    nix::unistd::User::from_uid(uid)
        .map_err(|e| ContainerError::Process(format!("user lookup failed: {}", e)))?
        .map(|u| u.name)
        .ok_or_else(|| ContainerError::Process("current user has no passwd entry".into()))
}

fn get_subid_range_for(file: &str, username: &str) -> Result<(u32, u32), ContainerError> {
    let content = std::fs::read_to_string(file)
        .map_err(|e| ContainerError::Config(format!("cannot read {}: {}", file, e)))?;

    for line in content.lines() {
        let parts: Vec<&str> = line.split(':').collect();
        if parts.len() >= 3 && parts[0] == username {
            let start: u32 = parts[1].parse().map_err(|_| {
                ContainerError::Config(format!("invalid start in {}: {:?}", file, parts[1]))
            })?;
            let count: u32 = parts[2].parse().map_err(|_| {
                ContainerError::Config(format!("invalid count in {}: {:?}", file, parts[2]))
            })?;
            return Ok((start, count));
        }
    }

    Err(ContainerError::Config(format!(
        "No subordinate ID range for {} in {}",
        username, file
    )))
}

/// Rootless one-shot helper for library users: create a user namespace and
/// map root inside it to the current host user (plus subordinate ranges).
/// Inside the new namespace the caller holds full capabilities.
pub fn setup_rootless_userns() -> Result<(), ContainerError> {
    // Capture the real host IDs BEFORE the unshare: inside the new user
    // namespace, before any mapping exists, the process shows up as
    // "nobody" (65534) and that is NOT a valid mapping target
    let host_uid = nix::unistd::Uid::effective().as_raw();
    let host_gid = nix::unistd::Gid::effective().as_raw();

    // Create user namespace
    unshare(CloneFlags::CLONE_NEWUSER).map_err(|e| {
        ContainerError::Namespace(format!("Failed to create user namespace: {}", e))
    })?;

    // Map GIDs and UIDs. A process inside a brand-new user namespace can
    // write exactly one thing: a single line mapping its own effective IDs
    // (until a map exists it shows up as "nobody", so even the newuidmap
    // helper would refuse). Subordinate ranges therefore need the
    // PARENT-side flow in spawn_container/write_id_maps_for, where the
    // unprivileged parent with a valid /etc/subuid entry runs newuidmap.

    // Disable setgroups before gid_map (mandatory for unprivileged users)
    let mut f = std::fs::File::create("/proc/self/setgroups")
        .map_err(|e| ContainerError::Process(format!("Failed to open setgroups: {}", e)))?;
    f.write_all(b"deny\n")
        .map_err(|e| ContainerError::Process(format!("Failed to write setgroups: {}", e)))?;
    f.flush().ok();

    let gid = [crate::config::IdMapping {
        container_id: 0,
        host_id: host_gid,
        size: 1,
    }];
    let uid = [crate::config::IdMapping {
        container_id: 0,
        host_id: host_uid,
        size: 1,
    }];
    let self_pid = std::process::id();
    write_id_map_for_pid(self_pid, "gid_map", &gid)?;
    write_id_map_for_pid(self_pid, "uid_map", &uid)?;

    // Set UID/GID to 0 inside the namespace
    setuid(Uid::from_raw(0)).map_err(|e| {
        ContainerError::Process(format!("setuid(0) in user namespace failed: {}", e))
    })?;
    setgid(Gid::from_raw(0)).map_err(|e| {
        ContainerError::Process(format!("setgid(0) in user namespace failed: {}", e))
    })?;

    Ok(())
}

/// The cgroup path for a rootless container: under the user's own
/// systemd-delegated subtree, which the user may create and populate
/// without privileges.
pub fn rootless_cgroup_path(container_id: &str) -> String {
    let uid = nix::unistd::Uid::effective().as_raw();
    format!(
        "/sys/fs/cgroup/user.slice/user-{}.slice/user@{}.service/rumpus/{}",
        uid, uid, container_id
    )
}

/// Whether the current user may create cgroups under its delegated
/// user@UID.service subtree (systemd's Delegate=yes on user@.service).
/// Probes by actually creating the rumpus parent directory - the only
/// test that cannot produce a false positive.
pub fn rootless_cgroup_delegated() -> bool {
    std::fs::create_dir_all(rootless_cgroup_path("")).is_ok()
}

/// Start slirp4netns for a rootless container. slirp4netns attaches to the
/// container's user/network namespace pair, creates `tap0` inside it and
/// configures addressing plus a default route (-c). Returns the slirp
/// process PID: kill it when the container is torn down.
pub fn start_rootless_network(container_pid: u32) -> Result<u32, ContainerError> {
    let mut child = Command::new("slirp4netns")
        .args([
            "-c",
            &container_pid.to_string(),
            "--mtu",
            "65520",
            "--enable-seccomp",
            "--disable-host-loopback",
            "--cidr",
            "10.0.2.0/24",
            "tap0",
        ])
        .stdin(Stdio::null())
        .spawn()
        .map_err(|e| ContainerError::Network(format!("Failed to start slirp4netns: {}", e)))?;

    // Give slirp a moment; a startup failure (bad namespace) shows as an
    // already-exited child
    std::thread::sleep(std::time::Duration::from_millis(300));
    if let Ok(Some(_)) = child
        .try_wait()
        .map_err(|e| ContainerError::Network(format!("slirp4netns wait failed: {}", e)))
    {
        return Err(ContainerError::Network(
            "slirp4netns exited immediately (is the target a user+net namespace process?)".into(),
        ));
    }

    Ok(child.id())
}
