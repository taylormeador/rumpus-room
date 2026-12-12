use crate::cgroup::CgroupManager;
use crate::config::ContainerConfig;
use crate::error::ContainerError;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sched::{CloneFlags, unshare};
use nix::sys::signal::{Signal, kill};
use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
use nix::unistd::{
    ForkResult, Gid, Pid, Uid, chdir, execve, fork, pipe2, setgid, sethostname, setuid,
};
use std::ffi::CString;
use std::sync::atomic::{AtomicU32, Ordering};

/// Host PID of the container init, used by the signal handler to forward
/// signals that the runtime receives from its own terminal or supervisor.
static CONTAINER_PID: AtomicU32 = AtomicU32::new(0);

#[derive(Debug)]
pub struct ContainerProcess {
    /// The PID the runtime waits on and signals. In rootless mode this is
    /// the creator process, which proxies signals and propagates the init's
    /// exit status; in rootful mode it is the container process itself.
    pub pid: u32,
    /// The container init: PID 1 inside the container's PID namespace, the
    /// PID that shows up in nsenter/lsns. Equals `pid` in rootful mode.
    pub init_pid: u32,
}

/// How long `stop` waits for a graceful exit before escalating to SIGKILL.
const GRACEFUL_TIMEOUT_SECS: u64 = 5;
/// How long `stop` waits for SIGKILL to take effect before giving up.
const KILL_TIMEOUT_SECS: u64 = 2;

pub fn spawn_container(
    config: &ContainerConfig,
    cgroup: &CgroupManager,
) -> Result<ContainerProcess, ContainerError> {
    let wants_pid_ns = config
        .namespaces
        .iter()
        .any(|n| n.r#type == "pid" && n.path.is_none());
    let wants_user_ns = config
        .namespaces
        .iter()
        .any(|n| n.r#type == "user" && n.path.is_none());

    // Capture the caller's host identity BEFORE creating any namespace:
    // inside a fresh user namespace the process shows up as "nobody" and
    // both the ID mapping and the /etc/subuid lookup need the real values
    let host_uid = nix::unistd::Uid::effective().as_raw();
    let host_gid = nix::unistd::Gid::effective().as_raw();
    let username = nix::unistd::User::from_uid(nix::unistd::Uid::effective())
        .ok()
        .flatten()
        .map(|u| u.name);

    // Fail fast: ID mappings only exist inside a user namespace
    if let Some(ref linux) = config.linux {
        if !linux.uid_mappings.is_empty() || !linux.gid_mappings.is_empty() {
            if !wants_user_ns {
                return Err(ContainerError::Config(
                    "uid/gid mappings require a user namespace".into(),
                ));
            }
        }
    }

    if wants_user_ns {
        spawn_with_handshake_full(config, cgroup, host_uid, host_gid, username.as_deref())
    } else {
        // Rootful: the runtime stays in the host namespaces and unshares
        // the PID namespace before the fork (unshare(2) does not move the
        // caller, it decides where the next child lands), so the forked
        // child is PID 1. Everything else is unshared by the child.
        if wants_pid_ns {
            unshare(CloneFlags::CLONE_NEWPID).map_err(|e| {
                ContainerError::Namespace(format!("Failed to create PID namespace: {}", e))
            })?;
        }
        spawn_with_handshake_inner(config, cgroup, false, 0, 0, None)
    }
}

/// Rootless spawn. The runtime process must STAY in the host user
/// namespace: only a process in the surrounding namespace can write the
/// new namespace's ID maps (the kernel's single-line exception aside, an
/// unprivileged writer needs the setuid newuidmap/newgidmap helpers and
/// those refuse callers that show up as "nobody" - which the new
/// namespace's owner does until it is mapped).
///
/// So instead of unsharing in the runtime process, a CREATOR child is
/// forked which enters user+PID namespace in one unshare(2) call. The
/// runtime (host side) writes the creator's maps and places it into the
/// cgroup and the creator forks the actual container init, which is PID 1
/// of the PID namespace and inherits the mapped user namespace.
/// PR_SET_PDEATHSIG ties the init to the creator and the creator
/// propagates the init's exit status, so the runtime monitors one pid and
/// sees exactly what the container did.

/// The shared handshake: fork, announce readiness, let the parent perform
/// every privileged step (ID maps, cgroup placement), then run the
/// container side. In the rootless case the forked process is a creator
/// that enters user+PID namespace itself and forks the container init
/// instead of execing it.
fn spawn_with_handshake_full(
    config: &ContainerConfig,
    cgroup: &CgroupManager,
    host_uid: u32,
    host_gid: u32,
    username: Option<&str>,
) -> Result<ContainerProcess, ContainerError> {
    spawn_with_handshake_inner(config, cgroup, true, host_uid, host_gid, username)
}

fn spawn_with_handshake_inner(
    config: &ContainerConfig,
    cgroup: &CgroupManager,
    rootless: bool,
    host_uid: u32,
    host_gid: u32,
    username: Option<&str>,
) -> Result<ContainerProcess, ContainerError> {
    let wants_pid_ns = config
        .namespaces
        .iter()
        .any(|n| n.r#type == "pid" && n.path.is_none());

    // ready_pipe: child -> parent, "I am alive"
    // go_pipe: parent -> child, "maps are written, you are in the
    // cgroup - proceed"
    // init_pipe: creator -> parent, the container init's PID (rootless)
    // O_CLOEXEC keeps any end from leaking into the execed container
    let (ready_read, ready_write) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|e| ContainerError::Process(format!("pipe failed: {}", e)))?;
    let (go_read, go_write) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|e| ContainerError::Process(format!("pipe failed: {}", e)))?;
    let (init_read, init_write) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|e| ContainerError::Process(format!("pipe failed: {}", e)))?;

    match unsafe { fork() }.map_err(|e| ContainerError::Process(format!("fork failed: {}", e)))? {
        ForkResult::Child => {
            if rootless {
                creator_task(
                    config,
                    ready_read,
                    ready_write,
                    go_read,
                    go_write,
                    init_write,
                )
            } else {
                drop(init_read);
                drop(init_write);
                child_task(config, ready_read, ready_write, go_read, go_write)
            }
        }
        ForkResult::Parent { child } => {
            // Drop the ends we do not use, so EOF is a reliable "child died"
            drop(ready_write);
            drop(go_read);
            drop(init_write);

            // Wait for the "I am alive" signal. EOF means the child died.
            let mut buf = [0u8; 8];
            let n = nix::unistd::read(&ready_read, &mut buf)
                .map_err(|e| ContainerError::Process(format!("read failed: {}", e)))?;
            drop(ready_read);
            if n == 0 {
                // Reap the failed child so it does not linger as a zombie
                waitpid(child, Some(WaitPidFlag::WNOHANG)).ok();
                return Err(ContainerError::Process(
                    "container process died during setup".into(),
                ));
            }

            // Rootless: write the creator's UID/GID maps while we are still
            // the unprivileged host user. newuidmap/newgidmap accept this
            // caller because the creator's kernel UID is still ours.
            if rootless {
                crate::rootless::write_id_maps_for(
                    child.as_raw() as u32,
                    host_uid,
                    host_gid,
                    username,
                    config,
                )?;
            }

            // Place the creator (and, by inheritance, the container init)
            // into the cgroup, then release it
            cgroup.add_process(child.as_raw() as u32)?;
            let _ = nix::unistd::write(&go_write, b"1");

            // Rootless: collect the container init's PID for the caller
            if rootless && wants_pid_ns {
                let mut line = [0u8; 16];
                let n = nix::unistd::read(&init_read, &mut line)
                    .map_err(|e| ContainerError::Process(format!("read failed: {}", e)))?;
                drop(init_read);
                if n == 0 {
                    return Err(ContainerError::Process(
                        "creator died before reporting the container init".into(),
                    ));
                }
                let text = String::from_utf8_lossy(&line[..n]).to_string();
                if let Ok(init_pid) = text.trim().parse::<u32>() {
                    // Second "go": release the init now that it is set up
                    // and placed (the first byte released the creator)
                    let _ = nix::unistd::write(&go_write, b"1");
                    drop(go_write);
                    return Ok(ContainerProcess {
                        pid: child.as_raw() as u32,
                        init_pid,
                    });
                }
                drop(go_write);
                return Err(ContainerError::Process(format!(
                    "creator reported a bad init pid: {:?}",
                    text
                )));
            }
            drop(go_write);
            drop(init_read);

            let pid = child.as_raw() as u32;
            Ok(ContainerProcess { pid, init_pid: pid })
        }
    }
}

/// The rootless creator: it entered user (+PID) namespace via the caller's
/// unshare and forks the container init after the runtime has written the
/// ID maps. It reaps the init and exits with its status, so the runtime
/// can monitor one PID and see the container's outcome.
fn creator_task(
    config: &ContainerConfig,
    ready_read: std::os::fd::OwnedFd,
    ready_write: std::os::fd::OwnedFd,
    go_read: std::os::fd::OwnedFd,
    go_write: std::os::fd::OwnedFd,
    init_write: std::os::fd::OwnedFd,
) -> ! {
    // Enter user+PID namespace in ONE unshare(2): the new user namespace
    // then owns the PID namespace, which an unprivileged caller is allowed
    // to do - while creating the PID namespace alone (owned by the host
    // user namespace) would need CAP_SYS_ADMIN. After this the creator is
    // "nobody" until the runtime writes its maps; the container init it
    // forks later inherits the mapped namespace and is PID 1.
    let wants_user_ns = config
        .namespaces
        .iter()
        .any(|n| n.r#type == "user" && n.path.is_none());
    let wants_pid_ns = config
        .namespaces
        .iter()
        .any(|n| n.r#type == "pid" && n.path.is_none());
    let mut flags = CloneFlags::empty();
    if wants_user_ns {
        flags |= CloneFlags::CLONE_NEWUSER;
    }
    if wants_pid_ns {
        flags |= CloneFlags::CLONE_NEWPID;
    }
    if !flags.is_empty() {
        if let Err(e) = unshare(flags) {
            eprintln!("container setup failed: unshare user/pid namespace: {}", e);
            unsafe {
                libc::exit(1);
            }
        }
    }

    // Drop the runtime's ends, announce that we are alive
    drop(ready_read);
    drop(go_write);
    if nix::unistd::write(&ready_write, b"ready\n").is_err() {
        unsafe {
            libc::exit(1);
        }
    }
    drop(ready_write);

    // Wait for the ID maps and the cgroup placement (go_read stays open:
    // the container init forked below inherits it and consumes its own go)
    let mut ack = [0u8; 1];
    let n = nix::unistd::read(&go_read, &mut ack).unwrap_or(0);
    if n == 0 {
        eprintln!("container setup failed: parent died during handshake");
        unsafe {
            libc::exit(1);
        }
    }

    if !wants_pid_ns {
        // No PID namespace: the creator execs the container itself
        if let Err(e) = child_setup_pre(config).and_then(|_| child_setup_post(config)) {
            eprintln!("container setup failed: {}", e);
            unsafe {
                libc::exit(1);
            }
        }
        unreachable!("child_setup_post returned without execing")
    }

    // Fork the container init: first process in the new PID namespace,
    // PID 1, inheriting the mapped user namespace. A private pipe lets the
    // init tell the creator when its namespace setup is done, so the
    // creator can pass the init's HOST pid (which the init cannot know -
    // inside its PID namespace it is PID 1) upstream at the right time.
    let (sync_r, sync_w) = match pipe2(OFlag::O_CLOEXEC) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("container setup failed: pipe: {}", e);
            unsafe {
                libc::exit(1);
            }
        }
    };
    match unsafe { fork() } {
        Ok(ForkResult::Child) => {
            // The init inherited go_read; init_write reports readiness
            drop(sync_r);
            // Die with the creator, so stop() can never orphan the container
            unsafe {
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0);
            }
            // Namespace and mount setup first, then report - the runtime's
            // spawn_container returns with a fully created container
            if let Err(e) = child_setup_pre(config) {
                eprintln!("container setup failed: {}", e);
                unsafe {
                    libc::exit(1);
                }
            }
            let _ = nix::unistd::write(&sync_w, b"r");
            drop(sync_w);
            // Wait for the cgroup placement
            let mut ack = [0u8; 1];
            let n = nix::unistd::read(&go_read, &mut ack).unwrap_or(0);
            drop(go_read);
            if n == 0 {
                eprintln!("container setup failed: parent died during handshake");
                unsafe {
                    libc::exit(1);
                }
            }
            if let Err(e) = child_setup_post(config) {
                eprintln!("container setup failed: {}", e);
                unsafe {
                    libc::exit(1);
                }
            }
            unreachable!("child_setup_post returned without execing")
        }
        Ok(ForkResult::Parent { child }) => {
            // Wait for the init's namespace setup, then report its HOST pid
            // (fork's view) to the runtime - the init only knows itself as
            // PID 1 inside its namespace
            drop(sync_w);
            let mut ack = [0u8; 1];
            let n = nix::unistd::read(&sync_r, &mut ack).unwrap_or(0);
            drop(sync_r);
            if n == 0 {
                eprintln!("container setup failed: init died during setup");
                unsafe {
                    libc::exit(1);
                }
            }
            let line = format!("{}", child.as_raw());
            let _ = nix::unistd::write(&init_write, line.as_bytes());
            drop(init_write);

            // Forward the runtime's signals to the init, reap it and exit
            // with its status so waitpid on the creator tells the truth
            let init_pid = child.as_raw();
            CONTAINER_PID.store(init_pid as u32, Ordering::SeqCst);
            unsafe {
                libc::signal(libc::SIGTERM, forward_signal as *const () as usize);
                libc::signal(libc::SIGINT, forward_signal as *const () as usize);
            }
            let status = match waitpid(child, None) {
                Ok(WaitStatus::Exited(_, code)) => code,
                Ok(WaitStatus::Signaled(_, sig, _)) => 128 + sig as i32,
                Ok(_) => 1,
                Err(_) => 1,
            };
            unsafe {
                libc::exit(status);
            }
        }
        Err(e) => {
            eprintln!("container setup failed: fork init: {}", e);
            unsafe {
                libc::exit(1);
            }
        }
    }
}

/// The container side of the handshake. Never returns: on success the
/// function ends in execve, on any error the process exits so a failed
/// container can never fall back into running runtime code.
fn child_task(
    config: &ContainerConfig,
    ready_read: std::os::fd::OwnedFd,
    ready_write: std::os::fd::OwnedFd,
    go_read: std::os::fd::OwnedFd,
    go_write: std::os::fd::OwnedFd,
) -> ! {
    // Drop the parent's ends of both pipes so EOF is meaningful
    drop(ready_read);
    drop(go_write);

    // Namespace and mount setup comes FIRST, so that the runtime's
    // spawn_container only returns once the container is fully "created"
    if let Err(e) = child_setup_pre(config) {
        eprintln!("container setup failed: {}", e);
        unsafe {
            libc::exit(1);
        }
    }

    // Announce that the container is set up, then wait for the parent to
    // place us into the cgroup. EOF means the parent gave up on us.
    if nix::unistd::write(&ready_write, b"ready\n").is_err() {
        unsafe {
            libc::exit(1);
        }
    }
    drop(ready_write);
    let mut ack = [0u8; 1];
    let n = nix::unistd::read(&go_read, &mut ack).unwrap_or(0);
    drop(go_read);
    if n == 0 {
        eprintln!("container setup failed: parent died during handshake");
        unsafe {
            libc::exit(1);
        }
    }

    // Errors in the child must not return into runtime code; report and exit
    if let Err(e) = child_setup_post(config) {
        eprintln!("container setup failed: {}", e);
        unsafe {
            libc::exit(1);
        }
    }
    unreachable!("child_setup_post returned without execing")
}

/// Namespace and filesystem setup: runs before "ready", so that the
/// runtime sees a fully created container when spawn_container returns.
fn child_setup_pre(config: &ContainerConfig) -> Result<(), ContainerError> {
    // Join any namespaces given by path (setns), then create the remaining
    // ones. PID and user namespaces were handled around the fork.
    let joined: Vec<crate::config::Namespace> = config
        .namespaces
        .iter()
        .filter(|n| n.path.is_some())
        .cloned()
        .collect();
    if !joined.is_empty() {
        crate::namespace::join_namespaces(&joined)?;
    }
    let to_create: Vec<crate::config::Namespace> = config
        .namespaces
        .iter()
        .filter(|n| n.path.is_none() && n.r#type != "pid" && n.r#type != "user")
        .cloned()
        .collect();
    if !to_create.is_empty() {
        crate::namespace::create_namespaces(&to_create)?;
    }

    // Mount events from the host must not leak into our new mount tree (and
    // vice versa) before we touch any mount point
    if to_create.iter().any(|n| n.r#type == "mount") {
        crate::mount::make_private_recursive()?;
    }

    // Pivot into the configured rootfs and mount the pseudo-filesystems
    // inside it. Without this step the container would keep
    // running on the host's filesystem tree with /proc, /sys and /dev
    // merely overlaid - a container with the host's /etc, /usr and every
    // host mount visible is not a container at all. Mounts that are
    // impossible unprivileged - sysfs without an owned network namespace,
    // devtmpfs outside the initial user namespace - are skipped by
    // setup_container_filesystem itself (rootless behavior).
    if to_create.iter().any(|n| n.r#type == "mount") {
        let guard = crate::mount::setup_container_filesystem(&config.root)?;
        // The guard is leaked on purpose: the child execs below and the
        // kernel tears the whole mount namespace down on exit, so the
        // cleanup unmount would run against nothing.
        std::mem::forget(guard);
    }

    // Set hostname
    if config.namespaces.iter().any(|n| n.r#type == "uts") {
        set_hostname().ok();
    }

    Ok(())
}

/// Security hardening, user switch and exec: runs after "go", i.e. after
/// the parent has placed the container into its cgroup.
fn child_setup_post(config: &ContainerConfig) -> Result<(), ContainerError> {
    // Set user FIRST: setuid/setgid need CAP_SETUID/CAP_SETGID, which the
    // capability drop below removes. This order - user, then capabilities,
    // then no_new_privs, then seccomp - is what the OCI reference runtimes
    // apply. A capability configuration that drops "all" would otherwise
    // leave the container running as root with no capabilities at all.
    if let Some(ref user) = config.process.user {
        if let Some(gid) = user.gid {
            setgid(Gid::from_raw(gid)).ok();
        }
        if let Some(uid) = user.uid {
            setuid(Uid::from_raw(uid)).ok();
        }
    }

    // Apply security
    crate::resource::apply_security(config)?;

    // Set working directory
    if let Some(ref cwd) = config.process.cwd {
        chdir(cwd.as_str()).ok();
    }

    // All runtime fds are closed now; drop anything the runtime leaked
    close_extra_fds().ok();

    exec_container_process(config)
}

/// Prepare argv/envp and replace this process with the container payload.
/// On success this function never returns.
pub fn exec_container_process(config: &ContainerConfig) -> Result<(), ContainerError> {
    // Prepare argv and envp
    let argv: Vec<CString> = config
        .process
        .args
        .iter()
        .map(|a| CString::new(a.clone()))
        .collect::<Result<_, _>>()
        .map_err(|_| ContainerError::Process("argument contains NUL byte".into()))?;

    let envp: Vec<CString> = match config.process.env.as_ref() {
        Some(envs) => envs
            .iter()
            .map(|e| CString::new(e.clone()))
            .collect::<Result<_, _>>()
            .map_err(|_| ContainerError::Process("environment contains NUL byte".into()))?,
        None => Vec::new(),
    };

    // args[0] is the path of the binary to execute
    let exec_path = argv[0].clone();

    // execve only returns on failure; on success the process is replaced
    match execve(&exec_path, &argv, &envp) {
        Err(e) => {
            eprintln!("execve failed: {}", e);
            // 127 is the conventional exit status for "command not found /
            // could not be executed"
            unsafe {
                libc::exit(127);
            }
        }
        Ok(never) => match never {}, // execve never returns successfully
    }
}

fn set_hostname() -> Result<(), ContainerError> {
    sethostname("container")
        .map_err(|e| ContainerError::Process(format!("sethostname failed: {}", e)))
}

/// Close every file descriptor above stderr. Called in the child right
/// before execve so the container does not inherit runtime internals.
pub fn close_extra_fds() -> Result<(), ContainerError> {
    // close_range(2) (Linux 5.9+) closes the whole range in one syscall;
    // fall back to the classic loop on older kernels
    unsafe {
        if libc::close_range(3, libc::c_uint::MAX, 0) == 0 {
            return Ok(());
        }
    }
    let max_fd = unsafe { libc::sysconf(libc::_SC_OPEN_MAX) };
    if max_fd > 0 {
        for fd in 3..max_fd {
            unsafe { libc::close(fd as i32) };
        }
    }
    Ok(())
}

// CONTAINER_PID, the static the handler reads, is defined next to
// ContainerProcess at the top of this module.

/// Wait for the container to exit and return its exit status. Signals that
/// the runtime receives from its own terminal (SIGTERM, SIGINT) are
/// forwarded to the container init; the interrupted waitpid resumes.
pub fn monitor_container(pid: u32) -> Result<i32, ContainerError> {
    // Register the PID so the signal handler below can forward signals
    CONTAINER_PID.store(pid, Ordering::SeqCst);

    // Forward SIGTERM/SIGINT from the runtime's own terminal to the
    // container; waitpid is interrupted (EINTR) while the handler runs
    unsafe {
        libc::signal(libc::SIGTERM, forward_signal as *const () as usize);
        libc::signal(libc::SIGINT, forward_signal as *const () as usize);
    }

    loop {
        match waitpid(Pid::from_raw(pid as i32), None) {
            Ok(WaitStatus::Exited(_, status)) => {
                CONTAINER_PID.store(0, Ordering::SeqCst);
                return Ok(status as i32);
            }
            Ok(WaitStatus::Signaled(_, sig, _)) => {
                CONTAINER_PID.store(0, Ordering::SeqCst);
                // Shell convention: 128 + signal number
                return Ok(128 + sig as i32);
            }
            Ok(_) => {
                // Stopped/continued: keep waiting
            }
            Err(Errno::EINTR) => {
                // A forwarded signal interrupted the wait; loop back
                continue;
            }
            Err(e) => {
                return Err(ContainerError::Process(format!("waitpid failed: {}", e)));
            }
        }
    }
}

extern "C" fn forward_signal(sig: libc::c_int) {
    let pid = CONTAINER_PID.load(Ordering::SeqCst);
    if pid != 0 {
        unsafe {
            libc::kill(pid as libc::pid_t, sig);
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum ContainerState {
    Created,
    Running,
    Stopped(i32),
    Deleted,
}

pub fn get_container_state(pid: u32) -> ContainerState {
    // Probe with signal 0: kill(2) reports existence without delivering
    // anything. Never probe by sending a real signal - SIGQUIT etc. would
    // kill or coredump the very process we are asking about.
    match kill(Pid::from_raw(pid as i32), None) {
        Ok(()) => {}
        Err(Errno::EPERM) => {
            // The process exists but belongs to another user
            return ContainerState::Running;
        }
        Err(Errno::ESRCH) => return ContainerState::Stopped(0),
        Err(_) => return ContainerState::Stopped(0),
    }

    // A zombie still answers kill(2) and still has a /proc entry, so read
    // the process state: 'Z' means it exited and was not reaped yet
    if let Ok(stat) = std::fs::read_to_string(format!("/proc/{}/stat", pid)) {
        // The comm field may contain spaces; everything after the final ')'
        // is stable. Field 3 (state) is the first character after it.
        if let Some(idx) = stat.rfind(')') {
            let rest = stat[idx + 1..].trim_start();
            if let Some(state) = rest.chars().next() {
                if state == 'Z' {
                    return ContainerState::Stopped(0);
                }
            }
        }
    }

    ContainerState::Running
}

/// Reap a child without blocking. Returns the exit status (or 128+signal)
/// when the child has exited, None when it is still running or when it was
/// never our child.
pub fn reap_child(pid: u32) -> Result<Option<i32>, ContainerError> {
    match waitpid(Pid::from_raw(pid as i32), Some(WaitPidFlag::WNOHANG)) {
        Ok(WaitStatus::Exited(_, status)) => Ok(Some(status as i32)),
        Ok(WaitStatus::Signaled(_, sig, _)) => Ok(Some(128 + sig as i32)),
        Ok(WaitStatus::StillAlive) => Ok(None),
        Ok(_) => Ok(None),
        Err(Errno::ECHILD) => Ok(None),
        Err(e) => Err(ContainerError::Process(format!("waitpid error: {}", e))),
    }
}

// GRACEFUL_TIMEOUT_SECS and KILL_TIMEOUT_SECS were defined alongside
// ContainerProcess at the top of this module.

impl ContainerProcess {
    /// Terminate the container. Graceful mode sends SIGTERM and waits up to
    /// GRACEFUL_TIMEOUT_SECS before escalating to SIGKILL; both modes reap
    /// the process when it is our child.
    pub fn stop(&self, graceful: bool) -> Result<(), ContainerError> {
        let pid = Pid::from_raw(self.pid as i32);
        let deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(GRACEFUL_TIMEOUT_SECS);

        if graceful {
            match kill(pid, Signal::SIGTERM) {
                Ok(()) => {}
                Err(Errno::ESRCH) => return Ok(()), // already gone
                Err(e) => return Err(ContainerError::Process(format!("kill failed: {}", e))),
            }

            // Poll instead of a fixed sleep: exit as soon as the process is
            // really gone (and reap it if it is our child)
            while std::time::Instant::now() < deadline {
                match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) => {
                        return Ok(());
                    }
                    Ok(_) => {}
                    // Not our child (we may only be sending signals, e.g. a
                    // CLI talking to a detached runtime): fall back to state
                    Err(Errno::ECHILD) => {
                        if get_container_state(self.pid) != ContainerState::Running {
                            return Ok(());
                        }
                    }
                    Err(e) => {
                        return Err(ContainerError::Process(format!("waitpid failed: {}", e)));
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
        }

        // Grace period expired or immediate stop requested: force kill and
        // reap. SIGKILL cannot be caught, but the reap still needs its own
        // short deadline - the grace deadline has usually expired by now
        match kill(pid, Signal::SIGKILL) {
            Ok(()) => {}
            Err(Errno::ESRCH) => return Ok(()),
            Err(e) => return Err(ContainerError::Process(format!("kill failed: {}", e))),
        }
        let kill_deadline =
            std::time::Instant::now() + std::time::Duration::from_secs(KILL_TIMEOUT_SECS);
        loop {
            match waitpid(pid, Some(WaitPidFlag::WNOHANG)) {
                Ok(WaitStatus::Exited(_, _)) | Ok(WaitStatus::Signaled(_, _, _)) => return Ok(()),
                Ok(_) => {}
                Err(Errno::ECHILD) => {
                    if get_container_state(self.pid) != ContainerState::Running {
                        return Ok(());
                    }
                }
                Err(e) => return Err(ContainerError::Process(format!("waitpid failed: {}", e))),
            }
            if std::time::Instant::now() > kill_deadline {
                return Err(ContainerError::Process(
                    "process did not die after SIGKILL".into(),
                ));
            }
            std::thread::sleep(std::time::Duration::from_millis(100));
        }
    }
}
