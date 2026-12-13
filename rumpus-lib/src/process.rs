use crate::cgroup::CgroupManager;
use crate::config::ContainerConfig;
use crate::error::ContainerError;
use nix::errno::Errno;
use nix::fcntl::OFlag;
use nix::sched::{CloneFlags, setns, unshare};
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
    /// Host PID of the container init (PID 1 inside its PID namespace).
    pub pid: u32,
}

/// How long `stop` waits for a graceful exit before escalating to SIGKILL.
const GRACEFUL_TIMEOUT_SECS: u64 = 5;
/// How long `stop` waits for SIGKILL to take effect before giving up.
const KILL_TIMEOUT_SECS: u64 = 2;

pub fn spawn_container(
    config: &ContainerConfig,
    cgroup: &CgroupManager,
) -> Result<ContainerProcess, ContainerError> {
    // The runtime runs as root; user namespaces are not supported
    if config.namespaces.iter().any(|n| n.r#type == "user") {
        return Err(ContainerError::Config(
            "user namespaces are not supported".into(),
        ));
    }

    // The runtime stays in the host namespaces and unshares the PID
    // namespace before the fork (unshare(2) does not move the caller, it
    // decides where the next child lands), so the forked child is PID 1.
    // Everything else is unshared by the child.
    //
    // That setting sticks: every later child of the runtime (the `ip`
    // helpers that wire up networking, say) would also land in the
    // container's PID namespace, and once the container's PID 1 exits, fork
    // fails outright. So keep a handle on our own PID namespace and switch
    // "where children land" back to it right after the fork.
    let wants_pid_ns = config
        .namespaces
        .iter()
        .any(|n| n.r#type == "pid" && n.path.is_none());
    let own_pid_ns = if wants_pid_ns {
        let ns = std::fs::File::open("/proc/self/ns/pid")?;
        unshare(CloneFlags::CLONE_NEWPID).map_err(|e| {
            ContainerError::Namespace(format!("Failed to create PID namespace: {}", e))
        })?;
        Some(ns)
    } else {
        None
    };

    // ready_pipe: child -> parent, "namespaces and mounts are set up"
    // go_pipe: parent -> child, "you are in the cgroup - proceed"
    // O_CLOEXEC keeps either end from leaking into the execed container
    let (ready_read, ready_write) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|e| ContainerError::Process(format!("pipe failed: {}", e)))?;
    let (go_read, go_write) = pipe2(OFlag::O_CLOEXEC)
        .map_err(|e| ContainerError::Process(format!("pipe failed: {}", e)))?;

    match unsafe { fork() }.map_err(|e| ContainerError::Process(format!("fork failed: {}", e)))? {
        ForkResult::Child => child_task(config, ready_read, ready_write, go_read, go_write),
        ForkResult::Parent { child } => {
            if let Some(ns) = own_pid_ns {
                setns(&ns, CloneFlags::CLONE_NEWPID).map_err(|e| {
                    ContainerError::Namespace(format!("Failed to restore PID namespace: {}", e))
                })?;
            }

            // Drop the ends we do not use, so EOF is a reliable "child died"
            drop(ready_write);
            drop(go_read);

            // Wait for the "set up" signal. EOF means the child died.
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

            // Place the container into the cgroup, then release it
            cgroup.add_process(child.as_raw() as u32)?;
            let _ = nix::unistd::write(&go_write, b"1");
            drop(go_write);

            Ok(ContainerProcess {
                pid: child.as_raw() as u32,
            })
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
    // ones. The PID namespace was created before the fork.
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
        .filter(|n| n.path.is_none() && n.r#type != "pid")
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
    // host mount visible is not a container at all.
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
