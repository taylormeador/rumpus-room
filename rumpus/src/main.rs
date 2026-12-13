use nix::fcntl::OFlag;
use nix::unistd::{ForkResult, dup2_stderr, dup2_stdin, dup2_stdout, fork, pipe2, setsid};
use rumpus_lib::config::ContainerConfig;
use rumpus_lib::network;
use rumpus_lib::process::{self, ContainerProcess, ContainerState};
use rumpus_lib::resource;

use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

/// Every container gets a state directory here, named by its id:
///   config.json  the config it was started with (cgroup path filled in)
///   log          container stdout/stderr (detached mode), plus shim messages
///   shim.pid     PID of the process supervising the container
///   pid          host PID of the container's init
///   exit         exit code, written once the container is gone and cleaned up
/// /run is a tmpfs, so this is wiped on reboot - as are the containers.
const STATE_ROOT: &str = "/run/rumpus";

const USAGE: &str = "usage:
  rumpus create <config.json> --name <id>   run in the foreground, attached to this terminal
  rumpus shim <config.json> --name <id>     run detached; prints the container PID once started
  rumpus state <id>
  rumpus kill <id>
  rumpus delete <id>";

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let code = match (args.first().map(String::as_str), args.get(1)) {
        (Some("create"), _) => cmd_create(&args[1..]),
        (Some("shim"), _) => cmd_shim(&args[1..]),
        (Some("state"), Some(id)) => cmd_state(id),
        (Some("kill"), Some(id)) => cmd_kill(id),
        (Some("delete"), Some(id)) => cmd_delete(id),
        _ => {
            eprintln!("{USAGE}");
            2
        }
    };
    std::process::exit(code);
}

fn state_dir(id: &str) -> PathBuf {
    Path::new(STATE_ROOT).join(id)
}

/// Ids become directory names (and `delete` removes that directory), so
/// keep them to a safe character set.
fn valid_id(id: &str) -> bool {
    !id.is_empty()
        && id != "."
        && id != ".."
        && id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

/// Parse `<config.json> --name <id>`, load the config and claim the state
/// directory. Fails if a container with this id already exists.
fn prepare(args: &[String]) -> Result<(ContainerConfig, String, PathBuf), String> {
    let config_path = args.first().ok_or("missing <config.json>")?;
    let id = match args.iter().position(|a| a == "--name") {
        Some(i) => args.get(i + 1).ok_or("--name needs a value")?.clone(),
        None => return Err("missing --name <id>".into()),
    };
    if !valid_id(&id) {
        return Err(format!(
            "invalid id {id:?}: use letters, digits, '-', '_', '.'"
        ));
    }

    let text =
        fs::read_to_string(config_path).map_err(|e| format!("cannot read {config_path}: {e}"))?;
    let mut config: ContainerConfig =
        serde_json::from_str(&text).map_err(|e| format!("cannot parse {config_path}: {e}"))?;
    // One cgroup per container, at a path anyone can derive from the id:
    // /sys/fs/cgroup/rumpus/<id>. Any cgroups_path in the config is ignored.
    if let Some(linux) = config.linux.as_mut() {
        linux.cgroups_path = Some(format!("rumpus/{id}"));
    }

    fs::create_dir_all(STATE_ROOT).map_err(|e| format!("cannot create {STATE_ROOT}: {e}"))?;
    let dir = state_dir(&id);
    match fs::create_dir(&dir) {
        Ok(()) => {}
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {
            return Err(format!(
                "container {id} already exists (run `rumpus delete {id}` first)"
            ));
        }
        Err(e) => return Err(format!("cannot create {}: {e}", dir.display())),
    }
    let saved = serde_json::to_string_pretty(&config).map_err(|e| e.to_string())?;
    fs::write(dir.join("config.json"), saved)
        .map_err(|e| format!("cannot write config.json: {e}"))?;

    Ok((config, id, dir))
}

/// Start the container, wait for it to exit, clean up and record the exit
/// code. `on_started` runs once the container is running, with its PID.
/// An Err means the container never started.
fn run_container(
    config: &ContainerConfig,
    dir: &Path,
    on_started: impl FnOnce(u32),
) -> Result<i32, String> {
    fs::write(dir.join("shim.pid"), std::process::id().to_string())
        .map_err(|e| format!("cannot write shim.pid: {e}"))?;

    // Dropping `cgroup` removes the cgroup directory, so it lives until the
    // container has exited
    let cgroup = resource::setup_resource_control(config)
        .map_err(|e| format!("cgroup setup failed: {e}"))?;
    let cp = process::spawn_container(config, &cgroup).map_err(|e| format!("spawn failed: {e}"))?;

    // Networking is wired after the container process exists, and so after
    // it has been released to exec (a known race)
    if let Err(e) = network::setup_networking(config, cp.pid) {
        eprintln!("rumpus: network setup failed: {e}");
    }

    if let Err(e) = fs::write(dir.join("pid"), cp.pid.to_string()) {
        eprintln!("rumpus: cannot write pid file: {e}");
    }
    on_started(cp.pid);

    let status = match process::monitor_container(cp.pid) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("rumpus: waiting for the container failed: {e}");
            1
        }
    };

    // Clean up first, then publish the exit code: an `exit` file means
    // "gone and cleaned up", so whoever sees it can delete right away
    drop(cgroup);
    write_atomic(&dir.join("exit"), &status.to_string());
    Ok(status)
}

/// Write via a temp file and rename, so a reader never sees a half-written
/// file.
fn write_atomic(path: &Path, contents: &str) {
    let tmp = path.with_extension("tmp");
    if let Err(e) = fs::write(&tmp, contents).and_then(|_| fs::rename(&tmp, path)) {
        eprintln!("rumpus: cannot write {}: {e}", path.display());
    }
}

/// Foreground: the container shares this terminal and the command returns
/// when it exits.
fn cmd_create(args: &[String]) -> i32 {
    let (config, id, dir) = match prepare(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rumpus: {e}");
            return 2;
        }
    };
    match run_container(&config, &dir, |_| {}) {
        Ok(status) => {
            println!("container {id} exited with status {status}");
            status
        }
        Err(e) => {
            // It never started: release the id
            eprintln!("rumpus: {e}");
            let _ = fs::remove_dir_all(&dir);
            1
        }
    }
}

/// Detached: fork a shim that supervises the container in the background,
/// wait until it reports the container running (or failing), then return.
fn cmd_shim(args: &[String]) -> i32 {
    let (config, id, dir) = match prepare(args) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rumpus: {e}");
            return 2;
        }
    };
    let log_path = dir.join("log");
    let log = match OpenOptions::new().create(true).append(true).open(&log_path) {
        Ok(f) => f,
        Err(e) => {
            eprintln!("rumpus: cannot open {}: {e}", log_path.display());
            return 1;
        }
    };

    // The shim reports the container PID through this pipe. If the shim dies
    // or fails before that, its end closes and we read EOF instead.
    let (report_read, report_write) = match pipe2(OFlag::O_CLOEXEC) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("rumpus: pipe failed: {e}");
            return 1;
        }
    };

    // Safe here: this process is single-threaded
    match unsafe { fork() } {
        Err(e) => {
            eprintln!("rumpus: fork failed: {e}");
            1
        }
        Ok(ForkResult::Parent { .. }) => {
            drop(report_write);
            let mut buf = [0u8; 16];
            let n = nix::unistd::read(&report_read, &mut buf).unwrap_or(0);
            let pid = std::str::from_utf8(&buf[..n])
                .ok()
                .and_then(|s| s.trim().parse::<u32>().ok());
            match pid {
                Some(pid) => {
                    println!("{pid}");
                    0
                }
                None => {
                    eprintln!(
                        "rumpus: container {id} failed to start; see {}",
                        log_path.display()
                    );
                    1
                }
            }
        }
        Ok(ForkResult::Child) => {
            drop(report_read);
            detach(&log);
            let status = match run_container(&config, &dir, move |pid| {
                let _ = nix::unistd::write(&report_write, pid.to_string().as_bytes());
                drop(report_write);
            }) {
                Ok(status) => {
                    eprintln!("rumpus: container {id} exited with status {status}");
                    status
                }
                Err(e) => {
                    // Keep the state directory: the log is the only record
                    eprintln!("rumpus: {e}");
                    1
                }
            };
            std::process::exit(status);
        }
    }
}

/// Cut the shim loose from the terminal that started it:
/// - setsid: a new session with no controlling terminal, so closing the
///   terminal (or the SSH connection) sends it no SIGHUP
/// - stdin from /dev/null, stdout and stderr to the log file; the
///   container inherits these
/// - cwd to /, so the shim does not keep the caller's directory busy
fn detach(log: &File) {
    let _ = setsid();
    if let Ok(null) = File::open("/dev/null") {
        let _ = dup2_stdin(&null);
    }
    let _ = dup2_stdout(log);
    let _ = dup2_stderr(log);
    let _ = std::env::set_current_dir("/");
}

fn read_file(dir: &Path, name: &str) -> Option<String> {
    fs::read_to_string(dir.join(name))
        .ok()
        .map(|s| s.trim().to_string())
}

fn cmd_state(id: &str) -> i32 {
    let dir = state_dir(id);
    if !valid_id(id) || !dir.is_dir() {
        eprintln!("rumpus: no such container: {id}");
        return 1;
    }
    let state = if let Some(code) = read_file(&dir, "exit") {
        format!("stopped (exit {code})")
    } else if let Some(pid) = read_file(&dir, "pid").and_then(|p| p.parse::<u32>().ok()) {
        match process::get_container_state(pid) {
            ContainerState::Running => format!("running (pid {pid})"),
            // Exited but the exit code is not recorded (yet): the shim is
            // still cleaning up, or it died
            _ => "stopped (no exit code recorded; see log)".into(),
        }
    } else {
        "not started (starting, or failed to start; see log)".into()
    };
    println!("{id}: {state}");
    0
}

fn cmd_kill(id: &str) -> i32 {
    let dir = state_dir(id);
    if !valid_id(id) || !dir.is_dir() {
        eprintln!("rumpus: no such container: {id}");
        return 1;
    }
    if read_file(&dir, "exit").is_some() {
        println!("{id} already stopped");
        return 0;
    }
    let Some(pid) = read_file(&dir, "pid").and_then(|p| p.parse::<u32>().ok()) else {
        eprintln!("rumpus: {id} has no running process");
        return 1;
    };
    match (ContainerProcess { pid }).stop(true) {
        Ok(()) => {
            println!("{id} stopped");
            0
        }
        Err(e) => {
            eprintln!("rumpus: stop failed: {e}");
            1
        }
    }
}

fn cmd_delete(id: &str) -> i32 {
    let dir = state_dir(id);
    if !valid_id(id) || !dir.is_dir() {
        eprintln!("rumpus: no such container: {id}");
        return 1;
    }
    if read_file(&dir, "exit").is_none() {
        let running = read_file(&dir, "pid")
            .and_then(|p| p.parse::<u32>().ok())
            .is_some_and(|pid| process::get_container_state(pid) == ContainerState::Running);
        if running {
            eprintln!("rumpus: {id} is still running (run `rumpus kill {id}` first)");
            return 1;
        }
    }
    match fs::remove_dir_all(&dir) {
        Ok(()) => {
            println!("{id} deleted");
            0
        }
        Err(e) => {
            eprintln!("rumpus: cannot remove {}: {e}", dir.display());
            1
        }
    }
}
