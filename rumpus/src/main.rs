use rumpus_lib::cgroup::CgroupManager;
use rumpus_lib::config::ContainerConfig;
use rumpus_lib::network;
use rumpus_lib::process::{self, ContainerProcess};
use rumpus_lib::resource;
use rumpus_lib::rootless::{rootless_cgroup_delegated, rootless_cgroup_path};

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let usage = "usage: rumpus create <config.json> --name <id> | state <id> | kill <id>";
    if args.is_empty() {
        eprintln!("{usage}");
        std::process::exit(2);
    }
    let code = match args[0].as_str() {
        "create" => cmd_create(&args[1..]),
        "state" => cmd_state(args.get(1).expect("state <id>")),
        "kill" => cmd_kill(args.get(1).expect("kill <id>")),
        _ => {
            eprintln!("{usage}");
            2
        }
    };
    std::process::exit(code);
}

fn state_dir(name: &str) -> PathBuf {
    PathBuf::from(format!("/var/lib/rumpus/{name}"))
}

fn cmd_create(args: &[String]) -> i32 {
    let Some(config_path) = args.first() else {
        eprintln!("create <config.json> --name <id>");
        return 2;
    };
    let name = match args.iter().position(|a| a == "--name") {
        Some(i) => args[i + 1].clone(),
        None => "default".into(),
    };

    let text = std::fs::read_to_string(config_path).expect("cannot read config");
    let config: ContainerConfig = serde_json::from_str(&text).expect("cannot parse config");

    // Rootless: use the user's delegated systemd subtree;
    // otherwise let the resource module build the configured cgroup
    let cgroup = if nix::unistd::Uid::effective().as_raw() != 0 && rootless_cgroup_delegated() {
        let path = rootless_cgroup_path(&name);
        match CgroupManager::new(Some(&path)) {
            Ok(cm) => match cm.create() {
                Ok(()) => cm,
                Err(e) => {
                    eprintln!("cgroup setup failed: {e}");
                    return 1;
                }
            },
            Err(e) => {
                eprintln!("cgroup setup failed: {e}");
                return 1;
            }
        }
    } else {
        match resource::setup_resource_control(&config) {
            Ok(c) => c,
            Err(e) => {
                eprintln!("cgroup setup failed: {e}");
                return 1;
            }
        }
    };

    let cp = match process::spawn_container(&config, &cgroup) {
        Ok(cp) => cp,
        Err(e) => {
            eprintln!("spawn failed: {e}");
            return 1;
        }
    };

    // Wire networking after the container process exists
    if let Err(e) = network::setup_networking(&config, cp.init_pid) {
        eprintln!("network setup failed: {e}");
    }

    let dir = state_dir(&name);
    std::fs::create_dir_all(&dir).ok();
    std::fs::write(dir.join("pid"), cp.init_pid.to_string()).ok();

    let status = process::monitor_container(cp.pid).unwrap_or(1);
    let _ = std::fs::remove_file(dir.join("pid"));
    println!("container exited with status {status}");
    status
}

fn load_pid(name: &str) -> Option<ContainerProcess> {
    let text = std::fs::read_to_string(state_dir(name).join("pid")).ok()?;
    let pid = text.trim().parse::<u32>().ok()?;
    Some(ContainerProcess { pid, init_pid: pid })
}

fn cmd_state(name: &str) -> i32 {
    match load_pid(name) {
        Some(cp) => {
            let s = process::get_container_state(cp.init_pid);
            println!("{name}: {s:?}");
            0
        }
        None => {
            eprintln!("no such container: {name}");
            1
        }
    }
}

fn cmd_kill(name: &str) -> i32 {
    match load_pid(name) {
        Some(cp) => match cp.stop(true) {
            Ok(()) => {
                println!("{name} stopped");
                0
            }
            Err(e) => {
                eprintln!("stop failed: {e}");
                1
            }
        },
        None => {
            eprintln!("no such container: {name}");
            1
        }
    }
}
