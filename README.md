# rumpus-room

A container runtime written in Rust.

- `rumpus-lib/` – the library: config, namespace, mount, cgroup, resource
  (capabilities/seccomp/no_new_privs), process, network.
- `rumpus/` – the CLI (`create`, `shim`, `state`, `kill`, `delete`).

## Build

    cargo build

## Run

Needs root and a rootfs at the path in `root.path`.

    # foreground, attached to this terminal
    sudo ./target/debug/rumpus create example-config.json --name demo

    # detached: prints the container PID and returns
    sudo ./target/debug/rumpus shim example-ticker.json --name ticker

    sudo ./target/debug/rumpus state ticker
    sudo ./target/debug/rumpus kill ticker
    sudo ./target/debug/rumpus delete ticker

Each container has a state directory at `/run/rumpus/<id>/` (config, pids,
log, exit code) and a cgroup at `/sys/fs/cgroup/rumpus/<id>`. An id stays
taken until `delete`.

    # copy source to VM, build binary, and create a container named t1
    ./scripts/vm.sh sudo ./target/debug/rumpus create example-config.json --name t1
