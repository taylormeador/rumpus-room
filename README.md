# rumpus-room

A container runtime written in Rust.

- `rumpus-lib/` – the library: config, namespace, mount, cgroup, resource
  (capabilities/seccomp/no_new_privs), process, network, rootless.
- `rumpus/` – the CLI (`create`, `state`, `kill`).

## Build

    cargo build

## Run

    # rootful: needs a rootfs at the path in root.path
    sudo ./target/debug/rumpus create example-config.json --name demo

    # rootless: add {"type": "user"} to namespaces and drop "network"
    ./target/debug/rumpus create my-config.json --name demo

    ./target/debug/rumpus state demo
    ./target/debug/rumpus kill demo

    # copy source to VM, build binary, and create a container named t1
    ./scripts/vm.sh sudo ./target/debug/rumpus create example-config.json --name t1
