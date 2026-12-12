use crate::config::ContainerConfig;
use crate::error::ContainerError;
use serde::{Deserialize, Serialize};
use std::process::Command;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConfig {
    pub mode: String, // "bridge", "host", "none", "container"
    pub bridge: Option<String>,
    pub container_ip: Option<String>,
    pub host_port_mappings: Vec<PortMapping>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortMapping {
    pub host_ip: Option<String>,
    pub host_port: u16,
    pub container_port: u16,
    pub protocol: String, // "tcp" or "udp"
}

/// Run `ip` (or any tool) and turn a non-zero exit status into an error.
/// `.output()` only reports spawn failures - the command's own exit status
/// must be checked separately or every failure is silently ignored.
fn run(cmd: &mut Command, context: &str) -> Result<(), ContainerError> {
    let output = cmd.output().map_err(|e| {
        ContainerError::Network(format!("{}: failed to run {:?}: {}", context, cmd, e))
    })?;
    if !output.status.success() {
        return Err(ContainerError::Network(format!(
            "{} failed: {}",
            context,
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Interface names are limited to 15 bytes (IFNAMSIZ - 1), which caps the
/// PID suffixes used below at reasonable sizes.
pub fn create_veth_pair(name_host: &str, name_container: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args([
            "link",
            "add",
            name_host,
            "type",
            "veth",
            "peer",
            "name",
            name_container,
        ]),
        "ip link add (veth pair)",
    )
}

/// Move an interface into a published network namespace. `ip link set ...
/// netns` accepts either a raw PID or the name of a namespace published
/// under /run/netns. The published name is the right choice here: our
/// runtime has already called unshare(CLONE_NEWPID), so every helper it
/// forks - including this `ip` invocation - is created inside the
/// container's PID namespace, where host PIDs do not exist and a PID
/// argument fails with "RTNETLINK answers: No such process". A namespace
/// name resolves through the filesystem and is PID-namespace independent.
pub fn move_to_netns(ifname: &str, netns: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args(["link", "set", ifname, "netns", netns]),
        "ip link set netns",
    )
}

/// Publish a process's network namespace under /run/netns so that
/// `ip netns exec <name>` can enter it. `ip netns exec` only accepts
/// namespace NAMES, never raw PIDs.
pub fn publish_netns(pid: u32) -> Result<String, ContainerError> {
    std::fs::create_dir_all("/run/netns")
        .map_err(|e| ContainerError::Network(format!("cannot create /run/netns: {}", e)))?;
    let name = format!("rumpus-{}", pid);
    let target = format!("/run/netns/{}", name);
    if !std::path::Path::new(&target).exists() {
        // The bind-mount target must exist as a file first (like
        // `ip netns add` does)
        std::fs::File::create(&target)
            .map_err(|e| ContainerError::Network(format!("cannot create {}: {}", target, e)))?;
        run(
            Command::new("mount").args(["--bind", &format!("/proc/{}/ns/net", pid), &target]),
            "publish netns (bind mount)",
        )?;
    }
    Ok(name)
}

/// Rename an interface that already lives inside a published namespace
/// (the peer is created under a unique host-side name to avoid collisions
/// between concurrent containers, then becomes `eth0` inside).
pub fn rename_in_netns(ifname: &str, new_name: &str, netns: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args([
            "netns", "exec", netns, "ip", "link", "set", ifname, "name", new_name,
        ]),
        "ip link set name (inside netns)",
    )
}

/// Bring a link up, either in the host namespace or inside a published one.
pub fn set_link_up(ifname: &str, netns: Option<&str>) -> Result<(), ContainerError> {
    match netns {
        // The interface is inside the namespace now, so the host cannot see
        // it anymore; the command must run in the namespace's context
        Some(netns) => run(
            Command::new("ip").args(["netns", "exec", netns, "ip", "link", "set", ifname, "up"]),
            "ip link set up (inside netns)",
        ),
        None => run(
            Command::new("ip").args(["link", "set", ifname, "up"]),
            "ip link set up",
        ),
    }
}

pub fn add_ip_address(ifname: &str, addr: &str, netns: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args([
            "netns", "exec", netns, "ip", "addr", "add", addr, "dev", ifname,
        ]),
        "ip addr add (inside netns)",
    )
}

pub fn ensure_bridge(name: &str, ip: &str) -> Result<(), ContainerError> {
    // Check if bridge exists
    let exists = Command::new("ip")
        .args(["link", "show", name])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);

    if !exists {
        // Create bridge
        run(
            Command::new("ip").args(["link", "add", name, "type", "bridge"]),
            "create bridge",
        )?;
        // Set IP
        run(
            Command::new("ip").args(["addr", "add", ip, "dev", name]),
            "set bridge IP",
        )?;
    }

    // Ensure bridge is up
    set_link_up(name, None)
}

pub fn attach_to_bridge(veth_host: &str, bridge: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args(["link", "set", veth_host, "master", bridge]),
        "attach to bridge",
    )
}

pub fn add_route(netns: &str, destination: &str, gateway: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args([
            "netns",
            "exec",
            netns,
            "ip",
            "route",
            "add",
            destination,
            "via",
            gateway,
        ]),
        "ip route add (inside netns)",
    )
}

pub fn setup_container_network(
    config: &NetworkConfig,
    netns: &str,
    container_veth: &str,
) -> Result<(), ContainerError> {
    match config.mode.as_str() {
        "none" => {
            // No networking - just bring up loopback
            setup_loopback(netns)?;
            return Ok(());
        }
        "host" => {
            // Share host network - nothing to do
            return Ok(());
        }
        "bridge" | "" => {
            // Bridge mode. The bridge takes the first address of the
            // container's subnet, so a custom container_ip gets a matching
            // gateway instead of the hardcoded 10.0.0.1 default
            let bridge = config.bridge.as_deref().unwrap_or("br0");
            let container_ip = config.container_ip.as_deref().unwrap_or("10.0.0.2/24");
            let (bridge_ip, gateway, subnet) = subnet_gateway(container_ip).ok_or_else(|| {
                ContainerError::Network(format!(
                    "invalid container_ip {:?} (expected addr/prefix like 10.0.0.2/24)",
                    container_ip
                ))
            })?;

            ensure_bridge(bridge, &bridge_ip)?;

            // Attach host veth end to bridge
            let veth_host = format!("vth{}", netns.trim_start_matches("rumpus-"));
            attach_to_bridge(&veth_host, bridge)?;
            set_link_up(&veth_host, None)?;

            // Setup container network
            setup_loopback(netns)?;
            add_ip_address(container_veth, container_ip, netns)?;
            set_link_up(container_veth, Some(netns))?;
            add_route(netns, "default", &gateway)?;

            // Enable IP forwarding and NAT
            enable_ip_forwarding()?;
            setup_nat(&subnet);

            // Setup port mappings
            for pm in &config.host_port_mappings {
                setup_port_forward(pm, container_ip)?;
            }
        }
        _ => {
            return Err(ContainerError::Network(format!(
                "Unknown network mode: {}",
                config.mode
            )));
        }
    }

    Ok(())
}

/// From "10.0.0.2/24" derive ("10.0.0.1/24", "10.0.0.1", "10.0.0.0/24"):
/// the bridge address, the default gateway and the NAT subnet of the
/// container's network.
fn subnet_gateway(container_ip: &str) -> Option<(String, String, String)> {
    let (addr, prefix) = container_ip.split_once('/')?;
    if prefix != "24" {
        return None; // only /24 subnets are derived here
    }
    let octets: Vec<&str> = addr.split('.').collect();
    if octets.len() != 4
        || octets
            .iter()
            .any(|o| o.is_empty() || o.parse::<u8>().is_err())
    {
        return None;
    }
    let net = format!("{}.{}.{}", octets[0], octets[1], octets[2]);
    Some((
        format!("{}.1/24", net),
        format!("{}.1", net),
        format!("{}.0/24", net),
    ))
}

fn setup_loopback(netns: &str) -> Result<(), ContainerError> {
    run(
        Command::new("ip").args(["netns", "exec", netns, "ip", "link", "set", "lo", "up"]),
        "setup loopback",
    )
}

fn enable_ip_forwarding() -> Result<(), ContainerError> {
    std::fs::write("/proc/sys/net/ipv4/ip_forward", "1").ok(); // Best effort
    Ok(())
}

fn setup_nat(subnet: &str) {
    // Masquerade traffic from the container subnet. Best effort: NAT is an
    // optimization for outbound access, the container network itself works
    // without it
    let _ = Command::new("iptables")
        .args([
            "-t",
            "nat",
            "-A",
            "POSTROUTING",
            "-s",
            subnet,
            "-j",
            "MASQUERADE",
        ])
        .output();
}

fn setup_port_forward(pm: &PortMapping, container_ip: &str) -> Result<(), ContainerError> {
    if pm.protocol != "tcp" && pm.protocol != "udp" {
        return Err(ContainerError::Network(format!(
            "invalid protocol {:?} (expected tcp or udp)",
            pm.protocol
        )));
    }
    let container_addr = container_ip.split('/').next().unwrap_or(container_ip);
    let mut args: Vec<String> = vec![
        "-t".into(),
        "nat".into(),
        "-A".into(),
        "PREROUTING".into(),
        "-p".into(),
        pm.protocol.clone(),
        "--dport".into(),
        pm.host_port.to_string(),
        "-j".into(),
        "DNAT".into(),
        "--to-destination".into(),
        format!("{}:{}", container_addr, pm.container_port),
    ];
    if let Some(ref host_ip) = pm.host_ip {
        args.push("-d".into());
        args.push(host_ip.clone());
    }

    let output = Command::new("iptables")
        .args(&args)
        .output()
        .map_err(|e| ContainerError::Network(format!("failed to run iptables: {}", e)))?;
    if !output.status.success() {
        return Err(ContainerError::Network(format!(
            "port forward failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok(())
}

/// Wire up networking for a container that has its own network namespace.
/// Called after the container process exists (its netns must be publishable)
/// and before it needs the network.
pub fn setup_networking(
    config: &ContainerConfig,
    container_pid: u32,
) -> Result<(), ContainerError> {
    // Check if network namespace is used
    let has_net_ns = config.namespaces.iter().any(|n| n.r#type == "network");

    if !has_net_ns {
        // Host network mode
        return Ok(());
    }

    // Default network config
    let net_config = NetworkConfig {
        mode: "bridge".into(),
        bridge: Some("br0".into()),
        container_ip: None,
        host_port_mappings: Vec::new(),
    };

    setup_networking_with(&net_config, container_pid)
}

/// The same flow with an explicit network configuration.
pub fn setup_networking_with(
    net_config: &NetworkConfig,
    container_pid: u32,
) -> Result<(), ContainerError> {
    // Publish the namespace so `ip netns exec` can enter it
    let netns = publish_netns(container_pid)?;

    // Create veth pair. The peer gets a unique name for the short time it
    // lives in the host namespace; concurrent containers cannot collide
    let veth_host = format!("vth{}", container_pid);
    let peer = format!("eth0{}", container_pid);
    create_veth_pair(&veth_host, &peer)?;

    // Move container end to namespace, then give it its final name inside
    if let Err(e) = (|| -> Result<(), ContainerError> {
        move_to_netns(&peer, &netns)?;
        rename_in_netns(&peer, "eth0", &netns)?;
        setup_container_network(net_config, &netns, "eth0")
    })() {
        // Do not leave a dangling host-side veth behind
        let _ = Command::new("ip")
            .args(["link", "del", &veth_host])
            .output();
        return Err(e);
    }

    Ok(())
}

/// Copy the host's resolver configuration into the container rootfs.
/// Prefers the systemd-resolved upstream list over the stub file: a
/// verbatim copy of /etc/resolv.conf would give the container 127.0.0.53,
/// which answers on the host's loopback but not inside our own netns.
pub fn setup_dns(container_rootfs: &str) -> Result<(), ContainerError> {
    let host_resolv = if std::path::Path::new("/run/systemd/resolve/resolv.conf").exists() {
        "/run/systemd/resolve/resolv.conf"
    } else {
        "/etc/resolv.conf"
    };
    let container_resolv = format!("{}/etc/resolv.conf", container_rootfs);

    // Create /etc if needed
    std::fs::create_dir_all(format!("{}/etc", container_rootfs))?;

    // Copy resolv.conf
    std::fs::copy(host_resolv, &container_resolv)
        .map_err(|e| ContainerError::Network(format!("Failed to copy resolv.conf: {}", e)))?;

    Ok(())
}
