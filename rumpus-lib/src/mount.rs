use crate::config::{Mount, RootConfig};
use crate::error::ContainerError;
use nix::mount::MsFlags;
use std::ffi::CString;
use std::path::Path;

#[derive(Debug)]
pub struct MountSpec {
    pub destination: String,
    pub fs_type: String,
    pub source: Option<String>,
    pub options: MsFlags,
    pub data: Option<String>,
}

impl TryFrom<&Mount> for MountSpec {
    type Error = ContainerError;

    fn try_from(m: &Mount) -> Result<Self, Self::Error> {
        let mut flags = MsFlags::empty();
        let mut data_parts = Vec::new();

        if let Some(opts) = &m.options {
            for opt in opts {
                match opt.as_str() {
                    "ro" => flags |= MsFlags::MS_RDONLY,
                    "rw" => {} // read-write is the default: no flag exists
                    "nosuid" => flags |= MsFlags::MS_NOSUID,
                    "noexec" => flags |= MsFlags::MS_NOEXEC,
                    "nodev" => flags |= MsFlags::MS_NODEV,
                    "relatime" => flags |= MsFlags::MS_RELATIME,
                    "bind" => flags |= MsFlags::MS_BIND,
                    "rbind" => flags |= MsFlags::MS_BIND | MsFlags::MS_REC,
                    "private" => flags |= MsFlags::MS_PRIVATE,
                    "slave" => flags |= MsFlags::MS_SLAVE,
                    "shared" => flags |= MsFlags::MS_SHARED,
                    "remount" => flags |= MsFlags::MS_REMOUNT,
                    _ => data_parts.push(opt.clone()),
                }
            }
        }

        let data = if data_parts.is_empty() {
            None
        } else {
            Some(data_parts.join(","))
        };

        Ok(Self {
            destination: m.destination.clone(),
            fs_type: m.r#type.clone(),
            source: m.source.clone(),
            options: flags,
            data,
        })
    }
}

pub fn do_pivot_root(new_root: &str, old_root: &str) -> Result<(), ContainerError> {
    // Ensure new_root is a mount point (bind mount it onto itself)
    let new_root_c = CString::new(new_root).map_err(|e| ContainerError::Mount(e.to_string()))?;

    unsafe {
        if libc::mount(
            new_root_c.as_ptr(),
            new_root_c.as_ptr(),
            std::ptr::null(),
            libc::MS_BIND | libc::MS_REC,
            std::ptr::null(),
        ) != 0
        {
            return Err(ContainerError::Mount(format!(
                "Failed to bind mount new root: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    // Create the old-root directory inside new_root
    let old_path = Path::new(new_root).join(old_root);
    std::fs::create_dir_all(&old_path)
        .map_err(|e| ContainerError::Mount(format!("Failed to create old_root dir: {}", e)))?;

    // Work from inside new_root with relative paths: paths passed to
    // pivot_root are resolved before the switch and do not survive it
    nix::unistd::chdir(new_root)
        .map_err(|e| ContainerError::Mount(format!("chdir failed: {}", e)))?;
    let dot_c = CString::new(".").map_err(|e| ContainerError::Mount(e.to_string()))?;
    let old_root_c = CString::new(old_root).map_err(|e| ContainerError::Mount(e.to_string()))?;

    // pivot_root (libc has no pivot_root wrapper, so call the syscall)
    unsafe {
        if libc::syscall(libc::SYS_pivot_root, dot_c.as_ptr(), old_root_c.as_ptr()) != 0 {
            return Err(ContainerError::Mount(format!(
                "pivot_root failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    // Change to the new root
    nix::unistd::chdir("/").map_err(|e| ContainerError::Mount(format!("chdir failed: {}", e)))?;

    // The old root stays mounted at /<old_root> for now. Callers must mount
    // proc and sys BEFORE detaching it: in a user namespace, procfs and
    // sysfs carry the SB_I_USERNS_VISIBLE flag and the kernel refuses a
    // fresh mount ("Mount too revealing") when no instance of the
    // filesystem is visible in the mount namespace. The old root's procfs
    // is exactly the visible instance that legitimizes our new one. See
    // setup_container_filesystem for the full sequence.
    Ok(())
}

pub fn do_bind_mount(source: &str, target: &str, recursive: bool) -> Result<(), ContainerError> {
    let src_c = CString::new(source).map_err(|e| ContainerError::Mount(e.to_string()))?;
    let tgt_c = CString::new(target).map_err(|e| ContainerError::Mount(e.to_string()))?;

    let flags = if recursive {
        libc::MS_BIND | libc::MS_REC
    } else {
        libc::MS_BIND
    };

    unsafe {
        if libc::mount(
            src_c.as_ptr(),
            tgt_c.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        ) != 0
        {
            return Err(ContainerError::Mount(format!(
                "bind mount {} -> {} failed: {}",
                source,
                target,
                std::io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}

pub fn mount_procfs() -> Result<(), ContainerError> {
    ensure_dir("/proc")?;
    mount_some("proc", "/proc", "proc", MsFlags::empty(), None)
}

pub fn mount_sysfs() -> Result<(), ContainerError> {
    ensure_dir("/sys")?;
    mount_some(
        "sysfs",
        "/sys",
        "sysfs",
        MsFlags::MS_RDONLY | MsFlags::MS_NOSUID | MsFlags::MS_NODEV | MsFlags::MS_NOEXEC,
        None,
    )
}

pub fn mount_devtmpfs() -> Result<(), ContainerError> {
    ensure_dir("/dev")?;
    mount_some(
        "devtmpfs",
        "/dev",
        "devtmpfs",
        MsFlags::MS_NOSUID,
        Some("size=65536k,mode=755"),
    )
}

pub fn mount_tmpfs(path: &str) -> Result<(), ContainerError> {
    ensure_dir(path)?;
    mount_some("tmpfs", path, "tmpfs", MsFlags::MS_NOSUID, None)
}

pub fn mount_devpts() -> Result<(), ContainerError> {
    ensure_dir("/dev/pts")?;
    mount_some(
        "devpts",
        "/dev/pts",
        "devpts",
        MsFlags::MS_NOSUID | MsFlags::MS_NOEXEC,
        Some("newinstance,ptmxmode=0666,mode=0620"),
    )
}

pub fn mount_shm() -> Result<(), ContainerError> {
    ensure_dir("/dev/shm")?;
    mount_tmpfs("/dev/shm")
}

fn ensure_dir(path: &str) -> Result<(), ContainerError> {
    std::fs::create_dir_all(path)
        .map_err(|e| ContainerError::Mount(format!("Failed to create dir {}: {}", path, e)))
}

fn mount_some(
    source: &str,
    target: &str,
    fstype: &str,
    flags: MsFlags,
    data: Option<&str>,
) -> Result<(), ContainerError> {
    let src_c = CString::new(source).map_err(|e| ContainerError::Mount(e.to_string()))?;
    let tgt_c = CString::new(target).map_err(|e| ContainerError::Mount(e.to_string()))?;
    let fs_c = CString::new(fstype).map_err(|e| ContainerError::Mount(e.to_string()))?;

    let data_c = data.map(|d| CString::new(d).unwrap());

    unsafe {
        let ret = libc::mount(
            src_c.as_ptr(),
            tgt_c.as_ptr(),
            fs_c.as_ptr(),
            flags.bits(),
            data_c
                .as_ref()
                .map_or(std::ptr::null(), |c| c.as_ptr() as *const libc::c_void),
        );
        if ret != 0 {
            return Err(ContainerError::Mount(format!(
                "mount {} on {} failed: {}",
                source,
                target,
                std::io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}

pub fn make_private_recursive() -> Result<(), ContainerError> {
    let root_c = CString::new("/").unwrap();

    unsafe {
        if libc::mount(
            std::ptr::null(),
            root_c.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        ) != 0
        {
            return Err(ContainerError::Mount(format!(
                "Failed to make mounts private: {}",
                std::io::Error::last_os_error()
            )));
        }
    }

    Ok(())
}

pub struct MountGuard {
    mounts: Vec<String>,
}

impl MountGuard {
    pub fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    pub fn track(&mut self, mount_point: &str) {
        self.mounts.push(mount_point.to_string());
    }
}

impl Drop for MountGuard {
    fn drop(&mut self) {
        for mp in self.mounts.drain(..).rev() {
            unsafe {
                let c = CString::new(&mp[..]).unwrap_or_default();
                libc::umount2(c.as_ptr(), libc::MNT_DETACH);
            }
        }
    }
}

pub fn setup_container_filesystem(config: &RootConfig) -> Result<MountGuard, ContainerError> {
    let mut guard = MountGuard::new();

    // Make mounts private first
    make_private_recursive()?;

    // Bind mount rootfs if needed
    let root = &config.path;
    do_bind_mount(root, root, true)?;

    // pivot_root. The old root remains mounted at /.old_root.
    do_pivot_root(root, ".old_root")?;

    // Honor root.readonly: the rootfs was bind-mounted onto itself before
    // the pivot, so a single bind remount flips the whole tree to
    // read-only.
    if config.readonly == Some(true) {
        let root_c = CString::new("/").unwrap();
        unsafe {
            if libc::mount(
                std::ptr::null(),
                root_c.as_ptr(),
                std::ptr::null(),
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY,
                std::ptr::null(),
            ) != 0
            {
                return Err(ContainerError::Mount(format!(
                    "remounting rootfs read-only failed: {}",
                    std::io::Error::last_os_error()
                )));
            }
        }
    }

    // Mount proc and sys FIRST, while the old root is still attached. In a
    // user namespace the kernel rejects a procfs or sysfs mount with EPERM
    // ("VFS: Mount too revealing" in dmesg) unless an instance of that
    // filesystem is already visible in this mount namespace - and after
    // detaching the old root, none would be. Mounting them while the old
    // root's instances are still visible satisfies the check; the fresh
    // instances then show only the container's PID namespace and devices.
    // sysfs additionally requires a network namespace owned by our user
    // namespace; without one the mount fails and is skipped.
    mount_procfs()?;
    guard.track("/proc");
    if mount_sysfs().is_ok() {
        guard.track("/sys");
    }

    // Now detach the old root, its pseudo-filesystem mounts along with it
    let old_c = CString::new(".old_root").unwrap();
    unsafe {
        if libc::umount2(old_c.as_ptr(), libc::MNT_DETACH) != 0 {
            return Err(ContainerError::Mount(format!(
                "unmounting old root failed: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    let _ = std::fs::remove_dir(".old_root");

    // Remaining pseudo-filesystems carry no visibility constraint, but
    // devtmpfs can only be mounted in the initial user namespace. Inside a
    // user namespace that call fails with EPERM and /dev falls back to
    // whatever the rootfs ships - so the failure is not fatal.
    if mount_devtmpfs().is_ok() {
        guard.track("/dev");
    }
    if mount_devpts().is_ok() {
        guard.track("/dev/pts");
    }
    if mount_shm().is_ok() {
        guard.track("/dev/shm");
    }
    if mount_tmpfs("/tmp").is_ok() {
        guard.track("/tmp");
    }

    // Make /proc and /sys read-only after mounting. The sysfs remount is
    // best effort: if sysfs was skipped above, there is no mount to
    // reflag and the remount fails harmlessly with EINVAL.
    remount_ro("/proc")?;
    remount_ro("/sys").ok();

    Ok(guard)
}

fn remount_ro(path: &str) -> Result<(), ContainerError> {
    let path_c = CString::new(path).unwrap();
    unsafe {
        if libc::mount(
            std::ptr::null(),
            path_c.as_ptr(),
            std::ptr::null(),
            libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV | libc::MS_NOEXEC,
            std::ptr::null(),
        ) != 0
        {
            return Err(ContainerError::Mount(format!(
                "remount {} read-only failed: {}",
                path,
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}
