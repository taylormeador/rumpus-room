use crate::config::ResourcesConfig;
use crate::error::ContainerError;
use std::fs::{File, create_dir_all};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

const CGROUP_ROOT: &str = "/sys/fs/cgroup";

pub struct CgroupManager {
    pub path: String,
}

impl CgroupManager {
    pub fn new(cgroups_path: Option<&str>) -> Result<Self, ContainerError> {
        let path = if let Some(p) = cgroups_path {
            if p.starts_with('/') {
                p.to_string()
            } else {
                format!("{}/{}", CGROUP_ROOT, p)
            }
        } else {
            // Generate a unique path
            let id = format!("{}", std::process::id());
            format!("{}/rumpus/{}", CGROUP_ROOT, id)
        };

        Ok(Self { path })
    }

    pub fn create(&self) -> Result<(), ContainerError> {
        // Parent cgroups (e.g. /sys/fs/cgroup/rumpus) usually do not exist
        // yet and an already existing cgroup is not an error for us
        create_dir_all(&self.path)
            .map_err(|e| ContainerError::Cgroup(format!("Failed to create cgroup: {}", e)))?;
        Ok(())
    }

    pub fn remove(&self) -> Result<(), ContainerError> {
        std::fs::remove_dir(&self.path)
            .map_err(|e| ContainerError::Cgroup(format!("Failed to remove cgroup: {}", e)))?;
        Ok(())
    }

    pub fn add_process(&self, pid: u32) -> Result<(), ContainerError> {
        let procs_path = format!("{}/cgroup.procs", self.path);
        let mut file = File::create(&procs_path)
            .map_err(|e| ContainerError::Cgroup(format!("Failed to open cgroup.procs: {}", e)))?;

        // The whole PID must go out in a single write(2): the kernel parses
        // and acts on every write() to cgroup.procs separately, so a second
        // write carrying just the trailing newline fails with EINVAL
        file.write_all(format!("{}\n", pid).as_bytes())
            .map_err(|e| {
                ContainerError::Cgroup(format!("Failed to write PID to cgroup.procs: {}", e))
            })?;

        Ok(())
    }

    pub fn configure_resources(&self, resources: &ResourcesConfig) -> Result<(), ContainerError> {
        if let Some(ref cpu) = resources.cpu {
            self.configure_cpu(cpu)?;
        }

        if let Some(ref memory) = resources.memory {
            self.configure_memory(memory)?;
        }

        if let Some(ref pids) = resources.pids {
            self.configure_pids(pids)?;
        }

        Ok(())
    }
}

impl CgroupManager {
    fn configure_cpu(&self, cpu: &crate::config::CpuResources) -> Result<(), ContainerError> {
        // Enable cpu controller
        self.enable_controller("cpu")?;

        if let Some(weight) = cpu.weight {
            self.write_file("cpu.weight", format!("{}\n", weight))?;
        }

        if let Some(quota) = cpu.quota {
            let period = cpu.period.unwrap_or(100000);
            // -1 means "no limit"
            let quota = if quota < 0 {
                "max".to_string()
            } else {
                quota.to_string()
            };
            self.write_file("cpu.max", format!("{} {}\n", quota, period))?;
        }

        Ok(())
    }

    fn configure_memory(
        &self,
        memory: &crate::config::MemoryResources,
    ) -> Result<(), ContainerError> {
        self.enable_controller("memory")?;

        if let Some(limit) = memory.limit {
            self.write_file("memory.max", format!("{}\n", limit))?;
        }

        if let Some(swap) = memory.swap {
            if swap == -1 {
                self.write_file("memory.swap.max", "max\n".into())?;
            } else {
                // 0 disables swap, forcing OOM kills over swapping
                self.write_file("memory.swap.max", format!("{}\n", swap))?;
            }
        }

        Ok(())
    }

    fn configure_pids(&self, pids: &crate::config::PidsResources) -> Result<(), ContainerError> {
        self.enable_controller("pids")?;

        if let Some(limit) = pids.limit {
            if limit < 0 {
                self.write_file("pids.max", "max\n".into())?;
            } else {
                self.write_file("pids.max", format!("{}\n", limit))?;
            }
        }

        Ok(())
    }

    // Writing '+name' to a cgroup's cgroup.subtree_control enables the
    // controller for its children, not for itself, so every ancestor down to
    // the parent of our cgroup must grant the controller before its control
    // files appear inside it
    fn enable_controller(&self, controller: &str) -> Result<(), ContainerError> {
        let relative = match Path::new(&self.path).strip_prefix(CGROUP_ROOT) {
            Ok(rel) => rel,
            // An absolute path outside /sys/fs/cgroup is managed externally
            Err(_) => return Ok(()),
        };

        let mut parent = PathBuf::from(CGROUP_ROOT);
        for component in relative.components() {
            let subtree_control = parent.join("cgroup.subtree_control");

            // Read the controllers currently enabled for children
            let mut content = String::new();
            if File::open(&subtree_control)
                .and_then(|mut f| f.read_to_string(&mut content))
                .is_ok()
            {
                let current: Vec<&str> = content.trim().split_whitespace().collect();
                if current.contains(&controller) {
                    parent = parent.join(component);
                    continue;
                }
            }

            // Add controller (a single write(2), see add_process)
            let mut file = File::create(&subtree_control).map_err(|e| {
                ContainerError::Cgroup(format!(
                    "Failed to open {}: {}",
                    subtree_control.display(),
                    e
                ))
            })?;
            file.write_all(format!("+{}\n", controller).as_bytes())
                .map_err(|e| {
                    ContainerError::Cgroup(format!(
                        "Failed to enable controller {}: {}",
                        controller, e
                    ))
                })?;
            parent = parent.join(component);
        }

        Ok(())
    }

    fn write_file(&self, name: &str, content: String) -> Result<(), ContainerError> {
        let path = format!("{}/{}", self.path, name);
        let mut file = File::create(&path)
            .map_err(|e| ContainerError::Cgroup(format!("Failed to create {}: {}", path, e)))?;

        file.write_all(content.as_bytes())
            .map_err(|e| ContainerError::Cgroup(format!("Failed to write {}: {}", path, e)))?;

        Ok(())
    }

    pub fn read_memory_current(&self) -> Result<u64, ContainerError> {
        let mut content = String::new();
        File::open(format!("{}/memory.current", self.path))
            .map_err(|e| ContainerError::Cgroup(format!("Failed to read memory.current: {}", e)))?
            .read_to_string(&mut content)
            .map_err(|e| ContainerError::Cgroup(format!("Failed to read memory.current: {}", e)))?;

        content
            .trim()
            .parse()
            .map_err(|e| ContainerError::Cgroup(format!("Failed to parse memory.current: {}", e)))
    }

    pub fn read_pids_current(&self) -> Result<u64, ContainerError> {
        let mut content = String::new();
        File::open(format!("{}/pids.current", self.path))
            .map_err(|e| ContainerError::Cgroup(format!("Failed to read pids.current: {}", e)))?
            .read_to_string(&mut content)
            .map_err(|e| ContainerError::Cgroup(format!("Failed to read pids.current: {}", e)))?;

        content
            .trim()
            .parse()
            .map_err(|e| ContainerError::Cgroup(format!("Failed to parse pids.current: {}", e)))
    }
}

impl Drop for CgroupManager {
    fn drop(&mut self) {
        let _ = self.remove();
    }
}
