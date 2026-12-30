use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessRefreshKind, ProcessesToUpdate, System};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareSnapshot {
    pub cpu_usage_pct: f32,
    pub process_ram_mb: f32,
    pub total_ram_gb: f32,
    pub throttled: bool,
    pub recommended_parallel_races: usize,
}

pub struct ThermalGovernor {
    sys: System,
    cpu_ceiling: f32,
    max_races: usize,
    initialized: bool,
}

impl ThermalGovernor {
    pub fn new(cpu_ceiling: f32, max_races: usize) -> Self {
        let mut sys = System::new();
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        Self {
            sys,
            cpu_ceiling,
            max_races: max_races.max(1),
            initialized: false,
        }
    }

    pub fn sample(&mut self) -> HardwareSnapshot {
        if !self.initialized {
            std::thread::sleep(sysinfo::MINIMUM_CPU_UPDATE_INTERVAL);
            self.initialized = true;
        }
        self.sys.refresh_cpu_usage();
        self.sys.refresh_memory();
        let pid = Pid::from_u32(std::process::id());
        self.sys.refresh_processes_specifics(
            ProcessesToUpdate::Some(&[pid]),
            true,
            ProcessRefreshKind::nothing().with_memory(),
        );

        let cpu_usage_pct = self.sys.global_cpu_usage();
        let process_ram_mb = self
            .sys
            .process(pid)
            .map(|p| p.memory() as f32 / (1024.0 * 1024.0))
            .unwrap_or(0.0);
        let total_ram_gb = self.sys.total_memory() as f32 / (1024.0 * 1024.0 * 1024.0);

        let throttled = cpu_usage_pct >= self.cpu_ceiling;
        let recommended_parallel_races = if throttled {
            1
        } else if cpu_usage_pct >= self.cpu_ceiling * 0.75 {
            self.max_races.min(2)
        } else {
            self.max_races
        };

        HardwareSnapshot {
            cpu_usage_pct,
            process_ram_mb,
            total_ram_gb,
            throttled,
            recommended_parallel_races,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn thermal_governor_reports_footprint() {
        let mut gov = ThermalGovernor::new(85.0, 3);
        let snap = gov.sample();
        assert!(snap.total_ram_gb > 0.0);
        assert!(snap.recommended_parallel_races >= 1 && snap.recommended_parallel_races <= 3);
    }
}
