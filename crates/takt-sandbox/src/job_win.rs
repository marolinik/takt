use anyhow::{Result, bail};
use std::mem::{size_of, zeroed};
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_JOB_MEMORY,
    JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectExtendedLimitInformation, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Threading::{OpenProcess, PROCESS_SET_QUOTA, PROCESS_TERMINATE};

/// Native Win32 Job Object guard:
/// Binds every oracle subprocess tree with `KILL_ON_JOB_CLOSE` and a hard memory limit,
/// and supports explicit `terminate()` so timed-out processes and all descendants die
/// immediately before `takt` exits.
pub struct WinJobGuard {
    job: HANDLE,
}

unsafe impl Send for WinJobGuard {}
unsafe impl Sync for WinJobGuard {}

impl WinJobGuard {
    pub fn attach(pid: u32, max_memory_mb: usize) -> Result<Self> {
        unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if job.is_null() {
                bail!("CreateJobObjectW failed");
            }

            let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = zeroed();
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            if max_memory_mb > 0 {
                info.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
                info.JobMemoryLimit = max_memory_mb.saturating_mul(1024 * 1024);
            }

            let ok = SetInformationJobObject(
                job,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const _,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            );
            if ok == 0 {
                CloseHandle(job);
                bail!("SetInformationJobObject failed");
            }

            let proc_handle = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, pid);
            if proc_handle.is_null() {
                CloseHandle(job);
                bail!("OpenProcess failed for pid {}", pid);
            }

            let assigned = AssignProcessToJobObject(job, proc_handle);
            CloseHandle(proc_handle);
            if assigned == 0 {
                CloseHandle(job);
                bail!("AssignProcessToJobObject failed for pid {}", pid);
            }

            Ok(Self { job })
        }
    }

    pub fn terminate(&self) {
        unsafe {
            if !self.job.is_null() {
                let _ = TerminateJobObject(self.job, 1);
            }
        }
    }
}

impl Drop for WinJobGuard {
    fn drop(&mut self) {
        unsafe {
            if !self.job.is_null() {
                let _ = TerminateJobObject(self.job, 1);
                CloseHandle(self.job);
            }
        }
    }
}
