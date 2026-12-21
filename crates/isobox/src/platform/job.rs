use std::ffi::c_void;
use std::mem::size_of;
use std::os::windows::io::RawHandle;

use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA, HANDLE, WIN32_ERROR};
use windows::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_CPU_RATE_CONTROL,
    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE, JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP, JOB_OBJECT_LIMIT,
    JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOB_OBJECT_UILIMIT, JOB_OBJECT_UILIMIT_HANDLES,
    JOB_OBJECT_UILIMIT_NONE, JOB_OBJECT_UILIMIT_READCLIPBOARD, JOB_OBJECT_UILIMIT_WRITECLIPBOARD,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_BASIC_UI_RESTRICTIONS, JOBOBJECT_CPU_RATE_CONTROL_INFORMATION,
    JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JOBOBJECTINFOCLASS, JobObjectBasicAccountingInformation, JobObjectBasicProcessIdList,
    JobObjectBasicUIRestrictions, JobObjectCpuRateControlInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
    TerminateJobObject,
};
use windows::core::PCWSTR;

use super::PlatformError;
use crate::policy::{Policy, UiRestrictions};

/// Job limits applied to a sandbox session's process tree.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobLimits {
    pub memory_bytes: Option<u64>,
    pub cpu_rate_percent: Option<u8>,
    pub max_processes: Option<u32>,
    pub kill_on_close: bool,
    pub ui: UiRestrictions,
}

impl JobLimits {
    pub fn from_policy(policy: &Policy) -> Self {
        JobLimits {
            memory_bytes: policy.limits.memory_bytes,
            cpu_rate_percent: policy.limits.cpu_rate_percent,
            max_processes: policy.limits.max_processes,
            kill_on_close: true,
            ui: policy.ui_restrictions.clone(),
        }
    }
}

/// Owned Job Object handle. Dropping it closes the handle; with
/// `kill_on_close` set, that terminates every process in the job.
pub struct Job {
    handle: HANDLE,
}

// The kernel job handle is thread-safe.
unsafe impl Send for Job {}
unsafe impl Sync for Job {}

impl Job {
    pub fn new() -> Result<Self, PlatformError> {
        let handle = unsafe { CreateJobObjectW(None, PCWSTR::null())? };
        Ok(Job { handle })
    }

    /// Apply limits/UI restrictions. CPU rate control requires the job to
    /// have no running processes yet, so call this before assigning.
    pub fn apply_limits(&self, limits: &JobLimits) -> Result<(), PlatformError> {
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        let mut flags = 0;
        if limits.kill_on_close {
            flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0;
        }
        if let Some(mem) = limits.memory_bytes {
            flags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY.0;
            info.ProcessMemoryLimit = mem as usize;
        }
        if let Some(max) = limits.max_processes {
            flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS.0;
            info.BasicLimitInformation.ActiveProcessLimit = max;
        }
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT(flags);
        self.set_info(JobObjectExtendedLimitInformation, &info)?;

        if let Some(pct) = limits.cpu_rate_percent {
            let cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION {
                ControlFlags: JOB_OBJECT_CPU_RATE_CONTROL(
                    JOB_OBJECT_CPU_RATE_CONTROL_ENABLE.0 | JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP.0,
                ),
                Anonymous: JOBOBJECT_CPU_RATE_CONTROL_INFORMATION_0 {
                    CpuRate: u32::from(pct) * 100,
                },
            };
            self.set_info(JobObjectCpuRateControlInformation, &cpu)?;
        }

        let mut ui_flags = JOB_OBJECT_UILIMIT_NONE.0;
        if limits.ui.block_clipboard_read {
            ui_flags |= JOB_OBJECT_UILIMIT_READCLIPBOARD.0;
        }
        if limits.ui.block_clipboard_write {
            ui_flags |= JOB_OBJECT_UILIMIT_WRITECLIPBOARD.0;
        }
        if limits.ui.block_handles {
            ui_flags |= JOB_OBJECT_UILIMIT_HANDLES.0;
        }
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: JOB_OBJECT_UILIMIT(ui_flags),
        };
        self.set_info(JobObjectBasicUIRestrictions, &ui)?;
        Ok(())
    }

    pub fn limits(&self) -> Result<JobLimits, PlatformError> {
        let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        self.query_info(JobObjectExtendedLimitInformation, &mut ext)?;
        let flags = ext.BasicLimitInformation.LimitFlags.0;
        let memory_bytes = if flags & JOB_OBJECT_LIMIT_PROCESS_MEMORY.0 != 0 {
            Some(ext.ProcessMemoryLimit as u64)
        } else {
            None
        };
        let max_processes = if flags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS.0 != 0 {
            Some(ext.BasicLimitInformation.ActiveProcessLimit)
        } else {
            None
        };
        let kill_on_close = flags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE.0 != 0;

        let mut cpu = JOBOBJECT_CPU_RATE_CONTROL_INFORMATION::default();
        self.query_info(JobObjectCpuRateControlInformation, &mut cpu)?;
        let cpu_rate_percent = if cpu.ControlFlags.0 & JOB_OBJECT_CPU_RATE_CONTROL_ENABLE.0 != 0 {
            let rate = unsafe { cpu.Anonymous.CpuRate };
            Some((rate / 100) as u8)
        } else {
            None
        };

        let mut ui = JOBOBJECT_BASIC_UI_RESTRICTIONS::default();
        self.query_info(JobObjectBasicUIRestrictions, &mut ui)?;
        let ui_flags = ui.UIRestrictionsClass.0;

        Ok(JobLimits {
            memory_bytes,
            cpu_rate_percent,
            max_processes,
            kill_on_close,
            ui: UiRestrictions {
                block_clipboard_read: ui_flags & JOB_OBJECT_UILIMIT_READCLIPBOARD.0 != 0,
                block_clipboard_write: ui_flags & JOB_OBJECT_UILIMIT_WRITECLIPBOARD.0 != 0,
                block_handles: ui_flags & JOB_OBJECT_UILIMIT_HANDLES.0 != 0,
            },
        })
    }

    pub fn assign_process(&self, process: RawHandle) -> Result<(), PlatformError> {
        unsafe { AssignProcessToJobObject(self.handle, HANDLE(process as _))? };
        Ok(())
    }

    pub fn active_processes(&self) -> Result<u32, PlatformError> {
        let mut info = JOBOBJECT_BASIC_ACCOUNTING_INFORMATION::default();
        self.query_info(JobObjectBasicAccountingInformation, &mut info)?;
        Ok(info.ActiveProcesses)
    }

    /// Current process IDs assigned to this job.
    pub fn process_ids(&self) -> Result<Vec<u32>, PlatformError> {
        let mut capacity = 64usize;
        loop {
            // Header is two u32 (8 bytes = one usize on x64) followed by IDs.
            let mut words = vec![0usize; capacity + 1];
            let byte_len = (words.len() * size_of::<usize>()) as u32;
            let result = unsafe {
                QueryInformationJobObject(
                    Some(self.handle),
                    JobObjectBasicProcessIdList,
                    words.as_mut_ptr() as *mut c_void,
                    byte_len,
                    None,
                )
            };
            match result {
                Ok(()) => {
                    let header = words.as_ptr() as *const JOBOBJECT_BASIC_PROCESS_ID_LIST;
                    let count = unsafe { (*header).NumberOfProcessIdsInList as usize };
                    let list_ptr =
                        unsafe { std::ptr::addr_of!((*header).ProcessIdList) as *const usize };
                    let count = count.min(capacity);
                    let ids = unsafe { std::slice::from_raw_parts(list_ptr, count) }
                        .iter()
                        .map(|&v| v as u32)
                        .collect();
                    return Ok(ids);
                }
                Err(e)
                    if WIN32_ERROR::from_error(&e) == Some(ERROR_MORE_DATA) && capacity < 4096 =>
                {
                    capacity *= 2;
                }
                Err(e) => return Err(e.into()),
            }
        }
    }

    pub fn terminate(&self) -> Result<(), PlatformError> {
        unsafe { TerminateJobObject(self.handle, 1)? };
        Ok(())
    }

    fn set_info<T>(&self, class: JOBOBJECTINFOCLASS, info: &T) -> Result<(), PlatformError> {
        unsafe {
            SetInformationJobObject(
                self.handle,
                class,
                info as *const T as *const c_void,
                size_of::<T>() as u32,
            )?;
        }
        Ok(())
    }

    fn query_info<T>(&self, class: JOBOBJECTINFOCLASS, info: &mut T) -> Result<(), PlatformError> {
        unsafe {
            QueryInformationJobObject(
                Some(self.handle),
                class,
                info as *mut T as *mut c_void,
                size_of::<T>() as u32,
                None,
            )?;
        }
        Ok(())
    }
}

impl Drop for Job {
    fn drop(&mut self) {
        unsafe {
            let _ = CloseHandle(self.handle);
        }
    }
}
