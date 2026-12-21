use isobox::platform::job::{Job, JobLimits};
use isobox::{Policy, ResourceLimits, UiRestrictions};
use std::os::windows::io::AsRawHandle;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

fn kill_on_close() -> JobLimits {
    JobLimits {
        kill_on_close: true,
        ..JobLimits::from_policy(&Policy::default())
    }
}

fn spawn_sleeper() -> Child {
    Command::new("cmd.exe")
        .args(["/C", "ping -n 30 127.0.0.1 >nul"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_exit(child: &mut Child, timeout: Duration) {
    let deadline = Instant::now() + timeout;
    loop {
        if child.try_wait().unwrap().is_some() {
            return;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("child process did not exit within {timeout:?}");
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn from_policy_maps_fields_and_enables_kill_on_close() {
    let policy = Policy {
        limits: ResourceLimits {
            memory_bytes: Some(123),
            cpu_rate_percent: Some(40),
            max_processes: Some(5),
        },
        ui_restrictions: UiRestrictions {
            block_clipboard_read: false,
            block_clipboard_write: true,
            block_handles: false,
        },
        ..Policy::default()
    };
    let limits = JobLimits::from_policy(&policy);
    assert_eq!(limits.memory_bytes, Some(123));
    assert_eq!(limits.cpu_rate_percent, Some(40));
    assert_eq!(limits.max_processes, Some(5));
    assert!(limits.kill_on_close);
    assert_eq!(limits.ui, policy.ui_restrictions);

    let defaults = JobLimits::from_policy(&Policy::default());
    assert!(defaults.kill_on_close);
    assert_eq!(defaults.memory_bytes, None);
    assert_eq!(defaults.cpu_rate_percent, None);
    assert_eq!(defaults.max_processes, None);
    assert!(defaults.ui.block_clipboard_read);
}

#[test]
fn fresh_job_has_no_limits() {
    let job = Job::new().unwrap();
    let l = job.limits().unwrap();
    assert_eq!(l.memory_bytes, None);
    assert_eq!(l.max_processes, None);
    assert_eq!(l.cpu_rate_percent, None);
    assert!(!l.kill_on_close);
    assert_eq!(job.active_processes().unwrap(), 0);
}

#[test]
fn apply_and_query_limits_roundtrip() {
    let job = Job::new().unwrap();
    let limits = JobLimits {
        memory_bytes: Some(256 * 1024 * 1024),
        cpu_rate_percent: Some(50),
        max_processes: Some(3),
        kill_on_close: true,
        ui: UiRestrictions {
            block_clipboard_read: true,
            block_clipboard_write: false,
            block_handles: true,
        },
    };
    job.apply_limits(&limits).unwrap();
    assert_eq!(job.limits().unwrap(), limits);
}

#[test]
fn dropping_job_kills_assigned_process() {
    let job = Job::new().unwrap();
    job.apply_limits(&kill_on_close()).unwrap();
    let mut child = spawn_sleeper();
    job.assign_process(child.as_raw_handle()).unwrap();
    assert_eq!(job.active_processes().unwrap(), 1);
    drop(job);
    wait_exit(&mut child, Duration::from_secs(5));
}

#[test]
fn terminate_kills_assigned_process() {
    let job = Job::new().unwrap();
    job.apply_limits(&kill_on_close()).unwrap();
    let mut child = spawn_sleeper();
    job.assign_process(child.as_raw_handle()).unwrap();
    job.terminate().unwrap();
    wait_exit(&mut child, Duration::from_secs(5));
    assert_eq!(job.active_processes().unwrap(), 0);
}

fn spawn_ping() -> Child {
    Command::new("ping.exe")
        .args(["-n", "30", "127.0.0.1"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

#[test]
fn max_processes_is_enforced() {
    let limits = JobLimits {
        max_processes: Some(1),
        ..kill_on_close()
    };
    let job = Job::new().unwrap();
    job.apply_limits(&limits).unwrap();
    let mut child1 = spawn_ping();
    job.assign_process(child1.as_raw_handle()).unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while job.active_processes().unwrap() != 1 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    assert_eq!(job.active_processes().unwrap(), 1);

    let mut child2 = spawn_ping();
    assert!(job.assign_process(child2.as_raw_handle()).is_err());
    let _ = child2.kill();
    let _ = child2.wait();

    job.terminate().unwrap();
    wait_exit(&mut child1, Duration::from_secs(5));
}

#[test]
fn process_ids_lists_assigned_processes() {
    let job = Job::new().unwrap();
    job.apply_limits(&kill_on_close()).unwrap();
    let mut child = spawn_sleeper();
    job.assign_process(child.as_raw_handle()).unwrap();
    let ids = job.process_ids().unwrap();
    assert!(ids.contains(&child.id()), "{ids:?}");
    assert_eq!(ids.len(), 1);

    job.terminate().unwrap();
    wait_exit(&mut child, Duration::from_secs(5));
    let deadline = Instant::now() + Duration::from_secs(5);
    while job.active_processes().unwrap() != 0 && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(job.process_ids().unwrap().is_empty());
}

fn spawn_powershell(script: &str) -> Child {
    Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Sta", "-Command", script])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap()
}

fn wait_status(child: &mut Child, timeout: Duration) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = child.try_wait().unwrap() {
            return Some(status);
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            return None;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn ui_restriction_blocks_clipboard_read() {
    // Seed the clipboard so a successful read is observable.
    let mut set = spawn_powershell("Set-Clipboard -Value 'isobox-clip-check'; exit 0");
    let status = wait_status(&mut set, Duration::from_secs(30)).expect("set-clipboard timed out");
    assert_eq!(status.code(), Some(0), "set-clipboard exit: {status:?}");

    let script =
        r#"try{if((Get-Clipboard -Raw) -eq 'isobox-clip-check'){exit 0}else{exit 7}}catch{exit 7}"#;

    // Control: without UI restrictions the clipboard read succeeds.
    let mut control = spawn_powershell(script);
    let status = wait_status(&mut control, Duration::from_secs(30)).expect("control timed out");
    assert_eq!(status.code(), Some(0), "control exit: {status:?}");

    let job = Job::new().unwrap();
    let limits = JobLimits {
        kill_on_close: true,
        ui: UiRestrictions {
            block_clipboard_read: true,
            block_clipboard_write: true,
            block_handles: true,
        },
        ..JobLimits::from_policy(&Policy::default())
    };
    job.apply_limits(&limits).unwrap();
    let mut restricted = spawn_powershell(script);
    job.assign_process(restricted.as_raw_handle()).unwrap();
    let status = wait_status(&mut restricted, Duration::from_secs(30))
        .expect("restricted process timed out");
    assert_ne!(
        status.code(),
        Some(0),
        "clipboard read should be blocked by the job: {status:?}"
    );
}

#[test]
fn memory_limit_blocks_large_allocation() {
    let script = r#"try{$a=[byte[]]::new(256MB); exit 0}catch{exit 7}"#;
    let run = |limit: u64| -> Option<std::process::ExitStatus> {
        let job = Job::new().unwrap();
        let limits = JobLimits {
            memory_bytes: Some(limit),
            cpu_rate_percent: None,
            max_processes: None,
            kill_on_close: true,
            ui: UiRestrictions {
                block_clipboard_read: false,
                block_clipboard_write: false,
                block_handles: false,
            },
        };
        job.apply_limits(&limits).unwrap();
        let mut child = spawn_powershell(script);
        job.assign_process(child.as_raw_handle()).unwrap();
        let status = wait_status(&mut child, Duration::from_secs(30));
        let _ = job.terminate();
        status
    };

    let control = run(512 * 1024 * 1024).expect("control timed out");
    assert_eq!(control.code(), Some(0), "control exit: {control:?}");

    let blocked = run(160 * 1024 * 1024).expect("restricted timed out");
    assert_ne!(
        blocked.code(),
        Some(0),
        "memory limit should prevent the 256MB allocation: {blocked:?}"
    );
}

#[test]
fn cpu_rate_limit_throttles_busy_loop() {
    let script = r#"$p=[Diagnostics.Process]::GetCurrentProcess();$s=$p.TotalProcessorTime;$sw=[Diagnostics.Stopwatch]::StartNew();$i=0;while($sw.ElapsedMilliseconds -lt 1500){$i++};[int](($p.TotalProcessorTime-$s).TotalMilliseconds)"#;
    let run = |rate: Option<u8>| -> i64 {
        let job = Job::new().unwrap();
        let limits = JobLimits {
            cpu_rate_percent: rate,
            ..JobLimits::from_policy(&Policy::default())
        };
        job.apply_limits(&limits).unwrap();
        let child = Command::new(r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        job.assign_process(child.as_raw_handle()).unwrap();
        let output = child.wait_with_output().unwrap();
        let _ = job.terminate();
        assert!(output.status.success(), "burner exit: {:?}", output.status);
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<i64>()
            .unwrap_or(-1)
    };

    let control_ms = run(None);
    let throttled_ms = run(Some(1));
    assert!(control_ms > 500, "control should burn CPU: {control_ms}ms");
    assert!(
        throttled_ms * 2 < control_ms,
        "1% CPU cap should throttle the busy loop: control={control_ms}ms throttled={throttled_ms}ms"
    );
}

#[test]
fn ui_restriction_blocks_cross_process_window_handle() {
    struct ChildKiller(Child);
    impl Drop for ChildKiller {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let dir = std::env::temp_dir().join(format!("isobox-handle-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let ready = dir.join("ready.txt");
    let ready_text = ready.to_string_lossy().replace('\\', "\\\\");
    let owner_script = format!(
        "Add-Type -AssemblyName System.Windows.Forms; \
         $f=New-Object System.Windows.Forms.Form; \
         $f.Text='isobox-handle-marker'; $f.Show(); \
         [System.Windows.Forms.Application]::DoEvents(); \
         Set-Content -Path \"{ready_text}\" -Value 'ok'; \
         $end=(Get-Date).AddSeconds(60); \
         while((Get-Date) -lt $end){{[System.Windows.Forms.Application]::DoEvents(); Start-Sleep -Milliseconds 50}}"
    );
    let owner = ChildKiller(spawn_powershell(&owner_script));

    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        ready.is_file(),
        "window owner process did not create its window"
    );

    let find_script = r#"Add-Type -TypeDefinition 'using System; using System.Runtime.InteropServices; using System.Text; public static class IsoboxFindWindow { [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern IntPtr FindWindowW(string lpClassName, string lpWindowName); [DllImport("user32.dll", CharSet = CharSet.Unicode)] static extern int GetWindowTextW(IntPtr hWnd, StringBuilder text, int maxCount); public static bool Exists(string title) { var h = FindWindowW(null, title); if (h == IntPtr.Zero) return false; var sb = new StringBuilder(128); return GetWindowTextW(h, sb, sb.Capacity) > 0 && sb.ToString() == title; } }'; if ([IsoboxFindWindow]::Exists('isobox-handle-marker')) { exit 0 } else { exit 7 }"#;

    let mut control = spawn_powershell(find_script);
    let status = wait_status(&mut control, Duration::from_secs(30)).expect("control timed out");
    assert_eq!(
        status.code(),
        Some(0),
        "control should find window: {status:?}"
    );

    let job = Job::new().unwrap();
    let limits = JobLimits {
        kill_on_close: true,
        ui: UiRestrictions {
            block_clipboard_read: false,
            block_clipboard_write: false,
            block_handles: true,
        },
        ..JobLimits::from_policy(&Policy::default())
    };
    job.apply_limits(&limits).unwrap();
    let mut restricted = spawn_powershell(find_script);
    job.assign_process(restricted.as_raw_handle()).unwrap();
    let status = wait_status(&mut restricted, Duration::from_secs(30))
        .expect("restricted process timed out");
    let _ = job.terminate();
    drop(owner);
    let _ = std::fs::remove_dir_all(&dir);
    assert_ne!(
        status.code(),
        Some(0),
        "FindWindow for a window owned by another process must be blocked by JOB_OBJECT_UILIMIT_HANDLES: {status:?}"
    );
}
