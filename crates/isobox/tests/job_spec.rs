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

#[test]
fn max_processes_is_enforced() {
    let limits = JobLimits {
        max_processes: Some(1),
        ..kill_on_close()
    };
    let job = Job::new().unwrap();
    job.apply_limits(&limits).unwrap();
    let mut child1 = spawn_sleeper();
    job.assign_process(child1.as_raw_handle()).unwrap();

    let mut child2 = spawn_sleeper();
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
