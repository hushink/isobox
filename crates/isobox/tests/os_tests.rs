#![cfg(feature = "os-tests")]
//! End-to-end tests that create real Windows accounts, ACLs and processes.
//! Run from an administrator terminal:
//!   cargo test -p isobox --features os-tests --test os_tests -- --test-threads=1

use isobox::elevated_helper::{ElevatedHelper, LaunchMode, is_process_elevated};
use isobox::helper_ops::lookup_account_sid;
use isobox::{
    BoxId, EventKind, Isobox, Mapping, MappingAccess, NetworkMode, NetworkPolicy, Policy, StartSpec,
};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn helper() -> Arc<ElevatedHelper> {
    Arc::new(ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Direct,
    ))
}

fn require_admin() {
    if !is_process_elevated().unwrap_or(false) {
        panic!("os-tests require an elevated (administrator) terminal; refusing to skip silently");
    }
}

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        Self::in_dir(std::env::temp_dir())
    }

    fn in_dir(base: PathBuf) -> Self {
        let dir = base.join(format!("isobox-os-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Deletes the box (and thus its Windows account) even when an assertion
/// panics, falling back to the privileged helper ops directly.
struct BoxGuard<'a> {
    api: &'a Isobox,
    id: BoxId,
    armed: bool,
}

impl<'a> BoxGuard<'a> {
    fn new(api: &'a Isobox, id: BoxId) -> Self {
        BoxGuard {
            api,
            id,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for BoxGuard<'_> {
    fn drop(&mut self) {
        if !self.armed {
            return;
        }
        let box_dir = self.api.store().layout().box_dir(&self.id);
        if self.api.delete_box(&self.id).is_err() {
            let _ = isobox::helper_ops::delete_box(&self.id, &box_dir);
            let _ = std::fs::remove_dir_all(&box_dir);
            let users = PathBuf::from(r"C:\Users");
            let _ = std::fs::remove_dir_all(users.join(self.id.as_str()));
            if let Ok(computer) = std::env::var("COMPUTERNAME") {
                let _ = std::fs::remove_dir_all(users.join(format!("{}.{}", self.id, computer)));
            }
        }
    }
}

#[test]
fn provision_run_snapshot_and_delete_end_to_end() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let events = api.subscribe();

    let rec = api.create_box("os-test", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(
        r#"/C (echo sandboxed> "%USERPROFILE%\out.txt" & echo ad> "%APPDATA%\out2.txt") > "%USERPROFILE%\cmdlog.txt" 2>&1"#,
    );
    api.start_session(&rec.id, &spec).unwrap().wait();

    let profile = api.store().layout().profile_dir(&rec.id);
    let out = profile.join("out.txt");
    assert!(out.is_file(), "expected {} to exist", out.display());
    let content = std::fs::read_to_string(&out).unwrap();
    assert!(content.contains("sandboxed"), "{content}");
    let appdata_out = profile.join("AppData").join("Roaming").join("out2.txt");
    if !appdata_out.is_file() {
        let log = std::fs::read_to_string(profile.join("cmdlog.txt")).unwrap_or_default();
        let roaming_exists = profile.join("AppData").join("Roaming").is_dir();
        panic!(
            "sandbox must be able to write inside its own profile subdirectories; \
             roaming_exists={roaming_exists}; cmdlog={log}"
        );
    }
    // The OS profile (hive etc.) must live inside the box, not C:\Users\<id>.
    assert!(
        api.store()
            .layout()
            .profile_dir(&rec.id)
            .join("NTUSER.DAT")
            .is_file(),
        "profile must be created inside the box directory"
    );
    // The profile must be registered inside the box; nothing may remain at the
    // default location and no temporary profile may be created.
    let default_location = PathBuf::from(r"C:\Users").join(rec.id.as_str());
    assert!(
        !default_location.exists(),
        "default profile location must not exist after provisioning"
    );
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    if !computer.is_empty() {
        let temp_profile = PathBuf::from(r"C:\Users").join(format!("{}.{}", rec.id, computer));
        assert!(
            !temp_profile.exists(),
            "profile service must not fall back to a temporary profile"
        );
    }
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let key = format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let reg_out = std::process::Command::new("reg.exe")
        .args(["query", &key, "/v", "ProfileImagePath"])
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&reg_out.stdout).to_lowercase();
    let expected = profile.to_string_lossy().to_lowercase();
    assert!(
        text.contains(&expected),
        "ProfileImagePath must point into the box; reg output: {text}"
    );

    // Writing to a protected system location must fail for the standard user.
    let system_file = Path::new(r"C:\Windows\isobox-os-test-escape.txt");
    let spec2 = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C echo escape> "C:\Windows\isobox-os-test-escape.txt""#);
    api.start_session(&rec.id, &spec2).unwrap().wait();
    assert!(!system_file.exists());

    let mut kinds = Vec::new();
    while let Ok(ev) = events.try_recv() {
        kinds.push(ev.kind);
    }
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::BoxCreated { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::SessionStarted { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::ProcessSpawned { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::ProcessExited { .. }))
    );
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::SessionEnded { .. }))
    );

    api.create_snapshot(&rec.id, "s1").unwrap();
    std::fs::write(&out, "changed").unwrap();
    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert!(std::fs::read_to_string(&out).unwrap().contains("sandboxed"));

    api.delete_box(&rec.id).unwrap();
    assert!(!api.store().layout().box_dir(&rec.id).exists());
    assert!(api.store().get(&rec.id).is_err());
    assert!(
        lookup_account_sid(rec.id.as_str()).is_err(),
        "box account must be removed on delete"
    );
    guard.disarm();
}

#[test]
fn file_mapping_is_enforced() {
    require_admin();
    // Shared dir must be reachable by the sandbox account: host user's temp
    // profile directory is not traversable by other accounts.
    let tmp = TempRoot::in_dir(PathBuf::from(r"C:\ProgramData"));
    let api = Isobox::with_helper(&tmp.0, helper());
    let shared = tmp.0.join("shared-ro");
    std::fs::create_dir_all(&shared).unwrap();
    std::fs::write(shared.join("in.txt"), "input").unwrap();

    let policy = Policy {
        mappings: vec![Mapping {
            host_path: shared.clone(),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("os-test-map", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let read_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C type "{}\in.txt" > "%USERPROFILE%\copied.txt""#,
        shared.display()
    ));
    api.start_session(&rec.id, &read_spec).unwrap().wait();
    let copied = api.store().layout().profile_dir(&rec.id).join("copied.txt");
    let content = std::fs::read_to_string(&copied).unwrap_or_default();
    assert!(content.contains("input"), "{content}");

    let write_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C echo x> "{}""#,
        shared.join("new.txt").display()
    ));
    api.start_session(&rec.id, &write_spec).unwrap().wait();
    assert!(
        !shared.join("new.txt").exists(),
        "read-only mapping must reject writes"
    );

    api.delete_box(&rec.id).unwrap();
    assert!(
        lookup_account_sid(rec.id.as_str()).is_err(),
        "box account must be removed on delete"
    );
    guard.disarm();
}

fn probe_loopback(api: &Isobox, id: &BoxId) -> bool {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let spec = StartSpec::new(ps).args(format!(
        "-NoProfile -Command \"$c=New-Object Net.Sockets.TcpClient;try{{$c.Connect('127.0.0.1',{port});exit 0}}catch{{exit 1}}\""
    ));
    api.start_session(id, &spec).unwrap().wait();
    let deadline = Instant::now() + Duration::from_millis(1000);
    loop {
        match listener.accept() {
            Ok(_) => return true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    return false;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => return false,
        }
    }
}

#[test]
fn network_policy_blocks_and_allows_loopback() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-net", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    assert!(
        probe_loopback(&api, &rec.id),
        "allow-all should permit a loopback connect"
    );

    let policy_with = |mode: NetworkMode, cidr: Option<&str>| Policy {
        network: NetworkPolicy {
            mode,
            cidrs: cidr.map(|c| vec![c.parse().unwrap()]).unwrap_or_default(),
        },
        ..Policy::default()
    };

    api.save_policy(&rec.id, &policy_with(NetworkMode::DenyAll, None))
        .unwrap();
    assert!(
        !probe_loopback(&api, &rec.id),
        "deny-all must block a loopback connect"
    );

    api.save_policy(
        &rec.id,
        &policy_with(NetworkMode::AllowList, Some("127.0.0.0/8")),
    )
    .unwrap();
    assert!(
        probe_loopback(&api, &rec.id),
        "allow-list containing loopback must permit it"
    );

    api.save_policy(
        &rec.id,
        &policy_with(NetworkMode::AllowList, Some("10.0.0.0/8")),
    )
    .unwrap();
    assert!(
        !probe_loopback(&api, &rec.id),
        "allow-list without loopback must block it"
    );

    api.save_policy(&rec.id, &Policy::default()).unwrap();
    assert!(
        probe_loopback(&api, &rec.id),
        "switching back to allow-all must remove the block filters"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}
