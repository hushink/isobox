#![cfg(feature = "os-tests")]
//! End-to-end tests that create real Windows accounts, ACLs and processes.
//! Run from an administrator terminal:
//!   cargo test -p isobox --features os-tests --test os_tests -- --test-threads=1

use isobox::c_abi::{
    ISOBOX_OK, ISOBOX_TIMEOUT, isobox_close, isobox_create_box, isobox_delete_box, isobox_open,
    isobox_session_free, isobox_session_pid, isobox_session_stop, isobox_session_wait,
    isobox_start_session, isobox_string_free, isobox_subscribe, isobox_subscription_free,
    isobox_subscription_next_json,
};
use isobox::elevated_helper::{ElevatedHelper, LaunchMode, is_process_elevated};
use isobox::helper_ops::{
    lookup_account_sid, registry_acl_grant_sid, registry_sid_has_ace, sid_has_ace,
};
use isobox::{
    AuditResult, BoxId, EventKind, FileRule, IcmpRule, IcmpRuleSet, InboundPolicy, Isobox,
    IsoboxError, Mapping, MappingAccess, NetworkMode, NetworkPolicy, NetworkRuleAction, Policy,
    ProcessRule, ProcessRuleAction, ProcessRuleSet, RegistryMapping, RegistryRule, RegistryRuleSet,
    RegistryValueRule, RegistryValueRuleSet, ResourceLimits, RuleAccess, RuleAction, RuleSet,
    StartSpec, UiRestrictions, VirtualizationPolicy, WriteStrategy,
};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::net::TcpListener;
use std::os::windows::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::ptr;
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
            domains: Vec::new(),
            inbound: Default::default(),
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

#[test]
fn network_policy_blocks_sandbox_icmp_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let rec = api.create_box("os-test-icmp", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-icmp-os-{}",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let ping = |target: &str, v6: bool| -> bool {
        let profile = api.store().layout().profile_dir(&rec.id);
        let result_path = profile.join("icmp-probe.txt");
        let _ = std::fs::remove_file(&result_path);
        let mode = if v6 { "ping-v6" } else { "ping-v4" };
        let spec = StartSpec::new(&probe_exe)
            .args(format!("{mode} \"{target}\" \"{}\"", result_path.display()));
        api.start_session(&rec.id, &spec).unwrap().wait();
        let content =
            std::fs::read_to_string(&result_path).unwrap_or_else(|e| format!("<missing: {e}>"));
        content.trim() == "ok"
    };
    let policy_with = |mode: NetworkMode, cidrs: Vec<&str>| Policy {
        network: NetworkPolicy {
            mode,
            cidrs: cidrs.into_iter().map(|c| c.parse().unwrap()).collect(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let tcp_loopback = || -> bool {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let profile = api.store().layout().profile_dir(&rec.id);
        let result_path = profile.join("tcp-probe.txt");
        let _ = std::fs::remove_file(&result_path);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "tcp-v4 \"127.0.0.1\" {port} \"{}\"",
            result_path.display()
        ));
        api.start_session(&rec.id, &spec).unwrap().wait();
        matches!(listener.accept(), Ok(_))
    };
    let udp_loopback = || -> bool {
        let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
        let port = socket.local_addr().unwrap().port();
        socket.set_nonblocking(true).unwrap();
        let profile = api.store().layout().profile_dir(&rec.id);
        let result_path = profile.join("udp-probe.txt");
        let _ = std::fs::remove_file(&result_path);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "udp-v4 \"127.0.0.1\" {port} \"{}\"",
            result_path.display()
        ));
        api.start_session(&rec.id, &spec).unwrap().wait();
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut buf = [0u8; 64];
        loop {
            match socket.recv_from(&mut buf) {
                Ok(_) => return true,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return false,
            }
        }
    };

    assert!(
        ping("127.0.0.1", false),
        "allow-all must permit IPv4 loopback ping"
    );
    assert!(
        ping("::1", true),
        "allow-all must permit IPv6 loopback ping"
    );
    assert!(tcp_loopback(), "allow-all must permit TCP loopback");
    assert!(udp_loopback(), "allow-all must permit UDP loopback");

    api.save_policy(&rec.id, &policy_with(NetworkMode::DenyAll, vec![]))
        .unwrap();
    assert!(!ping("127.0.0.1", false), "deny-all must block IPv4 ping");
    assert!(!ping("::1", true), "deny-all must block IPv6 ping");
    assert!(!tcp_loopback(), "deny-all must still block TCP loopback");
    assert!(!udp_loopback(), "deny-all must still block UDP loopback");

    api.save_policy(
        &rec.id,
        &policy_with(NetworkMode::AllowList, vec!["127.0.0.2/32"]),
    )
    .unwrap();
    assert!(!ping("127.0.0.1", false), "only 127.0.0.2 is allow-listed");
    assert!(
        ping("127.0.0.2", false),
        "allow-listed 127.0.0.2 must be permitted"
    );
    assert!(!ping("::1", true), "IPv6 is not in the IPv4 allow-list");

    api.save_policy(
        &rec.id,
        &policy_with(NetworkMode::AllowList, vec!["127.0.0.0/8"]),
    )
    .unwrap();
    assert!(ping("127.0.0.1", false), "127.0.0.0/8 must permit loopback");
    assert!(tcp_loopback(), "allow-list must still permit TCP loopback");
    assert!(udp_loopback(), "allow-list must still permit UDP loopback");

    api.save_policy(
        &rec.id,
        &policy_with(NetworkMode::AllowList, vec!["::1/128"]),
    )
    .unwrap();
    assert!(
        !ping("127.0.0.1", false),
        "IPv4 is not in the IPv6 allow-list"
    );
    assert!(ping("::1", true), "allow-listed ::1 must be permitted");

    let domain_policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::AllowList,
            cidrs: Vec::new(),
            domains: vec!["localhost".to_string()],
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &domain_policy).unwrap();
    assert!(
        ping("127.0.0.1", false),
        "resolved localhost must permit 127.0.0.1"
    );
    assert!(
        !ping("127.0.0.2", false),
        "resolved localhost must not permit 127.0.0.2"
    );

    api.save_policy(&rec.id, &Policy::default()).unwrap();
    assert!(
        ping("127.0.0.1", false),
        "allow-all must clear ICMP restrictions"
    );
    assert!(ping("::1", true), "allow-all must clear IPv6 restrictions");
    assert!(tcp_loopback(), "allow-all must clear TCP restrictions");
    assert!(udp_loopback(), "allow-all must clear UDP restrictions");

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_policy_without_driver_reports_icmp_degradation() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let rec = api
        .create_box("os-test-icmp-nodrv", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-icmp-nodrv-{}",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let ping = |target: &str| -> bool {
        let profile = api.store().layout().profile_dir(&rec.id);
        let result_path = profile.join("icmp-nodrv.txt");
        let _ = std::fs::remove_file(&result_path);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "ping-v4 \"{target}\" \"{}\"",
            result_path.display()
        ));
        api.start_session(&rec.id, &spec).unwrap().wait();
        std::fs::read_to_string(&result_path)
            .map(|s| s.trim() == "ok")
            .unwrap_or(false)
    };
    let tcp_loopback = || -> bool {
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let profile = api.store().layout().profile_dir(&rec.id);
        let result_path = profile.join("tcp-nodrv.txt");
        let _ = std::fs::remove_file(&result_path);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "tcp-v4 \"127.0.0.1\" {port} \"{}\"",
            result_path.display()
        ));
        api.start_session(&rec.id, &spec).unwrap().wait();
        matches!(listener.accept(), Ok(_))
    };

    assert!(ping("127.0.0.1"), "v1 allow-all must permit loopback ping");

    let events = api.subscribe();
    api.save_policy(
        &rec.id,
        &Policy {
            network: NetworkPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: Vec::new(),
                domains: Vec::new(),
                inbound: Default::default(),
            },
            ..Policy::default()
        },
    )
    .unwrap();
    assert!(
        !tcp_loopback(),
        "TCP filtering must remain active without driver"
    );
    assert!(
        ping("127.0.0.1"),
        "without the driver ICMP stays unblocked (documented v1 degradation)"
    );
    let kinds: Vec<EventKind> = events.try_iter().map(|e| e.kind).collect();
    assert!(
        kinds.iter().any(|k| matches!(
            k,
            EventKind::PolicyWarning { box_id, message }
                if box_id == &rec.id
                    && message.contains("ICMP")
                    && message.contains("not enforced")
        )),
        "missing ICMP degradation warning event: {kinds:?}"
    );

    api.save_policy(&rec.id, &Policy::default()).unwrap();
    assert!(
        tcp_loopback(),
        "allow-all must clear TCP filters without driver"
    );
    assert!(ping("127.0.0.1"), "allow-all must keep ICMP permitted");

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn driver_service_is_installed_and_started_by_helper() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );

    api.ensure_driver().unwrap();
    api.ensure_driver().unwrap();
    let version =
        isobox::driver::query_driver_version(&isobox::driver::KernelDriverClient).unwrap();
    assert_eq!(version.protocol, isobox::driver::DRIVER_PROTOCOL_VERSION);
    assert_eq!(
        version.icmp_protocol,
        isobox::driver::DRIVER_ICMP_PROTOCOL_VERSION
    );

    let events = api.subscribe();
    let policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let rec = api.create_box("os-test-drvsvc", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let kinds: Vec<EventKind> = events.try_iter().map(|e| e.kind).collect();
    assert!(
        !kinds
            .iter()
            .any(|k| matches!(k, EventKind::PolicyWarning { .. })),
        "installed driver must enforce ICMP without degradation: {kinds:?}"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn driver_service_is_uninstalled_by_helper() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    api.ensure_driver().unwrap();
    api.uninstall_driver().unwrap();
    let err =
        isobox::driver::query_driver_version(&isobox::driver::KernelDriverClient).unwrap_err();
    assert!(
        matches!(err, isobox::driver::DriverError::Unavailable(_)),
        "driver must be unavailable after uninstall: {err:?}"
    );
    assert!(
        !Path::new(r"C:\Windows\System32\drivers\isobox-fs.sys").exists(),
        "installed driver image must be removed"
    );
    api.uninstall_driver().unwrap();
}

#[test]
fn read_write_mapping_env_injection_and_acl_revocation() {
    require_admin();
    let tmp = TempRoot::in_dir(PathBuf::from(r"C:\ProgramData"));
    let api = Isobox::with_helper(&tmp.0, helper());
    let shared = tmp.0.join("shared-rw");
    std::fs::create_dir_all(&shared).unwrap();

    let mut env = BTreeMap::new();
    env.insert("ISOBOX_TEST_ENV".to_string(), "hello-env".to_string());
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: shared.clone(),
            access: MappingAccess::ReadWrite,
        }],
        env,
        ..Policy::default()
    };
    let rec = api.create_box("os-test-rw", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C echo rw> "{}\out.txt" && echo %ISOBOX_TEST_ENV%> "%USERPROFILE%\env.txt""#,
        shared.display()
    ));
    api.start_session(&rec.id, &spec).unwrap().wait();

    let written = shared.join("out.txt");
    assert!(
        written.is_file(),
        "read-write mapping must write straight to the host directory"
    );
    assert!(std::fs::read_to_string(&written).unwrap().contains("rw"));

    let env_out = api.store().layout().profile_dir(&rec.id).join("env.txt");
    let env_text = std::fs::read_to_string(&env_out).unwrap_or_default();
    assert!(
        env_text.contains("hello-env"),
        "policy env must be injected: {env_text:?}"
    );

    // Read-write mappings are host-side writes, outside snapshot/rollback.
    api.create_snapshot(&rec.id, "s1").unwrap();
    std::fs::write(&written, "host-changed").unwrap();
    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert_eq!(std::fs::read_to_string(&written).unwrap(), "host-changed");

    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    assert!(sid_has_ace(&shared, &sid).unwrap());
    api.delete_box(&rec.id).unwrap();
    assert!(
        !sid_has_ace(&shared, &sid).unwrap(),
        "mapping ACL must be revoked on box delete"
    );
    assert!(lookup_account_sid(rec.id.as_str()).is_err());
    guard.disarm();
}

#[test]
fn process_tree_events_and_concurrent_boxes() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());

    let a = api.create_box("os-test-a", &Policy::default()).unwrap();
    let mut guard_a = BoxGuard::new(&api, a.id.clone());
    let b = api.create_box("os-test-b", &Policy::default()).unwrap();
    let mut guard_b = BoxGuard::new(&api, b.id.clone());
    let events = api.subscribe();

    // A session with a child process: the session ends when the tree empties.
    let tree_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C ping -n 2 127.0.0.1 >nul & exit 0"#);
    api.start_session(&a.id, &tree_spec).unwrap().wait();

    let mut kinds = Vec::new();
    while let Ok(ev) = events.try_recv() {
        kinds.push(ev.kind);
    }
    let spawns: Vec<_> = kinds
        .iter()
        .filter_map(|k| match k {
            EventKind::ProcessSpawned { exe_path, .. } => Some(exe_path.clone()),
            _ => None,
        })
        .collect();
    assert!(spawns.len() >= 2, "{spawns:?}");
    assert!(
        spawns
            .iter()
            .any(|p| p.to_string_lossy().to_lowercase().ends_with("ping.exe")),
        "{spawns:?}"
    );
    let exits = kinds
        .iter()
        .filter(|k| matches!(k, EventKind::ProcessExited { .. }))
        .count();
    assert!(exits >= 2, "{kinds:?}");
    assert!(
        kinds
            .iter()
            .any(|k| matches!(k, EventKind::SessionEnded { .. }))
    );

    // Two boxes run concurrently; a locked box rejects another session.
    let sleeper =
        StartSpec::new(r"C:\Windows\System32\cmd.exe").args(r#"/C ping -n 30 127.0.0.1 >nul"#);
    let sa = api.start_session(&a.id, &sleeper).unwrap();
    let sb = api.start_session(&b.id, &sleeper).unwrap();
    assert!(matches!(
        api.start_session(&a.id, &sleeper),
        Err(IsoboxError::SessionActive(_))
    ));
    assert!(matches!(
        api.create_snapshot(&a.id, "busy"),
        Err(IsoboxError::SessionActive(_))
    ));
    sa.stop().unwrap();
    sb.stop().unwrap();
    sa.wait();
    sb.wait();
    api.create_snapshot(&a.id, "idle").unwrap();

    api.delete_box(&a.id).unwrap();
    api.delete_box(&b.id).unwrap();
    guard_a.disarm();
    guard_b.disarm();
}

#[test]
fn elevated_mode_runs_helper_via_runas() {
    require_admin();
    let tmp = TempRoot::new();
    // Even from an already-elevated runner, LaunchMode::Elevate exercises the
    // ShellExecuteEx "runas" spawn path.
    let helper = Arc::new(ElevatedHelper::new(
        PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")),
        LaunchMode::Elevate,
    ));
    let api = Isobox::with_helper(&tmp.0, helper);
    let rec = api
        .create_box("os-test-elevate", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(r#"/C exit 0"#);
    api.start_session(&rec.id, &spec).unwrap().wait();
    api.delete_box(&rec.id).unwrap();
    assert!(lookup_account_sid(rec.id.as_str()).is_err());
    guard.disarm();
}

#[test]
fn max_processes_limit_blocks_child_spawns() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let policy = Policy {
        limits: ResourceLimits {
            max_processes: Some(1),
            ..ResourceLimits::default()
        },
        ..Policy::default()
    };
    let rec = api.create_box("os-test-limit", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let events = api.subscribe();

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C ping -n 2 127.0.0.1 >nul & exit 0"#);
    api.start_session(&rec.id, &spec).unwrap().wait();

    let mut kinds = Vec::new();
    while let Ok(ev) = events.try_recv() {
        kinds.push(ev.kind);
    }
    let spawns: Vec<_> = kinds
        .iter()
        .filter_map(|k| match k {
            EventKind::ProcessSpawned { exe_path, .. } => Some(exe_path.clone()),
            _ => None,
        })
        .collect();
    assert!(
        spawns.len() <= 2,
        "conhost may accompany the root, but no other children: {spawns:?}"
    );
    assert!(
        !spawns
            .iter()
            .any(|p| p.to_string_lossy().to_lowercase().ends_with("ping.exe")),
        "{spawns:?}"
    );
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

fn probe_loopback_v6(api: &Isobox, id: &BoxId) -> (bool, String) {
    let listener = TcpListener::bind(std::net::SocketAddr::from((
        std::net::Ipv6Addr::LOCALHOST,
        0,
    )))
    .unwrap();
    let port = listener.local_addr().unwrap().port();
    listener.set_nonblocking(true).unwrap();
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let cmd = format!(
        r#"-NoProfile -Command "$c=[Net.Sockets.TcpClient]::new([Net.Sockets.AddressFamily]::InterNetworkV6);try{{$c.Connect([Net.IPAddress]::IPv6Loopback,{port});exit 0}}catch{{[IO.File]::WriteAllText($env:USERPROFILE+'\v6log.txt',($_|Out-String));exit 1}}""#
    );
    api.start_session(id, &StartSpec::new(ps).args(cmd))
        .unwrap()
        .wait();
    let log = std::fs::read_to_string(api.store().layout().profile_dir(id).join("v6log.txt"))
        .unwrap_or_default();
    let deadline = Instant::now() + Duration::from_millis(1000);
    let ok = loop {
        match listener.accept() {
            Ok(_) => break true,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                if Instant::now() >= deadline {
                    break false;
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(_) => break false,
        }
    };
    (ok, log)
}

#[test]
fn network_policy_blocks_and_allows_ipv6_loopback() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-net6", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let (ok, log) = probe_loopback_v6(&api, &rec.id);
    assert!(
        ok,
        "allow-all should permit an IPv6 loopback connect; log={log:?}"
    );
    api.save_policy(
        &rec.id,
        &Policy {
            network: NetworkPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: vec![],
                domains: Vec::new(),
                inbound: Default::default(),
            },
            ..Policy::default()
        },
    )
    .unwrap();
    let (ok, log) = probe_loopback_v6(&api, &rec.id);
    assert!(
        !ok,
        "deny-all must block an IPv6 loopback connect; log={log:?}"
    );
    api.save_policy(
        &rec.id,
        &Policy {
            network: NetworkPolicy {
                mode: NetworkMode::AllowList,
                cidrs: vec!["::1/128".parse().unwrap()],
                domains: Vec::new(),
                inbound: Default::default(),
            },
            ..Policy::default()
        },
    )
    .unwrap();
    let (ok, log) = probe_loopback_v6(&api, &rec.id);
    assert!(
        ok,
        "allow-list containing ::1/128 must permit it; log={log:?}"
    );
    api.save_policy(&rec.id, &Policy::default()).unwrap();
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

fn non_system_volume() -> PathBuf {
    for letter in [
        'D', 'E', 'F', 'G', 'H', 'I', 'J', 'K', 'L', 'M', 'N', 'O', 'P', 'Q', 'R', 'S', 'T', 'U',
        'V', 'W', 'X', 'Y', 'Z',
    ] {
        let root = PathBuf::from(format!("{letter}:\\"));
        if root.exists() {
            return root;
        }
    }
    panic!("cross-volume os-test requires a non-system volume");
}

#[test]
fn provision_with_root_on_non_system_volume() {
    require_admin();
    let tmp = TempRoot::in_dir(non_system_volume());
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-crossvol", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C echo cross> "%USERPROFILE%\out.txt" && exit 0"#);
    api.start_session(&rec.id, &spec).unwrap().wait();

    let profile = api.store().layout().profile_dir(&rec.id);
    assert!(profile.join("NTUSER.DAT").is_file());
    assert!(
        profile.join("out.txt").is_file(),
        "sandbox must write into the relocated profile"
    );
    assert!(!PathBuf::from(r"C:\Users").join(rec.id.as_str()).exists());

    api.create_snapshot(&rec.id, "s1").unwrap();
    api.reset_data(&rec.id).unwrap();
    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert!(profile.join("out.txt").is_file());

    api.delete_box(&rec.id).unwrap();
    assert!(lookup_account_sid(rec.id.as_str()).is_err());
    guard.disarm();
}

#[test]
fn reset_data_returns_box_to_working_initial_state() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-reset", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let write = |name: &str| {
        StartSpec::new(r"C:\Windows\System32\cmd.exe")
            .args(format!(r#"/C echo {name}> "%USERPROFILE%\{name}.txt""#))
    };
    api.start_session(&rec.id, &write("one")).unwrap().wait();
    assert!(profile.join("one.txt").is_file());

    api.reset_data(&rec.id).unwrap();
    assert!(
        !profile.join("one.txt").exists(),
        "reset must clear sandbox data"
    );

    api.start_session(&rec.id, &write("two")).unwrap().wait();
    let entries: Vec<_> = std::fs::read_dir(&profile)
        .map(|r| r.filter_map(|e| e.ok().map(|e| e.file_name())).collect())
        .unwrap_or_default();
    assert!(
        profile.join("two.txt").is_file(),
        "session after reset must write into the box profile; entries={entries:?}"
    );
    assert!(
        profile.join("NTUSER.DAT").is_file(),
        "logon after reset must keep the profile inside the box; entries={entries:?}"
    );
    assert!(
        !PathBuf::from(r"C:\Users").join(rec.id.as_str()).exists(),
        "logon after reset must not create C:\\Users\\<id>"
    );
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let key = format!(r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\{sid}");
    let reg = String::from_utf8_lossy(
        &std::process::Command::new("reg.exe")
            .args(["query", &key, "/v", "ProfileImagePath"])
            .output()
            .unwrap()
            .stdout,
    )
    .to_lowercase();
    let expected = profile.to_string_lossy().to_lowercase();
    assert!(
        reg.contains(&expected),
        "ProfileImagePath must still point into the box after reset; reg output: {reg}"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn auto_exe_dir_mapping_runs_private_exe_and_revokes_stale_acl() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let app_dir = tmp.0.join("app");
    std::fs::create_dir_all(&app_dir).unwrap();
    let app_exe = app_dir.join("mycmd.exe");
    std::fs::copy(r"C:\Windows\System32\cmd.exe", &app_exe).unwrap();
    let data = app_dir.join("data.txt");
    std::fs::write(&data, "sibling-data").unwrap();

    let rec = api
        .create_box("os-test-automap", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let read_spec = StartSpec::new(&app_exe).args(format!(
        r#"/C type "{}" > "%USERPROFILE%\read.txt""#,
        data.display()
    ));
    api.start_session(&rec.id, &read_spec).unwrap().wait();
    let copied = std::fs::read_to_string(profile.join("read.txt")).unwrap_or_default();
    assert!(
        copied.contains("sibling-data"),
        "auto-mapped exe dir must be readable by the sandbox: {copied:?}"
    );

    let write_spec =
        StartSpec::new(&app_exe).args(format!(r#"/C echo nope> "{}""#, data.display()));
    api.start_session(&rec.id, &write_spec).unwrap().wait();
    assert_eq!(
        std::fs::read_to_string(&data).unwrap(),
        "sibling-data",
        "auto mapping must be read-only"
    );
    assert!(!app_dir.join("new.txt").exists());

    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    assert!(
        sid_has_ace(&app_dir, &sid).unwrap(),
        "auto mapping must grant the sandbox account access to the exe dir"
    );

    // Next session with a different exe no longer needs the auto mapping.
    let sys_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args("/C exit 0");
    api.start_session(&rec.id, &sys_spec).unwrap().wait();
    assert!(
        !sid_has_ace(&app_dir, &sid).unwrap(),
        "stale auto-mapping ACL must be revoked on the next session"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_policy_is_scoped_per_box() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let deny = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let a = api.create_box("os-test-net-a", &deny).unwrap();
    let mut guard_a = BoxGuard::new(&api, a.id.clone());
    let b = api.create_box("os-test-net-b", &Policy::default()).unwrap();
    let mut guard_b = BoxGuard::new(&api, b.id.clone());

    assert!(!probe_loopback(&api, &a.id), "deny-all box must be blocked");
    assert!(
        probe_loopback(&api, &b.id),
        "allow-all box must not be affected by another box's deny-all"
    );

    api.delete_box(&a.id).unwrap();
    guard_a.disarm();
    assert!(
        probe_loopback(&api, &b.id),
        "deleting one box's filters must not affect another box"
    );

    api.delete_box(&b.id).unwrap();
    guard_b.disarm();
}

#[test]
fn explicit_mappings_on_host_private_dir_and_acl_revocation() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let ro = tmp.0.join("ro");
    let rw = tmp.0.join("rw");
    std::fs::create_dir_all(&ro).unwrap();
    std::fs::create_dir_all(&rw).unwrap();
    std::fs::write(ro.join("in.txt"), "private-input").unwrap();

    let policy = Policy {
        mappings: vec![
            Mapping {
                host_path: ro.clone(),
                access: MappingAccess::ReadOnly,
            },
            Mapping {
                host_path: rw.clone(),
                access: MappingAccess::ReadWrite,
            },
        ],
        ..Policy::default()
    };
    let rec = api.create_box("os-test-private-map", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C type "{}\in.txt" > "%USERPROFILE%\read.txt" & echo wrote> "{}\out.txt" & echo denied> "{}\new.txt""#,
        ro.display(),
        rw.display(),
        ro.display()
    ));
    api.start_session(&rec.id, &spec).unwrap().wait();
    assert!(
        std::fs::read_to_string(profile.join("read.txt"))
            .unwrap_or_default()
            .contains("private-input"),
        "explicit read-only mapping in a host-private dir must be readable"
    );
    assert!(
        std::fs::read_to_string(rw.join("out.txt"))
            .unwrap_or_default()
            .contains("wrote"),
        "explicit read-write mapping must write straight to the host dir"
    );
    assert!(
        !ro.join("new.txt").exists(),
        "explicit read-only mapping must reject writes"
    );

    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    assert!(sid_has_ace(&ro, &sid).unwrap());
    assert!(sid_has_ace(&rw, &sid).unwrap());
    api.delete_box(&rec.id).unwrap();
    assert!(!sid_has_ace(&ro, &sid).unwrap());
    assert!(!sid_has_ace(&rw, &sid).unwrap());
    guard.disarm();
}

#[test]
fn session_policy_applies_memory_limit_and_clipboard_ui_restrictions() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let seed = std::process::Command::new(ps)
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "Set-Clipboard -Value 'isobox-clip-os-marker'",
        ])
        .status()
        .unwrap();
    assert!(seed.success(), "failed to seed the clipboard");

    let restricted = Policy {
        limits: ResourceLimits {
            memory_bytes: Some(160 * 1024 * 1024),
            ..ResourceLimits::default()
        },
        ..Policy::default()
    };
    let rec = api
        .create_box("os-test-policy-limits", &restricted)
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let script = r#"$clip='missing';try{$v=Get-Clipboard -Raw;if($v -and $v.Trim() -eq 'isobox-clip-os-marker'){$clip='ok'}}catch{};$clip|Set-Content (Join-Path $env:USERPROFILE 'clip.txt');try{$a=[byte[]]::new(256MB);'ok'|Set-Content (Join-Path $env:USERPROFILE 'mem.txt')}catch{'fail'|Set-Content (Join-Path $env:USERPROFILE 'mem.txt')}"#;
    let spec = StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));

    api.start_session(&rec.id, &spec).unwrap().wait();
    let clip = std::fs::read_to_string(profile.join("clip.txt")).unwrap_or_default();
    assert!(
        !clip.contains("ok"),
        "default UI restrictions must block clipboard reads: {clip:?}"
    );
    let mem = std::fs::read_to_string(profile.join("mem.txt")).unwrap_or_default();
    assert!(
        mem.contains("fail"),
        "policy memory limit must block the 256MB allocation: {mem:?}"
    );

    let unrestricted = Policy {
        limits: ResourceLimits::default(),
        ui_restrictions: UiRestrictions {
            block_clipboard_read: false,
            block_clipboard_write: false,
            block_handles: false,
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &unrestricted).unwrap();
    api.start_session(&rec.id, &spec).unwrap().wait();
    let clip = std::fs::read_to_string(profile.join("clip.txt")).unwrap_or_default();
    assert!(
        clip.contains("ok"),
        "disabling UI restrictions must permit clipboard reads: {clip:?}"
    );
    let mem = std::fs::read_to_string(profile.join("mem.txt")).unwrap_or_default();
    assert!(
        mem.contains("ok"),
        "removing the memory limit must permit the 256MB allocation: {mem:?}"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn active_session_policy_is_frozen_and_applied_next_session() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-freeze", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = listener.local_addr().unwrap().port();
    let ready = profile.join("ready.txt");
    let trigger = profile.join("trigger.txt");
    let result = profile.join("result.txt");
    let script = format!(
        "Set-Content -Path '{}' -Value 'ready'; $deadline=(Get-Date).AddSeconds(30); \
         while((-not (Test-Path '{}')) -and ((Get-Date) -lt $deadline)){{Start-Sleep -Milliseconds 50}}; \
         $c=New-Object Net.Sockets.TcpClient; \
         try{{$c.Connect('127.0.0.1',{}); 'allowed'|Set-Content -Path '{}'}} \
         catch{{'blocked'|Set-Content -Path '{}'}}",
        ready.display(),
        trigger.display(),
        port,
        result.display(),
        result.display()
    );
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let spec = StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));
    let session = api.start_session(&rec.id, &spec).unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready.is_file(), "session script did not become ready");

    let deny = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &deny).unwrap();
    assert_eq!(
        api.get_box(&rec.id).unwrap().policy.network.mode,
        NetworkMode::DenyAll
    );

    std::fs::write(&trigger, "go").unwrap();
    session.wait();
    let outcome = std::fs::read_to_string(&result).unwrap_or_default();
    assert!(
        outcome.contains("allowed"),
        "active session must keep the frozen allow-all policy: {outcome:?}"
    );

    assert!(
        !probe_loopback(&api, &rec.id),
        "deny-all saved during the previous session must apply to the next session"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn process_spawn_events_report_parent_pids() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-ppid", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let events = api.subscribe();

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C ping -n 2 127.0.0.1 >nul & exit 0"#);
    api.start_session(&rec.id, &spec).unwrap().wait();

    let mut spawns = Vec::new();
    while let Ok(ev) = events.try_recv() {
        if let EventKind::ProcessSpawned {
            pid,
            ppid,
            exe_path,
            ..
        } = ev.kind
        {
            spawns.push((pid, ppid, exe_path));
        }
    }
    let (root_pid, root_ppid) = spawns
        .iter()
        .find(|(_, _, p)| p.to_string_lossy().to_lowercase().ends_with("cmd.exe"))
        .map(|(pid, ppid, _)| (*pid, *ppid))
        .unwrap_or_else(|| panic!("root cmd spawn event missing: {spawns:?}"));
    assert_eq!(
        root_ppid,
        std::process::id(),
        "root ppid must be the host process"
    );
    let ping = spawns
        .iter()
        .find(|(_, _, p)| p.to_string_lossy().to_lowercase().ends_with("ping.exe"))
        .unwrap_or_else(|| panic!("child ping spawn event missing: {spawns:?}"));
    assert_eq!(
        ping.1, root_pid,
        "child ping ppid must be the sandbox root cmd pid; spawns={spawns:?}"
    );
    assert_ne!(ping.1, 0, "child ppid must not be a placeholder");

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn snapshot_export_and_delete_roundtrip_on_real_box() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-snap-export", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let write = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(
        r#"/C mkdir "%USERPROFILE%\docs" & echo alpha> "%USERPROFILE%\docs\a.txt" & echo beta> "%USERPROFILE%\b.txt""#,
    );
    api.start_session(&rec.id, &write).unwrap().wait();
    api.create_snapshot(&rec.id, "s1").unwrap();
    assert_eq!(api.list_snapshots(&rec.id).unwrap(), vec!["s1".to_string()]);

    let mutate = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(
        r#"/C echo changed> "%USERPROFILE%\docs\a.txt" & echo extra> "%USERPROFILE%\extra.txt""#,
    );
    api.start_session(&rec.id, &mutate).unwrap().wait();
    assert!(
        std::fs::read_to_string(profile.join("docs").join("a.txt"))
            .unwrap_or_default()
            .contains("changed")
    );

    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert!(
        std::fs::read_to_string(profile.join("docs").join("a.txt"))
            .unwrap_or_default()
            .contains("alpha")
    );
    assert!(
        std::fs::read_to_string(profile.join("b.txt"))
            .unwrap_or_default()
            .contains("beta")
    );
    assert!(!profile.join("extra.txt").exists());

    let exported_dir = tmp.0.join("exported");
    api.export(&rec.id, Path::new("docs"), &exported_dir)
        .unwrap();
    assert!(
        std::fs::read_to_string(exported_dir.join("a.txt"))
            .unwrap_or_default()
            .contains("alpha")
    );
    let exported_file = tmp.0.join("exported-b.txt");
    api.export(&rec.id, Path::new("b.txt"), &exported_file)
        .unwrap();
    assert!(
        std::fs::read_to_string(&exported_file)
            .unwrap_or_default()
            .contains("beta")
    );

    api.delete_snapshot(&rec.id, "s1").unwrap();
    assert!(api.list_snapshots(&rec.id).unwrap().is_empty());
    assert!(matches!(
        api.delete_snapshot(&rec.id, "s1"),
        Err(IsoboxError::Snapshot(_))
    ));

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn start_spec_cwd_sets_sandbox_working_directory() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let shared = tmp.0.join("cwd-shared");
    std::fs::create_dir_all(&shared).unwrap();
    let policy = Policy {
        mappings: vec![Mapping {
            host_path: shared.clone(),
            access: MappingAccess::ReadWrite,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("os-test-cwd", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C cd > "%USERPROFILE%\cwd.txt" & echo rel> rel.txt"#)
        .cwd(&shared);
    api.start_session(&rec.id, &spec).unwrap().wait();

    let cwd = std::fs::read_to_string(profile.join("cwd.txt")).unwrap_or_default();
    let expected = shared.to_string_lossy().to_lowercase();
    assert!(
        cwd.to_lowercase().contains(&expected),
        "StartSpec.cwd must set the sandbox working directory: cwd={cwd:?} expected={expected:?}"
    );
    assert!(
        std::fs::read_to_string(shared.join("rel.txt"))
            .unwrap_or_default()
            .contains("rel"),
        "relative writes must land in the StartSpec.cwd directory"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn session_env_identifies_sandbox_account_and_home() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-env", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(
        r#"/C (echo %USERNAME%& echo %USERDOMAIN%& echo %LOGONSERVER%& echo %HOMEDRIVE%%HOMEPATH%)> "%USERPROFILE%\env.txt""#,
    );
    api.start_session(&rec.id, &spec).unwrap().wait();

    let raw = std::fs::read_to_string(profile.join("env.txt")).unwrap_or_default();
    let lines: Vec<String> = raw
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty())
        .collect();
    assert_eq!(lines.len(), 4, "unexpected env output: {raw:?}");
    let computer = std::env::var("COMPUTERNAME").unwrap_or_default();
    assert_eq!(
        lines[0],
        rec.id.as_str(),
        "USERNAME must be the box account"
    );
    assert_eq!(
        lines[1].to_lowercase(),
        computer.to_lowercase(),
        "USERDOMAIN must be the local machine for a local sandbox account"
    );
    assert_eq!(
        lines[2].to_lowercase(),
        format!(r"\\{}", computer).to_lowercase(),
        "LOGONSERVER must be the local machine"
    );
    assert_eq!(
        lines[3].to_lowercase(),
        profile.to_string_lossy().to_lowercase(),
        "HOMEDRIVE+HOMEPATH must point at the box profile"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn sandbox_junction_in_profile_is_rejected_by_snapshot_and_safe_on_reset() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let outside = tmp.0.join("outside-target");
    std::fs::create_dir_all(&outside).unwrap();
    std::fs::write(outside.join("secret.txt"), "host-secret").unwrap();

    let rec = api
        .create_box("os-test-junction", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C mklink /J "%USERPROFILE%\escape" "{}""#,
        outside.display()
    ));
    api.start_session(&rec.id, &spec).unwrap().wait();
    let link = profile.join("escape");
    let meta = std::fs::symlink_metadata(&link).unwrap();
    assert!(
        meta.file_attributes() & 0x400 != 0,
        "sandbox account must be able to create a junction inside its profile"
    );

    assert!(matches!(
        api.create_snapshot(&rec.id, "s1"),
        Err(IsoboxError::Snapshot(
            isobox::snapshot::SnapshotError::ReparsePointNotAllowed(_)
        ))
    ));
    assert!(api.list_snapshots(&rec.id).unwrap().is_empty());

    api.reset_data(&rec.id).unwrap();
    assert!(!link.exists() || std::fs::symlink_metadata(&link).is_err());
    assert_eq!(
        std::fs::read_to_string(outside.join("secret.txt")).unwrap(),
        "host-secret",
        "reset must remove the junction link without touching its target"
    );

    let after = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C echo after> "%USERPROFILE%\after.txt""#);
    api.start_session(&rec.id, &after).unwrap().wait();
    assert!(profile.join("after.txt").is_file());

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn export_works_while_session_is_active() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-live-export", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let data = profile.join("live.txt");
    let ready = profile.join("ready.txt");
    let trigger = profile.join("trigger.txt");
    let script = format!(
        "Set-Content -Path '{}' -Value 'live-content'; \
         Set-Content -Path '{}' -Value 'ready'; \
         $deadline=(Get-Date).AddSeconds(30); \
         while((-not (Test-Path '{}')) -and ((Get-Date) -lt $deadline)){{Start-Sleep -Milliseconds 50}}",
        data.display(),
        ready.display(),
        trigger.display()
    );
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let spec = StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));
    let session = api.start_session(&rec.id, &spec).unwrap();

    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready.is_file(), "session did not become ready");

    let out = tmp.0.join("live-out.txt");
    api.export(&rec.id, Path::new("live.txt"), &out).unwrap();
    assert!(
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .contains("live-content"),
        "export during an active session must read current profile data"
    );

    std::fs::write(&trigger, "go").unwrap();
    session.wait();
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn switching_from_system_exe_to_private_exe_auto_mapping() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-exe-switch", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let sys_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe")
        .args(r#"/C echo one> "%USERPROFILE%\one.txt""#);
    api.start_session(&rec.id, &sys_spec).unwrap().wait();
    assert!(profile.join("one.txt").is_file());

    let app_dir = tmp.0.join("app");
    std::fs::create_dir_all(&app_dir).unwrap();
    let app_exe = app_dir.join("mycmd.exe");
    std::fs::copy(r"C:\Windows\System32\cmd.exe", &app_exe).unwrap();
    let app_spec = StartSpec::new(&app_exe).args(r#"/C echo two> "%USERPROFILE%\two.txt""#);
    api.start_session(&rec.id, &app_spec).unwrap().wait();
    assert!(profile.join("two.txt").is_file());

    let grants = api.store().mapping_grants(&rec.id).unwrap();
    assert!(
        grants
            .iter()
            .any(|g| g.host_path.as_path() == app_dir.as_path()),
        "private exe dir must be granted: {grants:?}"
    );
    assert!(
        !grants
            .iter()
            .any(|g| g.host_path.as_path() == Path::new(r"C:\Windows\System32")),
        "stale System32 auto mapping must be dropped: {grants:?}"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_policy_blocks_and_allows_udp_loopback() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-udp", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let socket = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    let port = socket.local_addr().unwrap().port();
    socket.set_nonblocking(true).unwrap();
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let script = format!(
        "try{{$b=[Text.Encoding]::ASCII.GetBytes('udp-probe'); \
         $ep=New-Object Net.IPEndPoint -ArgumentList ([Net.IPAddress]::Parse('127.0.0.1')),{port}; \
         $u=New-Object Net.Sockets.UdpClient; \
         $u.Send($b,$b.Length,$ep)|Out-Null; $u.Close()}}catch{{}}"
    );
    let spec = StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));
    let probe = |api: &Isobox, id: &BoxId| -> bool {
        api.start_session(id, &spec).unwrap().wait();
        let deadline = Instant::now() + Duration::from_millis(500);
        let mut buf = [0u8; 64];
        loop {
            match socket.recv_from(&mut buf) {
                Ok(_) => return true,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return false;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => return false,
            }
        }
    };

    assert!(
        probe(&api, &rec.id),
        "allow-all should permit a loopback UDP datagram"
    );
    api.save_policy(
        &rec.id,
        &Policy {
            network: NetworkPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: Vec::new(),
                domains: Vec::new(),
                inbound: Default::default(),
            },
            ..Policy::default()
        },
    )
    .unwrap();
    assert!(
        !probe(&api, &rec.id),
        "deny-all must block loopback UDP datagrams"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn mapping_access_can_switch_between_read_write_and_read_only() {
    require_admin();
    let tmp = TempRoot::in_dir(PathBuf::from(r"C:\ProgramData"));
    let api = Isobox::with_helper(&tmp.0, helper());
    let shared = tmp.0.join("shared-toggle");
    std::fs::create_dir_all(&shared).unwrap();
    let mapping = |access| Policy {
        mappings: vec![Mapping {
            host_path: shared.clone(),
            access,
        }],
        ..Policy::default()
    };
    let rec = api
        .create_box("os-test-toggle", &mapping(MappingAccess::ReadWrite))
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let write = |name: &str| {
        StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
            r#"/C echo {name}> "{}\{name}.txt""#,
            shared.display()
        ))
    };
    api.start_session(&rec.id, &write("one")).unwrap().wait();
    assert!(shared.join("one.txt").is_file());

    api.save_policy(&rec.id, &mapping(MappingAccess::ReadOnly))
        .unwrap();
    api.start_session(&rec.id, &write("two")).unwrap().wait();
    assert!(
        !shared.join("two.txt").exists(),
        "switching to read-only must deny writes"
    );
    let read_spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(format!(
        r#"/C type "{}\one.txt" > "%USERPROFILE%\read.txt""#,
        shared.display()
    ));
    api.start_session(&rec.id, &read_spec).unwrap().wait();
    assert!(
        std::fs::read_to_string(profile.join("read.txt"))
            .unwrap_or_default()
            .contains("one"),
        "read-only mapping must still allow reads"
    );

    api.save_policy(&rec.id, &mapping(MappingAccess::ReadWrite))
        .unwrap();
    api.start_session(&rec.id, &write("three")).unwrap().wait();
    assert!(
        shared.join("three.txt").is_file(),
        "switching back to read-write must allow writes again"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn restore_snapshot_keeps_profile_usable_for_next_session() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-restore-acl", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let write = |name: &str| {
        StartSpec::new(r"C:\Windows\System32\cmd.exe")
            .args(format!(r#"/C echo {name}> "%USERPROFILE%\{name}.txt""#))
    };
    api.start_session(&rec.id, &write("alpha")).unwrap().wait();
    api.create_snapshot(&rec.id, "s1").unwrap();
    api.start_session(&rec.id, &write("changed"))
        .unwrap()
        .wait();
    assert!(profile.join("changed.txt").is_file());

    api.restore_snapshot(&rec.id, "s1").unwrap();
    assert!(profile.join("alpha.txt").is_file());
    assert!(!profile.join("changed.txt").exists());

    api.start_session(&rec.id, &write("after")).unwrap().wait();
    assert!(
        profile.join("after.txt").is_file(),
        "session after atomic restore must still write into the box profile"
    );
    assert!(
        !PathBuf::from(r"C:\Users").join(rec.id.as_str()).exists(),
        "restore must keep the profile inside the box"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

struct ChildGuard(std::process::Child);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Re-executed test entry used by `host_process_crash_kills_sandbox_tree`:
/// starts a long-running sandbox session and reports its root PID, then
/// sleeps until the parent kills this host process.
#[test]
fn host_crash_child_entry() {
    let Ok(ready) = std::env::var("ISOBOX_CHILD_READY") else {
        return;
    };
    let root = PathBuf::from(std::env::var("ISOBOX_CHILD_ROOT").unwrap());
    let id = BoxId::parse(&std::env::var("ISOBOX_CHILD_BOX").unwrap()).unwrap();
    let api = Isobox::with_helper(&root, helper());
    let spec =
        StartSpec::new(r"C:\Windows\System32\cmd.exe").args(r#"/C ping -n 60 127.0.0.1 >nul"#);
    let session = api.start_session(&id, &spec).unwrap();
    std::fs::write(&ready, session.pid().to_string()).unwrap();
    std::thread::sleep(Duration::from_secs(60));
}

#[test]
fn host_process_crash_kills_sandbox_tree() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-crash", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let ready = tmp.0.join("child-root.pid");

    let child = ChildGuard(
        std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "host_crash_child_entry",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("ISOBOX_CHILD_READY", &ready)
            .env("ISOBOX_CHILD_ROOT", &tmp.0)
            .env("ISOBOX_CHILD_BOX", rec.id.as_str())
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );
    let deadline = Instant::now() + Duration::from_secs(30);
    while !ready.is_file() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(ready.is_file(), "child host did not start a session");
    let root_pid: u32 = std::fs::read_to_string(&ready)
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        isobox::platform::process::exe_path(root_pid).is_some(),
        "sandbox root process {root_pid} should be alive before crash"
    );

    drop(child);
    let deadline = Instant::now() + Duration::from_secs(10);
    while Instant::now() < deadline {
        if isobox::platform::process::exe_path(root_pid).is_none() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(
        isobox::platform::process::exe_path(root_pid).is_none(),
        "job kill-on-close must terminate sandbox processes when the host dies"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_domain_allowlist_permits_resolved_host_and_blocks_other_ips() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-domain-net", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());

    let probe = |target: &str| -> bool {
        let listener = TcpListener::bind((target, 0)).unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();
        let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
        let spec = StartSpec::new(ps).args(format!(
            "-NoProfile -Command \"$c=New-Object Net.Sockets.TcpClient;try{{$c.Connect('{target}',{port});exit 0}}catch{{exit 1}}\""
        ));
        api.start_session(&rec.id, &spec).unwrap().wait();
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
    };

    assert!(probe("127.0.0.1"), "allow-all must permit 127.0.0.1");
    assert!(probe("127.0.0.2"), "allow-all must permit 127.0.0.2");

    let policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::AllowList,
            cidrs: vec![],
            domains: vec!["localhost".to_string()],
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &policy).unwrap();
    assert!(
        probe("127.0.0.1"),
        "domain localhost must permit its resolved address 127.0.0.1"
    );
    assert!(
        !probe("127.0.0.2"),
        "domain allowlist must block another address in 127.0.0.0/8"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_inbound_policy_blocks_and_allows_host_connection() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api
        .create_box("os-test-inbound-net", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";

    let probe = |api: &Isobox, id: &BoxId| -> bool {
        let tmp = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let port = tmp.local_addr().unwrap().port();
        drop(tmp);
        let ready = profile.join("listen-ready.txt");
        let _ = std::fs::remove_file(&ready);
        let script = format!(
            "$l=[Net.Sockets.TcpListener]::new([Net.IPAddress]::Loopback,{port}); \
             $l.Start(); Set-Content -Path '{}' -Value 'ok'; Start-Sleep -Seconds 30",
            ready.display()
        );
        let spec =
            StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));
        let session = api.start_session(id, &spec).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        while !ready.is_file() && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        let ready_ok = ready.is_file();
        let connected = if ready_ok {
            let addr = std::net::SocketAddr::from(([127, 0, 0, 1], port));
            std::net::TcpStream::connect_timeout(&addr, Duration::from_millis(800)).is_ok()
        } else {
            false
        };
        let _ = session.stop();
        session.wait();
        let _ = std::fs::remove_file(&ready);
        assert!(ready_ok, "sandbox listener did not become ready");
        connected
    };

    assert!(
        probe(&api, &rec.id),
        "default inbound allow-all must permit host connection to sandbox listener"
    );

    let deny = Policy {
        network: NetworkPolicy {
            inbound: InboundPolicy {
                mode: NetworkMode::DenyAll,
                cidrs: vec![],
            },
            ..NetworkPolicy::default()
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &deny).unwrap();
    assert!(
        !probe(&api, &rec.id),
        "inbound deny-all must block host connection to sandbox listener"
    );

    let allow_loopback = Policy {
        network: NetworkPolicy {
            inbound: InboundPolicy {
                mode: NetworkMode::AllowList,
                cidrs: vec!["127.0.0.0/8".parse().unwrap()],
            },
            ..NetworkPolicy::default()
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &allow_loopback).unwrap();
    assert!(
        probe(&api, &rec.id),
        "inbound allow-list containing loopback must permit host connection"
    );

    let allow_other = Policy {
        network: NetworkPolicy {
            inbound: InboundPolicy {
                mode: NetworkMode::AllowList,
                cidrs: vec!["10.0.0.0/8".parse().unwrap()],
            },
            ..NetworkPolicy::default()
        },
        ..Policy::default()
    };
    api.save_policy(&rec.id, &allow_other).unwrap();
    assert!(
        !probe(&api, &rec.id),
        "inbound allow-list without loopback must block host connection"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

struct RegKeyGuard(String);

impl Drop for RegKeyGuard {
    fn drop(&mut self) {
        let _ = std::process::Command::new("reg.exe")
            .args(["delete", &self.0, "/f"])
            .output();
    }
}

fn reg_query_value(key: &str) -> String {
    let out = std::process::Command::new("reg.exe")
        .args(["query", key, "/v", "data"])
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn registry_mapping_enforces_access_switch_and_revocation() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let key = format!(r"HKLM\SOFTWARE\isobox-os-test-reg-{}", BoxId::generate());
    let _reg_guard = RegKeyGuard(key.clone());
    for args in [
        vec!["add", key.as_str(), "/f"],
        vec![
            "add",
            key.as_str(),
            "/v",
            "data",
            "/t",
            "REG_SZ",
            "/d",
            "initial",
            "/f",
        ],
    ] {
        let out = std::process::Command::new("reg.exe")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "setup reg.exe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let policy = |access: Option<MappingAccess>| Policy {
        registry_mappings: access
            .map(|access| {
                vec![RegistryMapping {
                    key: key.clone(),
                    access,
                }]
            })
            .unwrap_or_default(),
        ..Policy::default()
    };
    let rec = api
        .create_box("os-test-registry", &policy(Some(MappingAccess::ReadWrite)))
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    assert!(
        !registry_sid_has_ace(&key, &sid).unwrap(),
        "ACE must not exist before a session grants the mapping"
    );

    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let registry_path = format!(
        "Registry::HKEY_LOCAL_MACHINE\\{}",
        key.strip_prefix("HKLM\\").unwrap()
    );
    let run_probe = |value: &str| -> (String, String) {
        for name in ["read.txt", "write.txt"] {
            let _ = std::fs::remove_file(profile.join(name));
        }
        let script = format!(
            "try {{ Set-ItemProperty -Path '{registry_path}' -Name data -Value '{value}' -ErrorAction Stop; \
             Set-Content (Join-Path $env:USERPROFILE 'write.txt') 'OK' }} \
             catch {{ Set-Content (Join-Path $env:USERPROFILE 'write.txt') 'DENIED' }}; \
             try {{ $v = (Get-ItemProperty -Path '{registry_path}' -Name data -ErrorAction Stop).data; \
             Set-Content (Join-Path $env:USERPROFILE 'read.txt') $v }} \
             catch {{ Set-Content (Join-Path $env:USERPROFILE 'read.txt') 'DENIED' }}"
        );
        let spec =
            StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));
        api.start_session(&rec.id, &spec).unwrap().wait();
        (
            std::fs::read_to_string(profile.join("read.txt"))
                .unwrap_or_default()
                .trim()
                .to_string(),
            std::fs::read_to_string(profile.join("write.txt"))
                .unwrap_or_default()
                .trim()
                .to_string(),
        )
    };

    let (read, write) = run_probe("rw-value");
    assert_eq!(write, "OK", "read-write registry mapping must allow writes");
    assert_eq!(read, "rw-value", "read-write mapping must allow reads");
    assert!(
        reg_query_value(&key).contains("rw-value"),
        "host value must reflect the sandbox write"
    );
    assert!(registry_sid_has_ace(&key, &sid).unwrap());

    api.save_policy(&rec.id, &policy(Some(MappingAccess::ReadOnly)))
        .unwrap();
    let (read, write) = run_probe("ro-bad");
    assert_eq!(
        write, "DENIED",
        "read-only registry mapping must deny writes"
    );
    assert_eq!(read, "rw-value", "read-only mapping must still allow reads");
    let host_value = reg_query_value(&key);
    assert!(
        host_value.contains("rw-value") && !host_value.contains("ro-bad"),
        "denied sandbox write must not change the host value: {host_value}"
    );

    api.save_policy(&rec.id, &policy(None)).unwrap();
    let (_read, write) = run_probe("none-bad");
    assert_eq!(
        write, "DENIED",
        "unmapped registry keys must deny the sandbox writes"
    );
    assert!(
        !registry_sid_has_ace(&key, &sid).unwrap(),
        "removing the mapping must revoke the explicit ACE on next session"
    );
    assert!(reg_query_value(&key).contains("rw-value"));

    api.save_policy(&rec.id, &policy(Some(MappingAccess::ReadOnly)))
        .unwrap();
    let (read, write) = run_probe("ro-bad-2");
    assert_eq!(read, "rw-value");
    assert_eq!(write, "DENIED");

    api.save_policy(&rec.id, &policy(Some(MappingAccess::ReadWrite)))
        .unwrap();
    let (read, write) = run_probe("rw-final");
    assert_eq!(read, "rw-final");
    assert_eq!(write, "OK");
    assert!(registry_sid_has_ace(&key, &sid).unwrap());

    api.delete_box(&rec.id).unwrap();
    assert!(
        !registry_sid_has_ace(&key, &sid).unwrap(),
        "deleting the box must revoke its registry ACE"
    );
    guard.disarm();
}

#[test]
fn registry_read_only_denies_inherited_group_write() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let key = format!(
        r"HKLM\SOFTWARE\isobox-os-test-reg-group-{}",
        BoxId::generate()
    );
    let _reg_guard = RegKeyGuard(key.clone());
    for args in [
        vec!["add", key.as_str(), "/f"],
        vec![
            "add",
            key.as_str(),
            "/v",
            "data",
            "/t",
            "REG_SZ",
            "/d",
            "initial",
            "/f",
        ],
    ] {
        let out = std::process::Command::new("reg.exe")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "setup reg.exe failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    // Give the built-in Users group write access, as some HKLM keys do.
    // The sandbox account is a member, so read-only must install an explicit
    // deny ACE for the sandbox SID to override the group allowance.
    registry_acl_grant_sid(&key, "S-1-5-32-545", MappingAccess::ReadWrite).unwrap();

    let policy = Policy {
        registry_mappings: vec![RegistryMapping {
            key: key.clone(),
            access: MappingAccess::ReadOnly,
        }],
        ..Policy::default()
    };
    let rec = api.create_box("os-test-registry-group", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let ps = r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe";
    let registry_path = format!(
        "Registry::HKEY_LOCAL_MACHINE\\{}",
        key.strip_prefix("HKLM\\").unwrap()
    );
    let run_probe = |value: &str| -> (String, String) {
        for name in ["read.txt", "write.txt"] {
            let _ = std::fs::remove_file(profile.join(name));
        }
        let script = format!(
            "try {{ Set-ItemProperty -Path '{registry_path}' -Name data -Value '{value}' -ErrorAction Stop; \
             Set-Content (Join-Path $env:USERPROFILE 'write.txt') 'OK' }} \
             catch {{ Set-Content (Join-Path $env:USERPROFILE 'write.txt') 'DENIED' }}; \
             try {{ $v = (Get-ItemProperty -Path '{registry_path}' -Name data -ErrorAction Stop).data; \
             Set-Content (Join-Path $env:USERPROFILE 'read.txt') $v }} \
             catch {{ Set-Content (Join-Path $env:USERPROFILE 'read.txt') 'DENIED' }}"
        );
        let spec =
            StartSpec::new(ps).args(format!("-NoProfile -NonInteractive -Command \"{script}\""));
        api.start_session(&rec.id, &spec).unwrap().wait();
        (
            std::fs::read_to_string(profile.join("read.txt"))
                .unwrap_or_default()
                .trim()
                .to_string(),
            std::fs::read_to_string(profile.join("write.txt"))
                .unwrap_or_default()
                .trim()
                .to_string(),
        )
    };

    let (read, write) = run_probe("ro-group-bad");
    assert_eq!(read, "initial");
    assert_eq!(
        write, "DENIED",
        "read-only mapping must override inherited group write access"
    );
    assert!(
        registry_sid_has_ace(&key, &sid).unwrap(),
        "read-only must install an explicit deny ACE when groups grant write"
    );
    assert!(reg_query_value(&key).contains("initial"));

    api.save_policy(&rec.id, &Policy::default()).unwrap();
    let (read, write) = run_probe("baseline-ok");
    assert_eq!(
        write, "OK",
        "revoking the mapping must restore the host's baseline group access"
    );
    assert_eq!(read, "baseline-ok");
    assert!(!registry_sid_has_ace(&key, &sid).unwrap());
    assert!(reg_query_value(&key).contains("baseline-ok"));

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

unsafe fn c_take_string(value: *mut std::ffi::c_char) -> String {
    assert!(!value.is_null(), "expected allocated C ABI string");
    let text = unsafe { CStr::from_ptr(value) }
        .to_str()
        .unwrap()
        .to_owned();
    unsafe { isobox_string_free(value) };
    text
}

#[test]
fn c_abi_creates_runs_stops_and_deletes_real_box() {
    require_admin();
    let tmp = TempRoot::new();
    let previous_helper = std::env::var_os("ISOBOX_HELPER");
    unsafe {
        std::env::set_var("ISOBOX_HELPER", env!("CARGO_BIN_EXE_isobox-helper"));
    }
    let root = CString::new(tmp.0.to_str().unwrap()).unwrap();
    let mut err = ptr::null_mut();
    let handle = unsafe { isobox_open(root.as_ptr(), &mut err) };
    assert!(!handle.is_null(), "isobox_open failed: {}", unsafe {
        c_take_string(err)
    });
    let mut err = ptr::null_mut();
    let sub = unsafe { isobox_subscribe(handle, &mut err) };
    assert!(!sub.is_null(), "isobox_subscribe failed: {}", unsafe {
        c_take_string(err)
    });

    let name = CString::new("os-test-c-abi").unwrap();
    let mut out_id = ptr::null_mut();
    let mut err = ptr::null_mut();
    let status =
        unsafe { isobox_create_box(handle, name.as_ptr(), ptr::null(), &mut out_id, &mut err) };
    assert_eq!(status, ISOBOX_OK, "isobox_create_box failed: {}", unsafe {
        c_take_string(err)
    });
    let id_text = unsafe { c_take_string(out_id) };
    let id = BoxId::parse(&id_text).unwrap();
    let guard_api = Isobox::with_helper(&tmp.0, helper());
    let mut guard = BoxGuard::new(&guard_api, id.clone());
    let id_c = CString::new(id_text).unwrap();

    let exe = CString::new(r"C:\Windows\System32\cmd.exe").unwrap();
    let args = CString::new("/C ping -n 30 127.0.0.1 >nul").unwrap();
    let mut err = ptr::null_mut();
    let session = unsafe {
        isobox_start_session(
            handle,
            id_c.as_ptr(),
            exe.as_ptr(),
            args.as_ptr(),
            ptr::null(),
            &mut err,
        )
    };
    assert!(
        !session.is_null(),
        "isobox_start_session failed: {}",
        unsafe { c_take_string(err) }
    );
    let pid = unsafe { isobox_session_pid(session) };
    assert!(pid > 0);
    std::thread::sleep(Duration::from_millis(200));
    let mut err = ptr::null_mut();
    let status = unsafe { isobox_session_stop(session, &mut err) };
    assert_eq!(
        status,
        ISOBOX_OK,
        "isobox_session_stop failed: {}",
        unsafe { c_take_string(err) }
    );
    let mut err = ptr::null_mut();
    let status = unsafe { isobox_session_wait(session, &mut err) };
    assert_eq!(
        status,
        ISOBOX_OK,
        "isobox_session_wait failed: {}",
        unsafe { c_take_string(err) }
    );
    assert_eq!(unsafe { isobox_session_pid(session) }, pid);
    unsafe { isobox_session_free(session) };

    let deadline = Instant::now() + Duration::from_secs(10);
    let mut saw_session_end = false;
    while Instant::now() < deadline {
        let mut out = ptr::null_mut();
        let mut err = ptr::null_mut();
        let status = unsafe { isobox_subscription_next_json(sub, 200, &mut out, &mut err) };
        if status == ISOBOX_OK {
            let event: serde_json::Value =
                serde_json::from_str(&unsafe { c_take_string(out) }).unwrap();
            if event["kind"]["type"] == "session-ended" {
                saw_session_end = true;
                break;
            }
        } else if status == ISOBOX_TIMEOUT {
            continue;
        } else {
            panic!("subscription failed: {}", unsafe { c_take_string(err) });
        }
    }
    assert!(saw_session_end, "session-ended event was not delivered");

    let mut err = ptr::null_mut();
    let status = unsafe { isobox_delete_box(handle, id_c.as_ptr(), &mut err) };
    assert_eq!(status, ISOBOX_OK, "isobox_delete_box failed: {}", unsafe {
        c_take_string(err)
    });
    guard.disarm();
    unsafe {
        isobox_subscription_free(sub);
        isobox_close(handle);
    }
    match previous_helper {
        Some(value) => unsafe { std::env::set_var("ISOBOX_HELPER", value) },
        None => unsafe { std::env::remove_var("ISOBOX_HELPER") },
    }
}

#[test]
fn sandbox_account_cannot_create_windows_service() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let rec = api.create_box("os-test-svc", &Policy::default()).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let profile = api.store().layout().profile_dir(&rec.id);

    let spec = StartSpec::new(r"C:\Windows\System32\cmd.exe").args(
        r#"/C sc.exe create isobox-os-test-svc binPath= "C:\Windows\System32\cmd.exe" start= demand > "%USERPROFILE%\svc.txt" 2>&1"#,
    );
    api.start_session(&rec.id, &spec).unwrap().wait();

    let query = std::process::Command::new("sc.exe")
        .args(["query", "isobox-os-test-svc"])
        .output()
        .unwrap();
    if query.status.success() {
        let _ = std::process::Command::new("sc.exe")
            .args(["delete", "isobox-os-test-svc"])
            .output();
        let log = std::fs::read_to_string(profile.join("svc.txt")).unwrap_or_default();
        panic!("sandbox must not be able to create a Windows service; sc output: {log}");
    }
    assert!(
        !query.status.success(),
        "service must not exist after sandbox create attempt"
    );

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

struct DirGuard(PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct FirewallRuleGuard(String);

impl Drop for FirewallRuleGuard {
    fn drop(&mut self) {
        let name = format!("name={}", self.0);
        let _ = std::process::Command::new("netsh")
            .args(["advfirewall", "firewall", "delete", "rule", name.as_str()])
            .status();
    }
}

#[test]
fn real_box_virtualizes_unmapped_writes_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    // Simulate an ordinary host directory: readable by the sandbox account
    // but not writable, and not explicitly mapped in the box policy.
    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-host-{}",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let existing = host.join("existing.txt");
    std::fs::write(&existing, "host-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    // Stage the GUI-subsystem probe outside the box so the sandbox account
    // can execute it without a console window (works in headless VM sessions).
    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-os-{}",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };

    run_probe(format!(
        "write \"{}\" \"sandbox-write\"",
        existing.display()
    ));
    let new_host = host.join("new.txt");
    run_probe(format!("write \"{}\" \"new-virtual\"", new_host.display()));
    let readback_path = profile.join("readback.txt");
    run_probe(format!(
        "read-to \"{}\" \"{}\"",
        existing.display(),
        readback_path.display()
    ));
    assert_eq!(
        std::fs::read_to_string(&readback_path).unwrap_or_default(),
        "sandbox-write"
    );
    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "host-original");
    assert!(!new_host.exists(), "host must not receive new file");
    let host_rel = host.strip_prefix(r"C:\").unwrap();
    let v_existing = virtual_root.join("C").join(host_rel).join("existing.txt");
    let v_new = virtual_root.join("C").join(host_rel).join("new.txt");
    assert!(v_existing.is_file(), "missing {}", v_existing.display());
    assert!(
        std::fs::read_to_string(&v_existing)
            .unwrap()
            .contains("sandbox-write")
    );
    assert!(v_new.is_file(), "missing {}", v_new.display());
    assert!(
        isobox::helper_ops::sid_has_ace(&virtual_root, &sid).unwrap(),
        "virtual store must grant sandbox account access"
    );

    let delprobe = profile.join("delprobe.txt");
    run_probe(format!(
        "delete-probe \"{}\" \"{}\"",
        existing.display(),
        delprobe.display()
    ));
    assert_eq!(
        std::fs::read_to_string(&delprobe).unwrap_or_default(),
        "GONE"
    );
    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "host-original");
    assert!(!v_existing.exists(), "virtual file must be removed");
    let tombstone = virtual_root
        .join(".tombstones")
        .join("C")
        .join(host_rel)
        .join("existing.txt");
    assert!(tombstone.is_file(), "missing {}", tombstone.display());
    println!("SUMMARY|real-box-virtualize|ok");

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_rename_and_directory_delete_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-rename-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-rename-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let src = host.join("src.txt");
    std::fs::write(&src, "host-rename-content").unwrap();
    let hostdir = host.join("hostdir");
    std::fs::create_dir_all(&hostdir).unwrap();
    std::fs::write(hostdir.join("inner.txt"), "host-dir-inner").unwrap();
    let hostdel = host.join("host-del");
    std::fs::create_dir_all(&hostdel).unwrap();
    std::fs::write(hostdel.join("inner.txt"), "host-del-inner").unwrap();
    let host_empty = host.join("host-empty");
    std::fs::create_dir_all(&host_empty).unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-rename-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };
    let list_sandbox = |path: &Path, out_name: &str| -> String {
        action(
            format!(
                "list \"{}\" \"{}\"",
                path.display(),
                profile.join(out_name).display()
            ),
            out_name,
        )
    };
    let host_rel = host.strip_prefix(r"C:\").unwrap().to_path_buf();
    let v_rel = virtual_root.join("C").join(&host_rel);
    let t_rel = virtual_root.join(".tombstones").join("C").join(&host_rel);

    // Rename of an unmapped host file: virtual target gets a copy, host stays intact.
    let renamed = host.join("renamed.txt");
    let rename_result = action(
        format!(
            "rename \"{}\" \"{}\" \"{}\"",
            src.display(),
            renamed.display(),
            profile.join("rename1.txt").display()
        ),
        "rename1.txt",
    );
    assert_eq!(rename_result, "ok");
    assert_eq!(
        read_sandbox(&renamed, "read-renamed.txt").as_deref(),
        Some("host-rename-content")
    );
    assert!(
        read_sandbox(&src, "read-src.txt").is_none(),
        "renamed source must be hidden from the sandbox"
    );
    assert_eq!(
        std::fs::read_to_string(&src).unwrap(),
        "host-rename-content"
    );
    assert!(!renamed.exists(), "host must not gain the rename target");
    assert_eq!(
        std::fs::read_to_string(v_rel.join("renamed.txt")).unwrap(),
        "host-rename-content"
    );
    assert!(t_rel.join("src.txt").exists(), "missing source tombstone");

    // Rename of an unmapped host directory: recursive copy-up into virtual store.
    let hostdir_renamed = host.join("hostdir-renamed");
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                hostdir.display(),
                hostdir_renamed.display(),
                profile.join("rename2.txt").display()
            ),
            "rename2.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&hostdir_renamed.join("inner.txt"), "read-dir-renamed.txt").as_deref(),
        Some("host-dir-inner")
    );
    assert!(read_sandbox(&hostdir.join("inner.txt"), "read-dir-old.txt").is_none());
    assert_eq!(
        std::fs::read_to_string(hostdir.join("inner.txt")).unwrap(),
        "host-dir-inner"
    );
    assert!(!hostdir_renamed.exists());
    assert_eq!(
        std::fs::read_to_string(v_rel.join("hostdir-renamed").join("inner.txt")).unwrap(),
        "host-dir-inner"
    );
    assert!(
        t_rel.join("hostdir").exists(),
        "missing directory tombstone"
    );

    // Rename of a purely virtual file within the virtual store.
    let virt_new = host.join("virt-new.txt");
    let virt_moved = host.join("virt-moved.txt");
    run_probe(format!(
        "write \"{}\" \"virtual-rename-content\"",
        virt_new.display()
    ));
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                virt_new.display(),
                virt_moved.display(),
                profile.join("rename3.txt").display()
            ),
            "rename3.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&virt_moved, "read-virt-moved.txt").as_deref(),
        Some("virtual-rename-content")
    );
    assert!(read_sandbox(&virt_new, "read-virt-old.txt").is_none());
    assert!(!virt_new.exists());
    assert!(!virt_moved.exists());
    assert_eq!(
        std::fs::read_to_string(v_rel.join("virt-moved.txt")).unwrap(),
        "virtual-rename-content"
    );

    // Directory delete virtualizes by hiding the host directory via a tombstone.
    assert_eq!(
        action(
            format!(
                "rmdir \"{}\" \"{}\"",
                hostdel.display(),
                profile.join("rmdir1.txt").display()
            ),
            "rmdir1.txt"
        ),
        "ok"
    );
    let listing = list_sandbox(&host, "list-after-delete.txt");
    assert!(!listing.lines().any(|name| name == "host-del"), "{listing}");
    assert_eq!(
        std::fs::read_to_string(hostdel.join("inner.txt")).unwrap(),
        "host-del-inner"
    );
    assert!(t_rel.join("host-del").exists());
    assert_eq!(
        action(
            format!(
                "rmdir \"{}\" \"{}\"",
                host_empty.display(),
                profile.join("rmdir2.txt").display()
            ),
            "rmdir2.txt"
        ),
        "ok"
    );
    assert!(host_empty.is_dir());
    let listing = list_sandbox(&host, "list-after-empty.txt");
    assert!(
        !listing.lines().any(|name| name == "host-empty"),
        "{listing}"
    );
    assert!(t_rel.join("host-empty").exists());

    // Virtual directory delete removes the virtual directory only.
    let vdir = host.join("vdir");
    assert_eq!(
        action(
            format!(
                "mkdir \"{}\" \"{}\"",
                vdir.display(),
                profile.join("mkdir1.txt").display()
            ),
            "mkdir1.txt"
        ),
        "ok"
    );
    run_probe(format!(
        "write \"{}\" \"vdir-content\"",
        vdir.join("inside.txt").display()
    ));
    let virt_for_dir = host.join("virt-for-dir.txt");
    run_probe(format!(
        "write \"{}\" \"virt-dir-rename-content\"",
        virt_for_dir.display()
    ));
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                virt_for_dir.display(),
                vdir.join("moved.txt").display(),
                profile.join("rename4.txt").display()
            ),
            "rename4.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&vdir.join("moved.txt"), "read-vdir-moved.txt").as_deref(),
        Some("virt-dir-rename-content")
    );
    assert!(read_sandbox(&virt_for_dir, "read-virt-for-dir-old.txt").is_none());
    assert!(!virt_for_dir.exists());
    assert_eq!(
        std::fs::read_to_string(v_rel.join("vdir").join("moved.txt")).unwrap(),
        "virt-dir-rename-content"
    );
    assert_ne!(
        action(
            format!(
                "rmdir \"{}\" \"{}\"",
                vdir.display(),
                profile.join("rmdir3.txt").display()
            ),
            "rmdir3.txt"
        ),
        "ok",
        "non-empty virtual directory deletion must fail"
    );
    let _ = std::fs::remove_file(profile.join("del-vdir.txt"));
    run_probe(format!(
        "delete-probe \"{}\" \"{}\"",
        vdir.join("inside.txt").display(),
        profile.join("del-vdir.txt").display()
    ));
    let _ = std::fs::remove_file(profile.join("del-vdir-moved.txt"));
    run_probe(format!(
        "delete-probe \"{}\" \"{}\"",
        vdir.join("moved.txt").display(),
        profile.join("del-vdir-moved.txt").display()
    ));
    assert_eq!(
        action(
            format!(
                "rmdir \"{}\" \"{}\"",
                vdir.display(),
                profile.join("rmdir4.txt").display()
            ),
            "rmdir4.txt"
        ),
        "ok"
    );
    assert!(!vdir.exists(), "host must not have the virtual directory");
    let listing = list_sandbox(&host, "list-after-vdir.txt");
    assert!(!listing.lines().any(|name| name == "vdir"), "{listing}");

    println!("SUMMARY|real-box-rename-delete|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_delete_recreate_and_replace_semantics_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-edge-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-edge-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    std::fs::write(host.join("recreate.txt"), "host-old").unwrap();
    let recreated_dir = host.join("recreated-dir");
    std::fs::create_dir_all(&recreated_dir).unwrap();
    std::fs::write(recreated_dir.join("host-child.txt"), "host-child").unwrap();
    std::fs::write(host.join("src2.txt"), "src2-content").unwrap();
    std::fs::write(host.join("target2.txt"), "target2-host").unwrap();
    std::fs::write(host.join("file-over-dir.txt"), "file-content").unwrap();
    let target_dir = host.join("target-dir");
    std::fs::create_dir_all(&target_dir).unwrap();
    std::fs::write(target_dir.join("old.txt"), "old-target").unwrap();
    let replace_dir_src = host.join("replace-dir-src");
    std::fs::create_dir_all(&replace_dir_src).unwrap();
    std::fs::write(replace_dir_src.join("src.txt"), "dir-src").unwrap();
    let replace_dir_target = host.join("replace-dir-target");
    std::fs::create_dir_all(&replace_dir_target).unwrap();
    std::fs::write(replace_dir_target.join("dst.txt"), "dir-dst").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-edge-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };
    let list_sandbox = |path: &Path, out_name: &str| -> String {
        action(
            format!(
                "list \"{}\" \"{}\"",
                path.display(),
                profile.join(out_name).display()
            ),
            out_name,
        )
    };
    let host_rel = host.strip_prefix(r"C:\").unwrap().to_path_buf();
    let v_rel = virtual_root.join("C").join(&host_rel);
    let t_rel = virtual_root.join(".tombstones").join("C").join(&host_rel);

    // Deleting a host file then recreating the same path shows the virtual file
    // once and keeps the host file hidden and unchanged.
    let recreate = host.join("recreate.txt");
    run_probe(format!(
        "delete-probe \"{}\" \"{}\"",
        recreate.display(),
        profile.join("del-recreate.txt").display()
    ));
    assert_eq!(
        std::fs::read_to_string(profile.join("del-recreate.txt"))
            .unwrap_or_default()
            .trim(),
        "GONE"
    );
    assert_eq!(std::fs::read_to_string(&recreate).unwrap(), "host-old");
    assert!(t_rel.join("recreate.txt").exists());
    run_probe(format!("write \"{}\" \"sandbox-new\"", recreate.display()));
    assert_eq!(
        read_sandbox(&recreate, "read-recreated-file.txt").as_deref(),
        Some("sandbox-new")
    );
    assert_eq!(std::fs::read_to_string(&recreate).unwrap(), "host-old");
    let listing = list_sandbox(&host, "list-after-recreate-file.txt");
    assert_eq!(
        listing
            .lines()
            .filter(|name| *name == "recreate.txt")
            .count(),
        1,
        "{listing}"
    );
    assert_eq!(
        std::fs::read_to_string(v_rel.join("recreate.txt")).unwrap(),
        "sandbox-new"
    );

    // Recreating a deleted host directory as a virtual directory must not merge
    // the old host directory children back into the sandbox view.
    assert_eq!(
        action(
            format!(
                "rmdir \"{}\" \"{}\"",
                recreated_dir.display(),
                profile.join("rmdir-recreated.txt").display()
            ),
            "rmdir-recreated.txt"
        ),
        "ok"
    );
    assert!(recreated_dir.join("host-child.txt").is_file());
    assert_eq!(
        action(
            format!(
                "mkdir \"{}\" \"{}\"",
                recreated_dir.display(),
                profile.join("mkdir-recreated.txt").display()
            ),
            "mkdir-recreated.txt"
        ),
        "ok"
    );
    let virt_child = recreated_dir.join("virt-child.txt");
    run_probe(format!("write \"{}\" \"virt-child\"", virt_child.display()));
    let dir_listing = list_sandbox(&recreated_dir, "list-recreated-dir.txt");
    assert_eq!(
        dir_listing.lines().collect::<Vec<_>>(),
        vec!["virt-child.txt"]
    );
    assert!(
        read_sandbox(
            &recreated_dir.join("host-child.txt"),
            "read-hidden-child.txt"
        )
        .is_none(),
        "host child of a recreated directory must stay hidden"
    );
    assert_eq!(
        read_sandbox(&virt_child, "read-virt-child.txt").as_deref(),
        Some("virt-child")
    );
    assert_eq!(
        std::fs::read_to_string(recreated_dir.join("host-child.txt")).unwrap(),
        "host-child"
    );
    assert!(!virt_child.exists());

    // Replacing an existing host file with a virtual rename must override the
    // sandbox view without modifying the host target.
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                host.join("src2.txt").display(),
                host.join("target2.txt").display(),
                profile.join("rename-replace.txt").display()
            ),
            "rename-replace.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&host.join("target2.txt"), "read-replaced-target.txt").as_deref(),
        Some("src2-content")
    );
    assert!(read_sandbox(&host.join("src2.txt"), "read-replaced-source.txt").is_none());
    assert_eq!(
        std::fs::read_to_string(host.join("src2.txt")).unwrap(),
        "src2-content"
    );
    assert_eq!(
        std::fs::read_to_string(host.join("target2.txt")).unwrap(),
        "target2-host"
    );
    assert_eq!(
        std::fs::read_to_string(v_rel.join("target2.txt")).unwrap(),
        "src2-content"
    );
    assert!(t_rel.join("src2.txt").exists());
    let listing = list_sandbox(&host, "list-after-replace.txt");
    assert_eq!(
        listing
            .lines()
            .filter(|name| *name == "target2.txt")
            .count(),
        1,
        "{listing}"
    );

    // Native MoveFileEx refuses replacing an existing directory with either a
    // file or another directory; virtualization must preserve that failure.
    let file_over_dir = host.join("file-over-dir.txt");
    let result = action(
        format!(
            "rename \"{}\" \"{}\" \"{}\"",
            file_over_dir.display(),
            target_dir.display(),
            profile.join("rename-file-over-dir.txt").display()
        ),
        "rename-file-over-dir.txt",
    );
    if result == "ok" {
        eprintln!(
            "EDGE-DBG v_target={} v_target_is_dir={} v_target_is_file={} host_target_dir={}",
            v_rel.join("target-dir").exists(),
            v_rel.join("target-dir").is_dir(),
            v_rel.join("target-dir").is_file(),
            target_dir.is_dir()
        );
    }
    assert_ne!(result, "ok", "file must not replace existing directory");
    assert_eq!(
        read_sandbox(&file_over_dir, "read-file-over-dir-src.txt").as_deref(),
        Some("file-content")
    );
    assert_eq!(
        read_sandbox(&target_dir.join("old.txt"), "read-file-over-dir-dst.txt").as_deref(),
        Some("old-target")
    );
    let result = action(
        format!(
            "rename \"{}\" \"{}\" \"{}\"",
            replace_dir_src.display(),
            replace_dir_target.display(),
            profile.join("rename-dir-over-dir.txt").display()
        ),
        "rename-dir-over-dir.txt",
    );
    assert_ne!(
        result, "ok",
        "directory must not replace existing directory"
    );
    assert_eq!(
        read_sandbox(
            &replace_dir_src.join("src.txt"),
            "read-dir-over-dir-src.txt"
        )
        .as_deref(),
        Some("dir-src")
    );
    assert_eq!(
        read_sandbox(
            &replace_dir_target.join("dst.txt"),
            "read-dir-over-dir-dst.txt"
        )
        .as_deref(),
        Some("dir-dst")
    );

    println!("SUMMARY|real-box-edge-semantics|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_rename_copyup_merge_semantics_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-copyup-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-copyup-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    let src = host.join("rename-src");
    let sub = src.join("sub");
    let recreated = src.join("recreated");
    std::fs::create_dir_all(&sub).unwrap();
    std::fs::create_dir_all(&recreated).unwrap();
    std::fs::write(src.join("keep.txt"), "host-keep").unwrap();
    std::fs::write(src.join("deleted.txt"), "host-deleted").unwrap();
    std::fs::write(src.join("override.txt"), "host-override").unwrap();
    std::fs::write(sub.join("normal.txt"), "host-sub-normal").unwrap();
    std::fs::write(sub.join("gone.txt"), "host-sub-gone").unwrap();
    std::fs::write(sub.join("over.txt"), "host-sub-over").unwrap();
    std::fs::write(recreated.join("host-only.txt"), "host-only").unwrap();
    std::fs::write(host.join("modified-src.txt"), "host-modified").unwrap();
    std::fs::write(host.join("recreated-src.txt"), "host-recreated-old").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-copyup-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let delete_file = |path: &Path, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "delete-probe \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };
    let list_sandbox = |path: &Path, out_name: &str| -> String {
        action(
            format!(
                "list \"{}\" \"{}\"",
                path.display(),
                profile.join(out_name).display()
            ),
            out_name,
        )
    };

    assert_eq!(
        delete_file(&src.join("deleted.txt"), "del-deleted.txt"),
        "GONE"
    );
    run_probe(format!(
        "write \"{}\" \"sandbox-override\"",
        src.join("override.txt").display()
    ));
    assert_eq!(
        delete_file(&sub.join("gone.txt"), "del-sub-gone.txt"),
        "GONE"
    );
    run_probe(format!(
        "write \"{}\" \"sandbox-sub-over\"",
        sub.join("over.txt").display()
    ));
    assert_eq!(
        action(
            format!(
                "rmdir \"{}\" \"{}\"",
                recreated.display(),
                profile.join("rmdir-recreated.txt").display()
            ),
            "rmdir-recreated.txt"
        ),
        "ok"
    );
    assert_eq!(
        action(
            format!(
                "mkdir \"{}\" \"{}\"",
                recreated.display(),
                profile.join("mkdir-recreated.txt").display()
            ),
            "mkdir-recreated.txt"
        ),
        "ok"
    );
    run_probe(format!(
        "write \"{}\" \"virt-child\"",
        recreated.join("virt.txt").display()
    ));
    run_probe(format!(
        "write \"{}\" \"sandbox-modified\"",
        host.join("modified-src.txt").display()
    ));
    assert_eq!(
        delete_file(&host.join("recreated-src.txt"), "del-recreated-src.txt"),
        "GONE"
    );
    run_probe(format!(
        "write \"{}\" \"sandbox-recreated\"",
        host.join("recreated-src.txt").display()
    ));

    let dst = host.join("rename-dst");
    let result = action(
        format!(
            "rename \"{}\" \"{}\" \"{}\"",
            src.display(),
            dst.display(),
            profile.join("rename-dir-merge.txt").display()
        ),
        "rename-dir-merge.txt",
    );
    assert_eq!(result, "ok", "directory rename should succeed");

    assert_eq!(
        std::fs::read_to_string(src.join("keep.txt")).unwrap(),
        "host-keep"
    );
    assert_eq!(
        std::fs::read_to_string(src.join("deleted.txt")).unwrap(),
        "host-deleted"
    );
    assert_eq!(
        std::fs::read_to_string(src.join("override.txt")).unwrap(),
        "host-override"
    );
    assert_eq!(
        std::fs::read_to_string(sub.join("gone.txt")).unwrap(),
        "host-sub-gone"
    );
    assert_eq!(
        std::fs::read_to_string(recreated.join("host-only.txt")).unwrap(),
        "host-only"
    );
    assert!(!dst.exists(), "rename destination must remain host-absent");

    assert_eq!(
        read_sandbox(&dst.join("keep.txt"), "read-copyup-keep.txt").as_deref(),
        Some("host-keep")
    );
    assert!(
        read_sandbox(&dst.join("deleted.txt"), "read-copyup-deleted.txt").is_none(),
        "tombstoned child must not be copied up"
    );
    assert_eq!(
        read_sandbox(&dst.join("override.txt"), "read-copyup-override.txt").as_deref(),
        Some("sandbox-override")
    );
    assert_eq!(
        read_sandbox(
            &dst.join("sub").join("normal.txt"),
            "read-copyup-sub-normal.txt"
        )
        .as_deref(),
        Some("host-sub-normal")
    );
    assert!(
        read_sandbox(
            &dst.join("sub").join("gone.txt"),
            "read-copyup-sub-gone.txt"
        )
        .is_none(),
        "nested tombstoned child must not be copied up"
    );
    assert_eq!(
        read_sandbox(
            &dst.join("sub").join("over.txt"),
            "read-copyup-sub-over.txt"
        )
        .as_deref(),
        Some("sandbox-sub-over")
    );
    assert_eq!(
        read_sandbox(
            &dst.join("recreated").join("virt.txt"),
            "read-copyup-recreated-virt.txt"
        )
        .as_deref(),
        Some("virt-child")
    );
    assert!(
        read_sandbox(
            &dst.join("recreated").join("host-only.txt"),
            "read-copyup-recreated-host.txt"
        )
        .is_none(),
        "recreated directory must keep old host children hidden after copy-up"
    );
    assert!(
        read_sandbox(&src.join("keep.txt"), "read-copyup-source-hidden.txt").is_none(),
        "renamed source directory must remain hidden"
    );
    assert_eq!(
        list_sandbox(&dst, "list-copyup-dst.txt"),
        "keep.txt\noverride.txt\nrecreated\nsub"
    );
    assert_eq!(
        list_sandbox(&dst.join("sub"), "list-copyup-sub.txt"),
        "normal.txt\nover.txt"
    );
    assert_eq!(
        list_sandbox(&dst.join("recreated"), "list-copyup-recreated.txt"),
        "virt.txt"
    );

    let modified_moved = host.join("modified-moved.txt");
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                host.join("modified-src.txt").display(),
                modified_moved.display(),
                profile.join("rename-modified-file.txt").display()
            ),
            "rename-modified-file.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&modified_moved, "read-modified-moved.txt").as_deref(),
        Some("sandbox-modified")
    );
    assert!(read_sandbox(&host.join("modified-src.txt"), "read-modified-src.txt").is_none());
    assert_eq!(
        std::fs::read_to_string(host.join("modified-src.txt")).unwrap(),
        "host-modified"
    );
    assert!(!modified_moved.exists());

    let recreated_moved = host.join("recreated-moved.txt");
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                host.join("recreated-src.txt").display(),
                recreated_moved.display(),
                profile.join("rename-recreated-file.txt").display()
            ),
            "rename-recreated-file.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&recreated_moved, "read-recreated-moved.txt").as_deref(),
        Some("sandbox-recreated")
    );
    assert!(read_sandbox(&host.join("recreated-src.txt"), "read-recreated-src.txt").is_none());
    assert_eq!(
        std::fs::read_to_string(host.join("recreated-src.txt")).unwrap(),
        "host-recreated-old"
    );
    assert!(!recreated_moved.exists());

    println!("SUMMARY|real-box-copyup-merge|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_blocks_reparse_and_hardlink_escapes_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-junction-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let target = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-junction-{}-target",
        std::process::id()
    ));
    let _target_guard = DirGuard(target.clone());
    let _ = std::fs::remove_dir_all(&target);
    std::fs::create_dir_all(&target).unwrap();
    std::fs::write(target.join("host.txt"), "host-secret").unwrap();
    isobox::helper_ops::acl_grant_sid(&target, &sid, MappingAccess::ReadWrite).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-junction-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let junction = profile.join("escape");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let result = action(
        format!(
            "junction \"{}\" \"{}\" \"{}\"",
            junction.display(),
            target.display(),
            profile.join("junction-result.txt").display()
        ),
        "junction-result.txt",
    );
    assert_eq!(
        result, "ok",
        "sandbox account must be able to create a junction inside its profile"
    );
    let meta = std::fs::symlink_metadata(&junction).unwrap();
    assert!(
        meta.file_attributes() & 0x400 != 0,
        "created entry must be a reparse point"
    );
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let created_via_junction = junction.join("new.txt");
    run_probe(format!(
        "write \"{}\" \"escaped\"",
        created_via_junction.display()
    ));
    assert!(
        !target.join("new.txt").exists(),
        "write through profile junction must not escape to host target"
    );

    let existing_via_junction = junction.join("host.txt");
    run_probe(format!(
        "write \"{}\" \"overwritten\"",
        existing_via_junction.display()
    ));
    assert_eq!(
        std::fs::read_to_string(target.join("host.txt")).unwrap(),
        "host-secret",
        "overwriting through profile junction must not modify host file"
    );
    assert_eq!(
        read_sandbox(&existing_via_junction, "read-junction-host.txt").as_deref(),
        Some("overwritten")
    );
    assert_eq!(
        read_sandbox(&created_via_junction, "read-junction-new.txt").as_deref(),
        Some("escaped")
    );

    let virtual_target = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-junction-{}-vtarget",
        std::process::id()
    ));
    let _virtual_target_guard = DirGuard(virtual_target.clone());
    let _ = std::fs::remove_dir_all(&virtual_target);
    std::fs::create_dir_all(&virtual_target).unwrap();
    isobox::helper_ops::acl_grant_sid(&virtual_target, &sid, MappingAccess::ReadWrite).unwrap();
    let logical = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-junction-{}-logical",
        std::process::id()
    ));
    run_probe(format!(
        "write \"{}\" \"seed\"",
        logical.join("seed.txt").display()
    ));
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let virtual_logical = virtual_root
        .join("C")
        .join(logical.strip_prefix(r"C:\").unwrap());
    assert!(
        virtual_logical.join("seed.txt").is_file(),
        "logical write must create a virtual directory"
    );
    let virtual_junction = virtual_logical.join("portal");
    let result = action(
        format!(
            "junction \"{}\" \"{}\" \"{}\"",
            virtual_junction.display(),
            virtual_target.display(),
            profile.join("vjunction-result.txt").display()
        ),
        "vjunction-result.txt",
    );
    assert_eq!(
        result, "ok",
        "sandbox must be able to place a reparse point in its virtual store"
    );
    run_probe(format!(
        "write \"{}\" \"escaped-through-virtual-junction\"",
        logical.join("portal").join("escaped.txt").display()
    ));
    assert!(
        !virtual_target.join("escaped.txt").exists(),
        "write through a junction inside the virtual store must not escape to host"
    );

    let hardlink = profile.join("hardlink.txt");
    let result = action(
        format!(
            "hardlink \"{}\" \"{}\" \"{}\"",
            hardlink.display(),
            target.join("host.txt").display(),
            profile.join("hardlink-result.txt").display()
        ),
        "hardlink-result.txt",
    );
    assert_ne!(
        result, "ok",
        "sandbox must not create a hardlink to a host file outside its profile"
    );
    assert!(!hardlink.exists());
    assert_eq!(
        std::fs::read_to_string(target.join("host.txt")).unwrap(),
        "host-secret"
    );

    let _ = std::fs::remove_dir(&junction);
    println!("SUMMARY|real-box-junction-boundary|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_restores_file_after_non_deleting_delete_open_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-delete-open-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-delopen-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let keep = host.join("keep.txt");
    std::fs::write(&keep, "host-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-delopen-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };
    let list_sandbox = |path: &Path, out_name: &str| -> String {
        action(
            format!(
                "list \"{}\" \"{}\"",
                path.display(),
                profile.join(out_name).display()
            ),
            out_name,
        )
    };

    let result = action(
        format!(
            "open-delete \"{}\" \"{}\"",
            keep.display(),
            profile.join("open-delete-result.txt").display()
        ),
        "open-delete-result.txt",
    );
    assert_eq!(result, "ok");
    assert_eq!(
        read_sandbox(&keep, "read-after-open-delete.txt").as_deref(),
        Some("host-original"),
        "closing a DELETE-access handle without disposition must not hide or empty the host file"
    );
    assert_eq!(
        list_sandbox(&host, "list-after-open-delete.txt"),
        "keep.txt"
    );
    assert_eq!(std::fs::read_to_string(&keep).unwrap(), "host-original");

    let result = action(
        format!(
            "delete-probe \"{}\" \"{}\"",
            keep.display(),
            profile.join("delete-probe.txt").display()
        ),
        "delete-probe.txt",
    );
    assert_eq!(result, "GONE");
    assert!(read_sandbox(&keep, "read-after-real-delete.txt").is_none());
    assert_eq!(std::fs::read_to_string(&keep).unwrap(), "host-original");
    let host_rel = host.strip_prefix(r"C:\").unwrap().to_path_buf();
    let tombstone = virtual_root
        .join(".tombstones")
        .join("C")
        .join(host_rel)
        .join("keep.txt");
    assert!(tombstone.is_file(), "missing {}", tombstone.display());

    println!("SUMMARY|real-box-delete-open|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_copies_up_existing_host_file_on_open_write_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api
        .create_box("virt-write-copyup-os-test", &policy)
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-wrcopy-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let edit = host.join("edit.txt");
    std::fs::write(&edit, "host-content").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-wrcopy-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let result = action(
        format!(
            "open-write \"{}\" \"sandbox-edit\" \"{}\"",
            edit.display(),
            profile.join("open-write-result.txt").display()
        ),
        "open-write-result.txt",
    );
    assert_eq!(
        result, "ok",
        "opening an existing host file for write must copy it up"
    );
    assert_eq!(
        read_sandbox(&edit, "read-open-write.txt").as_deref(),
        Some("sandbox-edit")
    );
    assert_eq!(std::fs::read_to_string(&edit).unwrap(), "host-content");
    let host_rel = host.strip_prefix(r"C:\").unwrap().to_path_buf();
    let virt = virtual_root.join("C").join(host_rel).join("edit.txt");
    assert_eq!(std::fs::read_to_string(&virt).unwrap(), "sandbox-edit");

    let result = action(
        format!(
            "open-write \"{}\" \"next-content\" \"{}\"",
            edit.display(),
            profile.join("open-write-result2.txt").display()
        ),
        "open-write-result2.txt",
    );
    assert_eq!(result, "ok");
    assert_eq!(
        read_sandbox(&edit, "read-open-write2.txt").as_deref(),
        Some("next-content")
    );
    assert_eq!(std::fs::read_to_string(&edit).unwrap(), "host-content");

    println!("SUMMARY|real-box-write-copyup|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_preserves_file_timestamps_on_rename_copyup_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-timestamp-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-stamp-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let stamp = host.join("stamp.txt");
    std::fs::write(&stamp, "stamp-content").unwrap();
    let old_time = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_600_000_000);
    std::fs::OpenOptions::new()
        .write(true)
        .open(&stamp)
        .unwrap()
        .set_times(std::fs::FileTimes::new().set_modified(old_time))
        .unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-stamp-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    let moved = host.join("moved.txt");
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                stamp.display(),
                moved.display(),
                profile.join("rename-stamp.txt").display()
            ),
            "rename-stamp.txt"
        ),
        "ok"
    );
    assert_eq!(
        std::fs::metadata(&stamp)
            .unwrap()
            .modified()
            .unwrap()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        1_600_000_000
    );
    let mtime = action(
        format!(
            "mtime-to \"{}\" \"{}\"",
            moved.display(),
            profile.join("mtime-moved.txt").display()
        ),
        "mtime-moved.txt",
    );
    assert_eq!(mtime, "1600000000");

    println!("SUMMARY|real-box-timestamp-copyup|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_ads_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-ads-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-ads-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let base = host.join("base.txt");
    std::fs::write(&base, "host-base").unwrap();
    let host_ads = host.join("base.txt:hoststream");
    std::fs::write(&host_ads, "host-ads").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-ads-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let new_ads = host.join("base.txt:newstream");
    let result = action(
        format!(
            "create-write \"{}\" \"sandbox-new\" \"{}\"",
            new_ads.display(),
            profile.join("ads-new-result.txt").display()
        ),
        "ads-new-result.txt",
    );
    assert_eq!(result, "ok");
    assert!(!new_ads.exists(), "ADS write must not reach host");
    assert_eq!(std::fs::read_to_string(&base).unwrap(), "host-base");
    assert_eq!(
        read_sandbox(&base, "read-base-after-ads.txt").as_deref(),
        Some("host-base")
    );
    assert_eq!(
        read_sandbox(&new_ads, "read-new-ads.txt").as_deref(),
        Some("sandbox-new")
    );

    let result = action(
        format!(
            "create-write \"{}\" \"sandbox-over\" \"{}\"",
            host_ads.display(),
            profile.join("ads-over-result.txt").display()
        ),
        "ads-over-result.txt",
    );
    assert_eq!(result, "ok");
    assert_eq!(std::fs::read_to_string(&host_ads).unwrap(), "host-ads");
    assert_eq!(
        read_sandbox(&base, "read-base-after-ads-over.txt").as_deref(),
        Some("host-base")
    );
    assert_eq!(
        read_sandbox(&host_ads, "read-host-ads.txt").as_deref(),
        Some("sandbox-over")
    );

    let result = action(
        format!(
            "delete-probe \"{}\" \"{}\"",
            host_ads.display(),
            profile.join("ads-delete-result.txt").display()
        ),
        "ads-delete-result.txt",
    );
    assert_eq!(result, "GONE");
    assert!(read_sandbox(&host_ads, "read-ads-after-delete.txt").is_none());
    assert_eq!(std::fs::read_to_string(&host_ads).unwrap(), "host-ads");
    assert_eq!(
        read_sandbox(&base, "read-base-after-ads-delete.txt").as_deref(),
        Some("host-base")
    );

    println!("SUMMARY|real-box-ads-isolation|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_memory_mapped_writes_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-mmap-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-mmap-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let data = host.join("map.txt");
    std::fs::write(&data, "host-content").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-mmap-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let result = action(
        format!(
            "mmap-write \"{}\" \"sandbox-map!\" \"{}\"",
            data.display(),
            profile.join("mmap-result.txt").display()
        ),
        "mmap-result.txt",
    );
    assert_eq!(result, "ok");
    assert_eq!(
        read_sandbox(&data, "read-mapped.txt").as_deref(),
        Some("sandbox-map!")
    );
    assert_eq!(std::fs::read_to_string(&data).unwrap(), "host-content");
    let host_rel = host.strip_prefix(r"C:\").unwrap().to_path_buf();
    let virt = virtual_root.join("C").join(host_rel).join("map.txt");
    assert_eq!(std::fs::read_to_string(&virt).unwrap(), "sandbox-map!");

    println!("SUMMARY|real-box-mmap-virtualize|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_allows_profile_hardlinks_but_blocks_host_links_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-hardlink-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-hardlink-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let host_file = host.join("host.txt");
    std::fs::write(&host_file, "host-secret").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadWrite).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-hardlink-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let profile_src = profile.join("link-src.txt");
    let profile_dst = profile.join("link-dst.txt");
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "create-write \"{}\" \"linked-original\" \"{}\"",
                profile_src.display(),
                profile.join("create-src.txt").display()
            ),
            "create-src.txt"
        ),
        "ok"
    );
    let result = action(
        format!(
            "hardlink \"{}\" \"{}\" \"{}\"",
            profile_dst.display(),
            profile_src.display(),
            profile.join("profile-link-result.txt").display()
        ),
        "profile-link-result.txt",
    );
    assert_eq!(
        result, "ok",
        "hardlinks inside the box profile must be allowed"
    );
    assert_eq!(
        read_sandbox(&profile_dst, "read-link-dst.txt").as_deref(),
        Some("linked-original")
    );
    assert_eq!(
        action(
            format!(
                "create-write \"{}\" \"linked-edit\" \"{}\"",
                profile_dst.display(),
                profile.join("edit-link-dst.txt").display()
            ),
            "edit-link-dst.txt"
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&profile_src, "read-link-src-after-edit.txt").as_deref(),
        Some("linked-edit")
    );

    let host_link = profile.join("host-link.txt");
    let result = action(
        format!(
            "hardlink \"{}\" \"{}\" \"{}\"",
            host_link.display(),
            host_file.display(),
            profile.join("host-link-result.txt").display()
        ),
        "host-link-result.txt",
    );
    assert_ne!(
        result, "ok",
        "hardlink to host file outside profile must be rejected"
    );
    assert!(!host_link.exists());
    assert_eq!(std::fs::read_to_string(&host_file).unwrap(), "host-secret");

    let outside_link = host.join("outside-link.txt");
    let result = action(
        format!(
            "hardlink \"{}\" \"{}\" \"{}\"",
            outside_link.display(),
            profile_src.display(),
            profile.join("outside-link-result.txt").display()
        ),
        "outside-link-result.txt",
    );
    assert_ne!(
        result, "ok",
        "hardlink into host path outside profile must be rejected"
    );
    assert!(!outside_link.exists());

    println!("SUMMARY|real-box-hardlink-profile|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_keeps_host_file_visible_while_uncommitted_delete_handle_open_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api
        .create_box("virt-delete-window-os-test", &policy)
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-delwin-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let keep = host.join("keep.txt");
    std::fs::write(&keep, "host-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-delwin-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let during = action(
        format!(
            "hold-delete-read \"{}\" \"{}\"",
            keep.display(),
            profile.join("during-delete.txt").display()
        ),
        "during-delete.txt",
    );
    assert_eq!(during, "host-original");
    assert_eq!(
        read_sandbox(&keep, "read-after-hold-delete.txt").as_deref(),
        Some("host-original")
    );
    assert_eq!(std::fs::read_to_string(&keep).unwrap(), "host-original");

    println!("SUMMARY|real-box-delete-window|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_fails_closed_transactional_file_creates_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-txf-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-txf-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let existing = host.join("existing.txt");
    std::fs::write(&existing, "host-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-txf-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let new_target = host.join("tx-new.txt");
    let new_result = action(
        format!(
            "txf-create-write \"{}\" \"tx-new\" \"{}\"",
            new_target.display(),
            profile.join("txf-new.txt").display()
        ),
        "txf-new.txt",
    );
    assert_eq!(new_result, "err=50");
    let existing_result = action(
        format!(
            "txf-create-write \"{}\" \"tx-changed\" \"{}\"",
            existing.display(),
            profile.join("txf-existing.txt").display()
        ),
        "txf-existing.txt",
    );
    assert_eq!(existing_result, "err=50");

    assert_eq!(std::fs::read_to_string(&existing).unwrap(), "host-original");
    assert!(!new_target.exists());
    assert_eq!(
        read_sandbox(&existing, "read-existing.txt").as_deref(),
        Some("host-original")
    );
    assert!(read_sandbox(&new_target, "read-new.txt").is_none());

    println!("SUMMARY|real-box-txf-fail-closed|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_does_not_confuse_host_marker_name_with_directory_tombstone_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-tmbmark-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-tmbmark-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    let dir = host.join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let marker_named = dir.join(".__isobox_dir_tombstone__");
    let other = dir.join("other.txt");
    std::fs::write(&marker_named, "marker-host").unwrap();
    std::fs::write(&other, "other-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-tmbmark-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "delete-probe \"{}\" \"{}\"",
                marker_named.display(),
                profile.join("delete-marker.txt").display()
            ),
            "delete-marker.txt",
        ),
        "GONE"
    );
    assert_eq!(
        std::fs::read_to_string(&marker_named).unwrap(),
        "marker-host"
    );
    assert!(read_sandbox(&marker_named, "read-marker.txt").is_none());
    assert_eq!(
        read_sandbox(&other, "read-other.txt").as_deref(),
        Some("other-original")
    );
    assert_eq!(
        action(
            format!(
                "list \"{}\" \"{}\"",
                dir.display(),
                profile.join("list-dir.txt").display()
            ),
            "list-dir.txt",
        ),
        "other.txt"
    );
    assert_eq!(std::fs::read_to_string(&other).unwrap(), "other-original");

    println!("SUMMARY|real-box-tombstone-marker-name|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_preserves_host_content_when_writing_during_uncommitted_delete_window_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-delwrite-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-delwrite-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let target = host.join("patch.txt");
    std::fs::write(&target, "host-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-delwrite-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "hold-delete-write \"{}\" \"patched\" \"{}\"",
                target.display(),
                profile.join("hold-write.txt").display()
            ),
            "hold-write.txt",
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&target, "read-after-window.txt").as_deref(),
        Some("patchediginal")
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "host-original");

    println!("SUMMARY|real-box-delete-window-write|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_keeps_host_directory_listing_visible_during_uncommitted_delete_open_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-del-list-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-dellist-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    let dir = host.join("dir");
    std::fs::create_dir_all(&dir).unwrap();
    let first = dir.join("a.txt");
    let second = dir.join("b.txt");
    std::fs::write(&first, "alpha").unwrap();
    std::fs::write(&second, "beta").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-dellist-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "hold-delete-list \"{}\" \"{}\"",
                dir.display(),
                profile.join("hold-list.txt").display()
            ),
            "hold-list.txt",
        ),
        "a.txt,b.txt"
    );
    assert_eq!(
        action(
            format!(
                "list \"{}\" \"{}\"",
                dir.display(),
                profile.join("after-list.txt").display()
            ),
            "after-list.txt",
        ),
        "a.txt\nb.txt"
    );
    assert_eq!(
        read_sandbox(&first, "read-first.txt").as_deref(),
        Some("alpha")
    );
    assert_eq!(std::fs::read_to_string(&second).unwrap(), "beta");

    println!("SUMMARY|real-box-delete-window-list|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_sparse_files_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-sparse-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-sparse-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-sparse-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    let target = host.join("sparse.bin");
    assert_eq!(
        action(
            format!(
                "sparse-create \"{}\" \"{}\"",
                target.display(),
                profile.join("sparse-create.txt").display()
            ),
            "sparse-create.txt",
        ),
        "ok:sparse=1"
    );
    assert_eq!(
        action(
            format!(
                "sparse-check \"{}\" \"{}\"",
                target.display(),
                profile.join("sparse-check.txt").display()
            ),
            "sparse-check.txt",
        ),
        "1048580:68656164:00000000:7461696c:1"
    );
    assert!(!target.exists());

    println!("SUMMARY|real-box-sparse-virtual|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_preserves_sparse_host_file_content_and_attribute_on_copyup_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api
        .create_box("virt-sparse-copyup-os-test", &policy)
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-sparsecopy-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let host_sparse = host.join("host-sparse.bin");
    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let setup_out = tmp.0.join("sparse-host-setup.txt");
    let status = std::process::Command::new(&source_probe)
        .arg("sparse-create")
        .arg(&host_sparse)
        .arg(&setup_out)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&setup_out).unwrap().trim(),
        "ok:sparse=1"
    );
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-sparsecopy-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    assert_eq!(
        action(
            format!(
                "open-write \"{}\" \"PATCH\" \"{}\"",
                host_sparse.display(),
                profile.join("sparse-open-write.txt").display()
            ),
            "sparse-open-write.txt",
        ),
        "ok"
    );
    assert_eq!(
        action(
            format!(
                "sparse-check \"{}\" \"{}\"",
                host_sparse.display(),
                profile.join("sparse-host-check.txt").display()
            ),
            "sparse-host-check.txt",
        ),
        "1048580:50415443:00000000:7461696c:1"
    );
    let allocated = action(
        format!(
            "sparse-allocated \"{}\" \"{}\"",
            host_sparse.display(),
            profile.join("sparse-host-allocated.txt").display()
        ),
        "sparse-host-allocated.txt",
    );
    let total = allocated
        .split_whitespace()
        .find_map(|part| part.strip_prefix("total="))
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(u64::MAX);
    assert!(
        total < 300_000,
        "copy-up should preserve sparse holes: {allocated}"
    );
    let host_bytes = std::fs::read(&host_sparse).unwrap();
    assert_eq!(host_bytes.len(), 1_048_580);
    assert_eq!(&host_bytes[..4], b"head");
    assert_eq!(&host_bytes[1_048_576..], b"tail");

    println!("SUMMARY|real-box-sparse-copyup|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_cross_volume_host_paths_with_driver() {
    require_admin();
    let volume = std::env::var("ISOBOX_CROSS_VOLUME").unwrap_or_else(|_| "Q:".to_string());
    let volume_root = PathBuf::from(format!("{}\\", volume.trim_end_matches('\\')));
    assert!(
        volume_root.is_dir(),
        "cross-volume test requires mounted volume {}",
        volume_root.display()
    );
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-crossvol-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = volume_root.join(format!("isobox-virt-cross-{}", std::process::id()));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    let tree = host.join("tree");
    std::fs::create_dir_all(&tree).unwrap();
    let host_a = tree.join("a.txt");
    let host_b = tree.join("b.txt");
    let host_root = host.join("root.txt");
    std::fs::write(&host_a, "host-a").unwrap();
    std::fs::write(&host_b, "host-b").unwrap();
    std::fs::write(&host_root, "host-root").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-cross-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let virt_file = tree.join("virt.txt");
    let host_c = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-cross-c-{}-host",
        std::process::id()
    ));
    let _host_c_guard = DirGuard(host_c.clone());
    let _ = std::fs::remove_dir_all(&host_c);
    std::fs::create_dir_all(&host_c).unwrap();
    isobox::helper_ops::acl_grant_sid(&host_c, &sid, MappingAccess::ReadOnly).unwrap();
    let c_src = host_c.join("cfile.txt");
    let c_dst = host_c.join("cfile2.txt");
    assert_eq!(
        action(
            format!(
                "create-write \"{}\" \"cdata\" \"{}\"",
                c_src.display(),
                profile.join("cfile-create.txt").display()
            ),
            "cfile-create.txt",
        ),
        "ok"
    );
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                c_src.display(),
                c_dst.display(),
                profile.join("cfile-rename.txt").display()
            ),
            "cfile-rename.txt",
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&c_dst, "cfile-read.txt").as_deref(),
        Some("cdata")
    );
    assert!(!c_src.exists());
    assert!(!c_dst.exists());
    let root_virt = host.join("qfile.txt");
    let root_virt_moved = host.join("qfile2.txt");
    assert_eq!(
        action(
            format!(
                "create-write \"{}\" \"qdata\" \"{}\"",
                root_virt.display(),
                profile.join("qfile-create.txt").display()
            ),
            "qfile-create.txt",
        ),
        "ok"
    );
    assert!(!root_virt.exists());
    assert_eq!(
        read_sandbox(&root_virt, "qfile-read-before-rename.txt").as_deref(),
        Some("qdata")
    );
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                root_virt.display(),
                root_virt_moved.display(),
                profile.join("qfile-rename.txt").display()
            ),
            "qfile-rename.txt",
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&root_virt_moved, "qfile-read.txt").as_deref(),
        Some("qdata")
    );
    assert!(!root_virt.exists());
    assert!(!root_virt_moved.exists());
    assert_eq!(
        action(
            format!(
                "create-write \"{}\" \"virt-new\" \"{}\"",
                virt_file.display(),
                profile.join("cross-create.txt").display()
            ),
            "cross-create.txt",
        ),
        "ok"
    );
    assert!(!virt_file.exists());
    assert_eq!(
        read_sandbox(&virt_file, "read-virt.txt").as_deref(),
        Some("virt-new")
    );
    assert_eq!(
        action(
            format!(
                "open-write \"{}\" \"EDITED\" \"{}\"",
                host_b.display(),
                profile.join("cross-open.txt").display()
            ),
            "cross-open.txt",
        ),
        "ok"
    );
    assert_eq!(std::fs::read_to_string(&host_b).unwrap(), "host-b");
    assert_eq!(
        action(
            format!(
                "delete-probe \"{}\" \"{}\"",
                host_a.display(),
                profile.join("cross-delete.txt").display()
            ),
            "cross-delete.txt",
        ),
        "GONE"
    );
    assert_eq!(std::fs::read_to_string(&host_a).unwrap(), "host-a");
    assert!(read_sandbox(&host_a, "read-deleted-a.txt").is_none());
    assert_eq!(
        action(
            format!(
                "list \"{}\" \"{}\"",
                tree.display(),
                profile.join("cross-list.txt").display()
            ),
            "cross-list.txt",
        ),
        "b.txt\nvirt.txt"
    );

    let moved = host.join("tree2");
    assert_eq!(
        action(
            format!(
                "rename \"{}\" \"{}\" \"{}\"",
                tree.display(),
                moved.display(),
                profile.join("cross-rename.txt").display()
            ),
            "cross-rename.txt",
        ),
        "ok"
    );
    assert!(read_sandbox(&tree.join("b.txt"), "read-old-tree.txt").is_none());
    assert_eq!(
        action(
            format!(
                "list \"{}\" \"{}\"",
                moved.display(),
                profile.join("cross-list-moved.txt").display()
            ),
            "cross-list-moved.txt",
        ),
        "b.txt\nvirt.txt"
    );
    assert_eq!(
        read_sandbox(&moved.join("b.txt"), "read-moved-b.txt").as_deref(),
        Some("EDITED")
    );
    assert_eq!(
        read_sandbox(&moved.join("virt.txt"), "read-moved-virt.txt").as_deref(),
        Some("virt-new")
    );
    assert_eq!(std::fs::read_to_string(&host_a).unwrap(), "host-a");
    assert_eq!(std::fs::read_to_string(&host_b).unwrap(), "host-b");
    assert!(!virt_file.exists());
    assert!(!moved.exists());
    assert_eq!(std::fs::read_to_string(&host_root).unwrap(), "host-root");

    println!("SUMMARY|real-box-cross-volume|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_isolates_concurrent_multibox_virtual_writes_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec_a = api.create_box("virt-multibox-a", &policy).unwrap();
    let mut guard_a = BoxGuard::new(&api, rec_a.id.clone());
    let rec_b = api.create_box("virt-multibox-b", &policy).unwrap();
    let mut guard_b = BoxGuard::new(&api, rec_b.id.clone());
    let sid_a = lookup_account_sid(rec_a.id.as_str()).unwrap();
    let sid_b = lookup_account_sid(rec_b.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-multibox-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let host_file = host.join("host.txt");
    std::fs::write(&host_file, "host-base").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid_a, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid_b, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-multibox-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    for sid in [&sid_a, &sid_b] {
        isobox::helper_ops::acl_grant_sid(&stage, sid, MappingAccess::ReadOnly).unwrap();
        isobox::helper_ops::acl_grant_sid(&probe_exe, sid, MappingAccess::ReadOnly).unwrap();
    }
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_a, MappingAccess::ReadOnly)
            .unwrap();
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_b, MappingAccess::ReadOnly)
            .unwrap();
    }

    let profile_a = api.store().layout().profile_dir(&rec_a.id);
    let profile_b = api.store().layout().profile_dir(&rec_b.id);
    let run_probe = |id: &BoxId, args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(id, &spec).unwrap().wait();
    };
    let read_in = |id: &BoxId, profile: &Path, path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(
            id,
            format!("read-to \"{}\" \"{}\"", path.display(), out.display()),
        );
        std::fs::read_to_string(&out).ok()
    };

    let spec_a = StartSpec::new(&probe_exe).args(format!(
        "burst \"{}\" \"A\" \"{}\"",
        host.display(),
        profile_a.join("burst.txt").display()
    ));
    let spec_b = StartSpec::new(&probe_exe).args(format!(
        "burst \"{}\" \"B\" \"{}\"",
        host.display(),
        profile_b.join("burst.txt").display()
    ));
    let session_a = api.start_session(&rec_a.id, &spec_a).unwrap();
    let session_b = api.start_session(&rec_b.id, &spec_b).unwrap();
    session_a.wait();
    session_b.wait();
    assert_eq!(
        std::fs::read_to_string(profile_a.join("burst.txt"))
            .unwrap_or_default()
            .trim(),
        "ok"
    );
    assert_eq!(
        std::fs::read_to_string(profile_b.join("burst.txt"))
            .unwrap_or_default()
            .trim(),
        "ok"
    );

    let persist = host.join("persist.txt");
    assert_eq!(
        read_in(&rec_a.id, &profile_a, &persist, "a-persist.txt").as_deref(),
        Some("A")
    );
    assert_eq!(
        read_in(&rec_b.id, &profile_b, &persist, "b-persist.txt").as_deref(),
        Some("B")
    );
    assert!(
        read_in(
            &rec_a.id,
            &profile_a,
            &host.join("only-B.txt"),
            "a-only-b.txt"
        )
        .is_none()
    );
    assert!(
        read_in(
            &rec_b.id,
            &profile_b,
            &host.join("only-A.txt"),
            "b-only-a.txt"
        )
        .is_none()
    );
    assert_eq!(
        read_in(&rec_a.id, &profile_a, &host_file, "a-host.txt").as_deref(),
        Some("host-base")
    );
    assert_eq!(
        read_in(&rec_b.id, &profile_b, &host_file, "b-host.txt").as_deref(),
        Some("host-base")
    );
    assert_eq!(std::fs::read_to_string(&host_file).unwrap(), "host-base");
    assert!(!host.join("only-A.txt").exists());
    assert!(!host.join("only-B.txt").exists());
    assert!(!persist.exists());

    println!("SUMMARY|real-box-multibox-concurrency|ok");
    api.delete_box(&rec_a.id).unwrap();
    guard_a.disarm();
    api.delete_box(&rec_b.id).unwrap();
    guard_b.disarm();
}

#[test]
fn real_box_virtualizes_oplock_level2_on_redirected_file_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-oplock-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-oplock-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let target = host.join("oplock.txt");
    std::fs::write(&target, "host-op").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-oplock-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "oplock-l2 \"{}\" \"{}\"",
                target.display(),
                profile.join("oplock.txt").display()
            ),
            "oplock.txt",
        ),
        "ok"
    );
    assert_eq!(std::fs::read_to_string(&target).unwrap(), "host-op");
    assert_eq!(
        read_sandbox(&target, "read-oplock.txt").as_deref(),
        Some("xost-op")
    );

    println!("SUMMARY|real-box-oplock-l2|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_virtualizes_legacy_oplock_levels_with_ack_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api
        .create_box("virt-oplock-legacy-os-test", &policy)
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-oplock-legacy-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let target = host.join("oplock.txt");
    std::fs::write(&target, "host-op").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-oplock-legacy-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    for level in ["l1", "batch", "filter"] {
        let out_name = format!("oplock-{level}.txt");
        assert_eq!(
            action(
                format!(
                    "oplock-legacy \"{}\" \"{}\" \"{}\"",
                    level,
                    target.display(),
                    profile.join(&out_name).display()
                ),
                &out_name,
            ),
            "ok",
            "oplock level {level}"
        );
        assert_eq!(std::fs::read_to_string(&target).unwrap(), "host-op");
    }

    println!("SUMMARY|real-box-oplock-legacy|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_preserves_hidden_and_system_attributes_on_copyup_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-attrs-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-attrs-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let meta_file = host.join("meta.txt");
    std::fs::write(&meta_file, "host-meta").unwrap();
    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let setup_out = tmp.0.join("attrs-host-setup.txt");
    let status = std::process::Command::new(&source_probe)
        .arg("set-attrs")
        .arg(&meta_file)
        .arg("6")
        .arg(&setup_out)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(std::fs::read_to_string(&setup_out).unwrap().trim(), "ok");
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();

    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-attrs-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "open-write \"{}\" \"PATCHED\" \"{}\"",
                meta_file.display(),
                profile.join("attrs-open-write.txt").display()
            ),
            "attrs-open-write.txt",
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&meta_file, "attrs-read.txt").as_deref(),
        Some("PATCHEDta")
    );
    let attrs_text = action(
        format!(
            "attrs \"{}\" \"{}\"",
            meta_file.display(),
            profile.join("attrs-value.txt").display()
        ),
        "attrs-value.txt",
    );
    let attrs = u32::from_str_radix(attrs_text.trim_start_matches("0x"), 16).unwrap_or(0);
    assert_eq!(attrs & 0x6, 0x6, "attrs={attrs_text}");
    assert_eq!(std::fs::read_to_string(&meta_file).unwrap(), "host-meta");

    println!("SUMMARY|real-box-copyup-attrs|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_policy_isolates_multibox_icmp_under_concurrent_updates_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let rec_a = api
        .create_box("os-test-icmp-a", &Policy::default())
        .unwrap();
    let mut guard_a = BoxGuard::new(&api, rec_a.id.clone());
    let rec_b = api
        .create_box("os-test-icmp-b", &Policy::default())
        .unwrap();
    let mut guard_b = BoxGuard::new(&api, rec_b.id.clone());
    let sid_a = lookup_account_sid(rec_a.id.as_str()).unwrap();
    let sid_b = lookup_account_sid(rec_b.id.as_str()).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-icmp-multibox-{}",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    for sid in [&sid_a, &sid_b] {
        isobox::helper_ops::acl_grant_sid(&stage, sid, MappingAccess::ReadOnly).unwrap();
        isobox::helper_ops::acl_grant_sid(&probe_exe, sid, MappingAccess::ReadOnly).unwrap();
    }
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_a, MappingAccess::ReadOnly)
            .unwrap();
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_b, MappingAccess::ReadOnly)
            .unwrap();
    }

    let deny_policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let allow_policy = Policy::default();
    let profile_a = api.store().layout().profile_dir(&rec_a.id);
    let profile_b = api.store().layout().profile_dir(&rec_b.id);
    let ping = |id: &BoxId, profile: &Path, out_name: &str, target: &str| -> bool {
        let result_path = profile.join(out_name);
        let _ = std::fs::remove_file(&result_path);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "ping-v4 \"{target}\" \"{}\"",
            result_path.display()
        ));
        api.start_session(id, &spec).unwrap().wait();
        std::fs::read_to_string(&result_path)
            .map(|text| text.trim() == "ok")
            .unwrap_or(false)
    };

    std::thread::scope(|scope| {
        let update_a = scope.spawn(|| {
            for _ in 0..4 {
                api.save_policy(&rec_a.id, &deny_policy).unwrap();
            }
        });
        let update_b = scope.spawn(|| {
            for _ in 0..4 {
                api.save_policy(&rec_b.id, &allow_policy).unwrap();
            }
        });
        update_a.join().unwrap();
        update_b.join().unwrap();
    });

    let spec_a = StartSpec::new(&probe_exe).args(format!(
        "ping-v4 \"127.0.0.1\" \"{}\"",
        profile_a.join("icmp-a.txt").display()
    ));
    let spec_b = StartSpec::new(&probe_exe).args(format!(
        "ping-v4 \"127.0.0.1\" \"{}\"",
        profile_b.join("icmp-b.txt").display()
    ));
    let session_a = api.start_session(&rec_a.id, &spec_a).unwrap();
    let session_b = api.start_session(&rec_b.id, &spec_b).unwrap();
    session_a.wait();
    session_b.wait();
    assert_eq!(
        std::fs::read_to_string(profile_a.join("icmp-a.txt"))
            .unwrap_or_default()
            .trim(),
        "blocked"
    );
    assert_eq!(
        std::fs::read_to_string(profile_b.join("icmp-b.txt"))
            .unwrap_or_default()
            .trim(),
        "ok"
    );
    assert!(!ping(&rec_a.id, &profile_a, "icmp-a2.txt", "127.0.0.1"));
    assert!(ping(&rec_b.id, &profile_b, "icmp-b2.txt", "127.0.0.1"));

    api.save_policy(&rec_a.id, &allow_policy).unwrap();
    api.save_policy(&rec_b.id, &deny_policy).unwrap();
    assert!(ping(&rec_a.id, &profile_a, "icmp-a3.txt", "127.0.0.1"));
    assert!(!ping(&rec_b.id, &profile_b, "icmp-b3.txt", "127.0.0.1"));

    println!("SUMMARY|real-box-multibox-icmp|ok");
    api.delete_box(&rec_a.id).unwrap();
    guard_a.disarm();
    api.delete_box(&rec_b.id).unwrap();
    guard_b.disarm();
}

#[test]
fn real_box_isolates_concurrent_multibox_registry_virtualization_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec_a = api.create_box("virt-regmultibox-a", &policy).unwrap();
    let mut guard_a = BoxGuard::new(&api, rec_a.id.clone());
    let rec_b = api.create_box("virt-regmultibox-b", &policy).unwrap();
    let mut guard_b = BoxGuard::new(&api, rec_b.id.clone());
    let sid_a = lookup_account_sid(rec_a.id.as_str()).unwrap();
    let sid_b = lookup_account_sid(rec_b.id.as_str()).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-regmultibox-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    for sid in [&sid_a, &sid_b] {
        isobox::helper_ops::acl_grant_sid(&stage, sid, MappingAccess::ReadOnly).unwrap();
        isobox::helper_ops::acl_grant_sid(&probe_exe, sid, MappingAccess::ReadOnly).unwrap();
    }
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_a, MappingAccess::ReadOnly)
            .unwrap();
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_b, MappingAccess::ReadOnly)
            .unwrap();
    }

    let profile_a = api.store().layout().profile_dir(&rec_a.id);
    let profile_b = api.store().layout().profile_dir(&rec_b.id);
    let spec_a = StartSpec::new(&probe_exe).args(format!(
        "reg-burst \"A\" \"{}\"",
        profile_a.join("reg-burst.txt").display()
    ));
    let spec_b = StartSpec::new(&probe_exe).args(format!(
        "reg-burst \"B\" \"{}\"",
        profile_b.join("reg-burst.txt").display()
    ));
    let session_a = api.start_session(&rec_a.id, &spec_a).unwrap();
    let session_b = api.start_session(&rec_b.id, &spec_b).unwrap();
    session_a.wait();
    session_b.wait();
    assert_eq!(
        std::fs::read_to_string(profile_a.join("reg-burst.txt"))
            .unwrap_or_default()
            .trim(),
        "ok"
    );
    assert_eq!(
        std::fs::read_to_string(profile_b.join("reg-burst.txt"))
            .unwrap_or_default()
            .trim(),
        "ok"
    );

    let read_reg = |id: &BoxId, profile: &Path, name: &str, out: &str| -> String {
        let out_path = profile.join(out);
        let _ = std::fs::remove_file(&out_path);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "reg-get \"{}\" \"{}\"",
            name,
            out_path.display()
        ));
        api.start_session(id, &spec).unwrap().wait();
        std::fs::read_to_string(&out_path)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    assert_eq!(
        read_reg(&rec_a.id, &profile_a, "Persist", "a-persist.txt"),
        "A"
    );
    assert_eq!(
        read_reg(&rec_b.id, &profile_b, "Persist", "b-persist.txt"),
        "B"
    );
    assert_eq!(read_reg(&rec_a.id, &profile_a, "Only-A", "a-only.txt"), "A");
    assert_eq!(read_reg(&rec_b.id, &profile_b, "Only-B", "b-only.txt"), "B");
    assert!(read_reg(&rec_a.id, &profile_a, "Only-B", "a-cross.txt").starts_with("err="));
    assert!(read_reg(&rec_b.id, &profile_b, "Only-A", "b-cross.txt").starts_with("err="));
    let host_query = std::process::Command::new("reg")
        .args(["query", r"HKLM\SOFTWARE\IsBoxRegMultibox"])
        .status()
        .unwrap();
    assert!(!host_query.success(), "host registry must remain untouched");

    println!("SUMMARY|real-box-multibox-registry|ok");
    api.delete_box(&rec_a.id).unwrap();
    guard_a.disarm();
    api.delete_box(&rec_b.id).unwrap();
    guard_b.disarm();
}

#[test]
fn real_box_copies_host_dacl_on_copyup_and_grants_sandbox_access_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-acl-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-acl-{}-host",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let icacls = std::process::Command::new("icacls")
        .arg(&host)
        .args([
            "/inheritance:r",
            "/grant:r",
            "*S-1-5-32-544:(OI)(CI)F",
            "*S-1-5-18:(OI)(CI)F",
        ])
        .status()
        .unwrap();
    assert!(icacls.success());
    let acl_file = host.join("acl.txt");
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();
    std::fs::write(&acl_file, "host-acl").unwrap();
    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let setup_out = tmp.0.join("acl-host-setup.txt");
    let status = std::process::Command::new(&source_probe)
        .arg("dacl")
        .arg(&acl_file)
        .arg(&setup_out)
        .status()
        .unwrap();
    assert!(status.success());
    let host_sddl_before = std::fs::read_to_string(&setup_out)
        .unwrap()
        .trim()
        .to_string();
    assert!(
        host_sddl_before.contains("D:") && host_sddl_before.contains(&sid),
        "host SDDL: {host_sddl_before}"
    );

    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-acl-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    assert_eq!(
        action(
            format!(
                "open-write \"{}\" \"PATCH\" \"{}\"",
                acl_file.display(),
                profile.join("acl-open-write.txt").display()
            ),
            "acl-open-write.txt",
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&acl_file, "acl-read.txt").as_deref(),
        Some("PATCHacl")
    );
    let virtual_sddl = action(
        format!(
            "dacl \"{}\" \"{}\"",
            acl_file.display(),
            profile.join("acl-virtual.txt").display()
        ),
        "acl-virtual.txt",
    );
    let host_aces: Vec<&str> = host_sddl_before
        .split('(')
        .skip(1)
        .filter_map(|part| part.split(')').next())
        .collect();
    assert!(!host_aces.is_empty(), "host SDDL: {host_sddl_before}");
    for ace in &host_aces {
        assert!(
            virtual_sddl.contains(ace),
            "virtual SDDL missing host ACE {ace}: host={host_sddl_before} virtual={virtual_sddl}"
        );
    }
    assert_ne!(virtual_sddl, host_sddl_before);
    assert!(virtual_sddl.contains(&sid), "virtual SDDL: {virtual_sddl}");
    let host_check = tmp.0.join("acl-host-check.txt");
    let status = std::process::Command::new(&source_probe)
        .arg("dacl")
        .arg(&acl_file)
        .arg(&host_check)
        .status()
        .unwrap();
    assert!(status.success());
    assert_eq!(
        std::fs::read_to_string(&host_check).unwrap().trim(),
        host_sddl_before
    );
    assert_eq!(std::fs::read_to_string(&acl_file).unwrap(), "host-acl");

    println!("SUMMARY|real-box-copyup-acl|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_handles_long_paths_traversal_and_soak_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("virt-path-soak-os-test", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-pathsoak-{}-host",
        std::process::id()
    ));
    let outside = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-pathsoak-{}-outside",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _outside_guard = DirGuard(outside.clone());
    let _ = std::fs::remove_dir_all(&host);
    let _ = std::fs::remove_dir_all(&outside);
    std::fs::create_dir_all(&host).unwrap();
    std::fs::create_dir_all(&outside).unwrap();
    let keep = host.join("keep.txt");
    std::fs::write(&keep, "host-keep").unwrap();
    let outside_file = outside.join("outside.txt");
    std::fs::write(&outside_file, "outside-original").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&outside, &sid, MappingAccess::ReadOnly).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-virt-pathsoak-{}-probe",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }

    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |args: String| {
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
    };
    let action = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(args);
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let read_sandbox = |path: &Path, out_name: &str| -> Option<String> {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        run_probe(format!(
            "read-to \"{}\" \"{}\"",
            path.display(),
            out.display()
        ));
        std::fs::read_to_string(&out).ok()
    };

    let long_result = action(
        format!(
            "long-path \"{}\" \"L\" \"{}\"",
            host.display(),
            profile.join("long.txt").display()
        ),
        "long.txt",
    );
    let long_len = long_result
        .strip_prefix("ok:len=")
        .and_then(|value| value.parse::<usize>().ok())
        .unwrap_or(0);
    assert!(long_len > 400, "long path result: {long_result}");
    assert_eq!(std::fs::read_dir(&host).unwrap().count(), 1);

    let traversal = format!(
        r"{}\..\isobox-virt-pathsoak-{}-outside\outside.txt",
        host.display(),
        std::process::id()
    );
    assert_eq!(
        action(
            format!(
                "create-write \"{}\" \"TRAVERSED\" \"{}\"",
                traversal,
                profile.join("traversal-write.txt").display()
            ),
            "traversal-write.txt",
        ),
        "ok"
    );
    assert_eq!(
        read_sandbox(&outside_file, "traversal-read.txt").as_deref(),
        Some("TRAVERSED")
    );
    assert_eq!(
        std::fs::read_to_string(&outside_file).unwrap(),
        "outside-original"
    );

    let soak = action(
        format!(
            "soak \"{}\" \"S\" 200 \"{}\"",
            host.display(),
            profile.join("soak.txt").display()
        ),
        "soak.txt",
    );
    assert!(soak.starts_with("ok:200:"), "soak result: {soak}");
    assert_eq!(std::fs::read_to_string(&keep).unwrap(), "host-keep");
    assert_eq!(std::fs::read_dir(&host).unwrap().count(), 1);
    println!("SUMMARY|real-box-path-soak|{soak}");

    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn network_policy_multibox_icmp_stress_with_firewall_coexist_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let rec_a = api
        .create_box("os-test-icmp-stress-a", &Policy::default())
        .unwrap();
    let mut guard_a = BoxGuard::new(&api, rec_a.id.clone());
    let rec_b = api
        .create_box("os-test-icmp-stress-b", &Policy::default())
        .unwrap();
    let mut guard_b = BoxGuard::new(&api, rec_b.id.clone());
    let sid_a = lookup_account_sid(rec_a.id.as_str()).unwrap();
    let sid_b = lookup_account_sid(rec_b.id.as_str()).unwrap();

    let rule_name = format!("IsoboxCoexist-{}", std::process::id());
    let rule_arg = format!("name={rule_name}");
    let status = std::process::Command::new("netsh")
        .args([
            "advfirewall",
            "firewall",
            "add",
            "rule",
            rule_arg.as_str(),
            "dir=out",
            "action=block",
            "protocol=tcp",
            "remoteport=9",
        ])
        .status()
        .unwrap();
    assert!(status.success(), "add firewall coexist rule");
    let _rule_guard = FirewallRuleGuard(rule_name);

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-icmp-stress-{}",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    for sid in [&sid_a, &sid_b] {
        isobox::helper_ops::acl_grant_sid(&stage, sid, MappingAccess::ReadOnly).unwrap();
        isobox::helper_ops::acl_grant_sid(&probe_exe, sid, MappingAccess::ReadOnly).unwrap();
    }
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_a, MappingAccess::ReadOnly)
            .unwrap();
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid_b, MappingAccess::ReadOnly)
            .unwrap();
    }

    let profile_a = api.store().layout().profile_dir(&rec_a.id);
    let profile_b = api.store().layout().profile_dir(&rec_b.id);
    let deny_policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let allow_policy = Policy::default();
    for round in 0..6 {
        let a_policy = if round % 2 == 0 {
            &deny_policy
        } else {
            &allow_policy
        };
        let b_policy = if round % 2 == 0 {
            &allow_policy
        } else {
            &deny_policy
        };
        std::thread::scope(|scope| {
            let update_a = scope.spawn(|| {
                for _ in 0..3 {
                    api.save_policy(&rec_a.id, a_policy).unwrap();
                }
            });
            let update_b = scope.spawn(|| {
                for _ in 0..3 {
                    api.save_policy(&rec_b.id, b_policy).unwrap();
                }
            });
            update_a.join().unwrap();
            update_b.join().unwrap();
        });
        let spec_a = StartSpec::new(&probe_exe).args(format!(
            "ping-v4 \"127.0.0.1\" \"{}\"",
            profile_a.join("stress-a.txt").display()
        ));
        let spec_b = StartSpec::new(&probe_exe).args(format!(
            "ping-v4 \"127.0.0.1\" \"{}\"",
            profile_b.join("stress-b.txt").display()
        ));
        let session_a = api.start_session(&rec_a.id, &spec_a).unwrap();
        let session_b = api.start_session(&rec_b.id, &spec_b).unwrap();
        session_a.wait();
        session_b.wait();
        let result_a = std::fs::read_to_string(profile_a.join("stress-a.txt"))
            .unwrap_or_default()
            .trim()
            .to_string();
        let result_b = std::fs::read_to_string(profile_b.join("stress-b.txt"))
            .unwrap_or_default()
            .trim()
            .to_string();
        assert_eq!(result_a, if round % 2 == 0 { "blocked" } else { "ok" });
        assert_eq!(result_b, if round % 2 == 0 { "ok" } else { "blocked" });
    }

    println!("SUMMARY|real-box-multibox-icmp-stress-coexist|ok");
    api.delete_box(&rec_a.id).unwrap();
    guard_a.disarm();
    api.delete_box(&rec_b.id).unwrap();
    guard_b.disarm();
}

#[test]
fn raw_non_echo_icmp_queries_are_denied_for_standard_sandbox_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let rec = api
        .create_box("os-test-icmp-raw", &Policy::default())
        .unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();

    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-icmp-raw-{}",
        std::process::id()
    ));
    let _stage_guard = DirGuard(stage.clone());
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, &sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, &sid, MappingAccess::ReadOnly).unwrap();
    }
    let profile = api.store().layout().profile_dir(&rec.id);
    let raw_send = |icmp_type: &str, target: &str, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        let spec = StartSpec::new(&probe_exe).args(format!(
            "icmp-raw \"{icmp_type}\" \"{target}\" \"{}\"",
            out.display()
        ));
        api.start_session(&rec.id, &spec).unwrap().wait();
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let deny_policy = Policy {
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };

    let allow = raw_send("13", "127.0.0.1", "raw-allow.txt");
    assert_eq!(
        allow, "err=10013",
        "standard sandbox raw ICMP send must be denied by Windows: {allow}"
    );
    api.save_policy(&rec.id, &deny_policy).unwrap();
    let blocked = raw_send("13", "127.0.0.1", "raw-deny.txt");
    assert_eq!(
        blocked, "err=10013",
        "standard sandbox raw ICMP send must stay denied: {blocked}"
    );
    api.save_policy(&rec.id, &Policy::default()).unwrap();
    let allow2 = raw_send("13", "127.0.0.1", "raw-allow2.txt");
    assert_eq!(allow2, "err=10013");

    println!("SUMMARY|real-box-icmp-raw|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

fn stage_virt_probe_for(sid: &str, tag: &str) -> (DirGuard, PathBuf) {
    let source_probe = std::env::var_os("ISOBOX_VIRT_PROBE")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-virt-probe")));
    let stage = PathBuf::from(format!(
        r"C:\ProgramData\isobox-{tag}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&stage);
    std::fs::create_dir_all(&stage).unwrap();
    let probe_exe = stage.join("probe.exe");
    std::fs::copy(&source_probe, &probe_exe).unwrap();
    if let Some(parent) = source_probe.parent() {
        let runtime = parent.join("vcruntime140.dll");
        if runtime.is_file() {
            let _ = std::fs::copy(&runtime, stage.join("vcruntime140.dll"));
        }
    }
    isobox::helper_ops::acl_grant_sid(&stage, sid, MappingAccess::ReadOnly).unwrap();
    isobox::helper_ops::acl_grant_sid(&probe_exe, sid, MappingAccess::ReadOnly).unwrap();
    let staged_runtime = stage.join("vcruntime140.dll");
    if staged_runtime.is_file() {
        isobox::helper_ops::acl_grant_sid(&staged_runtime, sid, MappingAccess::ReadOnly).unwrap();
    }
    (DirGuard(stage), probe_exe)
}

#[test]
fn real_box_file_rules_and_audit_details_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("v3-file-rule-os", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let (_stage_guard, probe_exe) = stage_virt_probe_for(&sid, "v3-filerule");

    let host = PathBuf::from(format!(
        r"C:\ProgramData\isobox-v3-filerule-host-{}",
        std::process::id()
    ));
    let _host_guard = DirGuard(host.clone());
    let _ = std::fs::remove_dir_all(&host);
    std::fs::create_dir_all(&host).unwrap();
    let blocked = host.join("blocked.txt");
    let isolated = host.join("isolated.txt");
    let allowed = host.join("allowed.txt");
    let default_new = host.join("default-new.txt");
    std::fs::write(&blocked, "host-blocked").unwrap();
    std::fs::write(&isolated, "host-isolated").unwrap();
    std::fs::write(&allowed, "host-allowed").unwrap();
    isobox::helper_ops::acl_grant_sid(&host, &sid, MappingAccess::ReadWrite).unwrap();

    let rules = RuleSet {
        rules: vec![
            FileRule {
                enabled: true,
                action: RuleAction::Block,
                access: RuleAccess::Write,
                path: blocked.to_string_lossy().into_owned(),
                process: None,
            },
            FileRule {
                enabled: true,
                action: RuleAction::Isolate,
                access: RuleAccess::Write,
                path: isolated.to_string_lossy().into_owned(),
                process: None,
            },
            FileRule {
                enabled: true,
                action: RuleAction::Allow,
                access: RuleAccess::Write,
                path: allowed.to_string_lossy().into_owned(),
                process: None,
            },
        ],
    };
    let block_id = rules.rules[0].rule_id().unwrap();
    let isolate_id = rules.rules[1].rule_id().unwrap();
    let allow_id = rules.rules[2].rule_id().unwrap();
    api.set_box_rules(&rec.id, &rules).unwrap();

    let profile = api.store().layout().profile_dir(&rec.id);
    let virtual_root = api.store().layout().box_dir(&rec.id).join("virtual");
    let run_probe = |args: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        let spec = StartSpec::new(&probe_exe).args(args);
        api.start_session(&rec.id, &spec).unwrap().wait();
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let details_after = |id: &BoxId| -> Vec<isobox::AuditDetailRecord> {
        api.query_audit_details(id, 0).unwrap().records
    };

    let block_result = run_probe(
        format!(
            "open-write \"{}\" \"sandbox-blocked\" \"{}\"",
            blocked.display(),
            profile.join("block-out.txt").display()
        ),
        "block-out.txt",
    );
    assert!(
        block_result.starts_with("err:"),
        "block rule must deny writes: {block_result}"
    );
    assert_eq!(std::fs::read_to_string(&blocked).unwrap(), "host-blocked");
    let records = details_after(&rec.id);
    let block_rec = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Blocked && r.path.to_ascii_lowercase().ends_with("blocked.txt")
        })
        .unwrap_or_else(|| panic!("missing blocked audit record: {records:?}"));
    assert_eq!(block_rec.rule_index, Some(0));
    assert_eq!(block_rec.rule_id, Some(block_id));

    let isolate_result = run_probe(
        format!(
            "open-write \"{}\" \"sandbox-isolated\" \"{}\"",
            isolated.display(),
            profile.join("isolate-out.txt").display()
        ),
        "isolate-out.txt",
    );
    assert_eq!(
        isolate_result, "ok",
        "isolate rule must permit virtual write"
    );
    assert_eq!(
        std::fs::read_to_string(&isolated).unwrap(),
        "host-isolated",
        "host content must stay untouched"
    );
    let host_rel = isolated.strip_prefix(r"C:\").unwrap();
    let v_isolated = virtual_root.join("C").join(host_rel);
    assert!(
        v_isolated.is_file(),
        "isolated write must land in virtual layer: {}",
        v_isolated.display()
    );
    assert!(
        std::fs::read_to_string(&v_isolated)
            .unwrap()
            .starts_with("sandbox-isolated")
    );
    let records = details_after(&rec.id);
    let isolate_rec = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Isolated
                && r.path.to_ascii_lowercase().ends_with("isolated.txt")
        })
        .unwrap_or_else(|| panic!("missing isolated audit record: {records:?}"));
    assert_eq!(isolate_rec.rule_index, Some(1));
    assert_eq!(isolate_rec.rule_id, Some(isolate_id));
    let redirect = isolate_rec.redirect.clone().unwrap_or_default();
    assert!(
        redirect.to_ascii_lowercase().contains("virtual")
            && redirect.to_ascii_lowercase().ends_with("isolated.txt"),
        "unexpected redirect target: {redirect:?}"
    );

    let allow_result = run_probe(
        format!(
            "open-write \"{}\" \"sandbox-allowed\" \"{}\"",
            allowed.display(),
            profile.join("allow-out.txt").display()
        ),
        "allow-out.txt",
    );
    assert_eq!(allow_result, "ok", "allow rule must permit host write");
    assert!(
        std::fs::read_to_string(&allowed)
            .unwrap()
            .starts_with("sandbox-allowed"),
        "allow rule must write through to host"
    );
    let records = details_after(&rec.id);
    let allow_rec = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Allowed && r.path.to_ascii_lowercase().ends_with("allowed.txt")
        })
        .unwrap_or_else(|| panic!("missing allowed audit record: {records:?}"));
    assert_eq!(allow_rec.rule_index, Some(2));
    assert_eq!(allow_rec.rule_id, Some(allow_id));

    let default_result = run_probe(
        format!(
            "create-write \"{}\" \"default-virtual\" \"{}\"",
            default_new.display(),
            profile.join("default-out.txt").display()
        ),
        "default-out.txt",
    );
    assert_eq!(default_result, "ok", "default virtualize must allow create");
    assert!(!default_new.exists(), "default route must not write host");
    let records = details_after(&rec.id);
    let default_rec = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Isolated
                && r.path.to_ascii_lowercase().ends_with("default-new.txt")
        })
        .unwrap_or_else(|| panic!("missing default isolation audit: {records:?}"));
    assert_eq!(default_rec.rule_index, None);
    assert_eq!(default_rec.rule_id, None);
    assert!(
        default_rec
            .redirect
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .ends_with("default-new.txt")
    );

    println!("SUMMARY|real-box-v3-file-rules-audit|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_icmp_rules_and_audit_details_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        network: NetworkPolicy {
            mode: NetworkMode::DenyAll,
            cidrs: Vec::new(),
            domains: Vec::new(),
            inbound: Default::default(),
        },
        ..Policy::default()
    };
    let rec = api.create_box("v3-icmp-rule-os", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let (_stage_guard, probe_exe) = stage_virt_probe_for(&sid, "v3-icmprule");

    let rules = IcmpRuleSet {
        rules: vec![
            IcmpRule {
                enabled: true,
                action: NetworkRuleAction::Allow,
                icmp_type: Some(8),
                icmp_code: None,
                cidr: Some("127.0.0.2/32".parse().unwrap()),
            },
            IcmpRule {
                enabled: true,
                action: NetworkRuleAction::Block,
                icmp_type: Some(8),
                icmp_code: None,
                cidr: Some("127.0.0.1/32".parse().unwrap()),
            },
            IcmpRule {
                enabled: true,
                action: NetworkRuleAction::Block,
                icmp_type: Some(128),
                icmp_code: None,
                cidr: Some("::1/128".parse().unwrap()),
            },
        ],
    };
    api.set_box_icmp_rules(&rec.id, &rules).unwrap();
    let profile = api.store().layout().profile_dir(&rec.id);
    let ping = |mode: &str, target: &str, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        let spec =
            StartSpec::new(&probe_exe).args(format!("{mode} \"{target}\" \"{}\"", out.display()));
        api.start_session(&rec.id, &spec).unwrap().wait();
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };
    let details_after = |id: &BoxId| -> Vec<isobox::AuditDetailRecord> {
        api.query_audit_details(id, 0).unwrap().records
    };

    let allow = ping("ping-v4", "127.0.0.2", "icmp-allow.txt");
    assert_eq!(
        allow, "ok",
        "explicit allow rule must override base deny-all"
    );
    let records = details_after(&rec.id);
    let allow_rec = records
        .iter()
        .find(|r| r.path.starts_with("icmp:8") && r.path.contains("127.0.0.2"))
        .unwrap_or_else(|| panic!("missing explicit ICMP allow audit: {records:?}"));
    assert_eq!(allow_rec.result, AuditResult::Allowed);
    assert_eq!(allow_rec.rule_index, Some(0));

    let block = ping("ping-v4", "127.0.0.1", "icmp-block.txt");
    assert_eq!(block, "blocked", "explicit block rule must deny ping");
    let records = details_after(&rec.id);
    let block_rec = records
        .iter()
        .find(|r| r.path.starts_with("icmp:8") && r.path.contains("127.0.0.1"))
        .unwrap_or_else(|| panic!("missing explicit ICMP block audit: {records:?}"));
    assert_eq!(block_rec.result, AuditResult::Blocked);
    assert_eq!(block_rec.rule_index, Some(1));

    let block_v6 = ping("ping-v6", "::1", "icmp-block-v6.txt");
    assert_eq!(
        block_v6, "blocked",
        "IPv6 explicit block rule must deny ping"
    );
    let records = details_after(&rec.id);
    let block_v6_rec = records
        .iter()
        .find(|r| r.path.starts_with("icmp6:128") && r.path.contains("::1"))
        .unwrap_or_else(|| panic!("missing IPv6 ICMP block audit: {records:?}"));
    assert_eq!(block_v6_rec.result, AuditResult::Blocked);
    assert_eq!(block_v6_rec.rule_index, Some(2));

    api.set_box_icmp_rules(&rec.id, &IcmpRuleSet::default())
        .unwrap();
    let base_block = ping("ping-v4", "127.0.0.2", "icmp-base.txt");
    assert_eq!(
        base_block, "blocked",
        "base deny-all must block when no explicit rule matches"
    );
    let records = details_after(&rec.id);
    let base_rec = records
        .iter()
        .find(|r| r.path.starts_with("icmp:8") && r.path.contains("127.0.0.2"))
        .unwrap_or_else(|| panic!("missing base ICMP deny audit: {records:?}"));
    assert_eq!(base_rec.result, AuditResult::Blocked);
    assert_eq!(base_rec.rule_index, None);

    println!("SUMMARY|real-box-v3-icmp-rules-audit|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_process_rules_block_and_allow_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("v3-proc-rule-os", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let (_stage_guard, probe_exe) = stage_virt_probe_for(&sid, "v3-procrule");
    let child_exe = probe_exe.with_file_name("child.exe");
    std::fs::copy(&probe_exe, &child_exe).unwrap();
    isobox::helper_ops::acl_grant_sid(&child_exe, &sid, MappingAccess::ReadOnly).unwrap();
    let profile = api.store().layout().profile_dir(&rec.id);

    api.set_box_process_rules(
        &rec.id,
        &ProcessRuleSet {
            rules: vec![ProcessRule {
                enabled: true,
                action: ProcessRuleAction::Block,
                image: "child.exe".to_string(),
            }],
        },
    )
    .unwrap();
    let block_out = profile.join("proc-spawn-block.txt");
    let block_spec = StartSpec::new(&probe_exe).args(format!(
        "spawn-child-write \"{}\" \"{}\" \"{}\"",
        child_exe.display(),
        profile.join("child-blocked.txt").display(),
        block_out.display()
    ));
    api.start_session(&rec.id, &block_spec).unwrap().wait();
    let proc_block_out = std::fs::read_to_string(&block_out).unwrap_or_default();
    assert!(
        proc_block_out.starts_with("err="),
        "child.exe must be blocked by process rule: {proc_block_out:?}"
    );
    assert!(!profile.join("child-blocked.txt").exists());
    let records = api.query_audit_details(&rec.id, 0).unwrap().records;
    let block_rec = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Blocked
                && (r.process.to_ascii_lowercase().contains("child.exe")
                    || r.path.to_ascii_lowercase().ends_with("child.exe"))
        })
        .unwrap_or_else(|| panic!("missing blocked process audit: {records:?}"));
    assert_eq!(block_rec.rule_index, Some(0));

    api.set_box_process_rules(
        &rec.id,
        &ProcessRuleSet {
            rules: vec![ProcessRule {
                enabled: true,
                action: ProcessRuleAction::Allow,
                image: "child.exe".to_string(),
            }],
        },
    )
    .unwrap();
    let allow_out = profile.join("proc-spawn-allow.txt");
    let allow_spec = StartSpec::new(&probe_exe).args(format!(
        "spawn-child-write \"{}\" \"{}\" \"{}\"",
        child_exe.display(),
        profile.join("child-allowed.txt").display(),
        allow_out.display()
    ));
    api.start_session(&rec.id, &allow_spec).unwrap().wait();
    let spawn_out = std::fs::read_to_string(&allow_out).unwrap_or_default();
    assert_eq!(
        spawn_out, "ok",
        "allow rule must permit child.exe: {spawn_out}"
    );
    assert_eq!(
        std::fs::read_to_string(profile.join("child-allowed.txt")).unwrap_or_default(),
        "child-ok"
    );
    let records = api.query_audit_details(&rec.id, 0).unwrap().records;
    let allow_rec = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Allowed
                && (r.process.to_ascii_lowercase().contains("child.exe")
                    || r.path.to_ascii_lowercase().ends_with("child.exe"))
        })
        .unwrap_or_else(|| panic!("missing allowed process audit: {records:?}"));
    assert_eq!(allow_rec.rule_index, Some(0));

    println!("SUMMARY|real-box-v3-process-rules-audit|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn real_box_registry_rules_and_value_hiding_with_driver() {
    require_admin();
    let tmp = TempRoot::new();
    let helper_path = std::env::var_os("ISOBOX_HELPER")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_BIN_EXE_isobox-helper")));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(ElevatedHelper::new(helper_path, LaunchMode::Direct)),
    );
    let key_dos = r"HKLM\SOFTWARE\IsBoxRegMultibox".to_string();
    let _ = std::process::Command::new("reg.exe")
        .args(["delete", &key_dos, "/f"])
        .output();
    let _key_guard = RegKeyGuard(key_dos.clone());
    for args in [
        vec!["add", key_dos.as_str(), "/ve", "/d", "host-default", "/f"],
        vec![
            "add",
            key_dos.as_str(),
            "/v",
            "Blocked",
            "/d",
            "host-blocked",
            "/f",
        ],
        vec![
            "add",
            key_dos.as_str(),
            "/v",
            "Visible",
            "/d",
            "host-visible",
            "/f",
        ],
    ] {
        let out = std::process::Command::new("reg.exe")
            .args(&args)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "host reg setup failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    let policy = Policy {
        virtualization: VirtualizationPolicy {
            files: true,
            strategy: WriteStrategy::Virtualize,
        },
        ..Policy::default()
    };
    let rec = api.create_box("v3-reg-rule-os", &policy).unwrap();
    let mut guard = BoxGuard::new(&api, rec.id.clone());
    let sid = lookup_account_sid(rec.id.as_str()).unwrap();
    let (_stage_guard, probe_exe) = stage_virt_probe_for(&sid, "v3-regrule");
    let profile = api.store().layout().profile_dir(&rec.id);
    let run_probe = |prefix: String, out_name: &str| -> String {
        let out = profile.join(out_name);
        let _ = std::fs::remove_file(&out);
        let spec = StartSpec::new(&probe_exe).args(format!("{prefix} \"{}\"", out.display()));
        api.start_session(&rec.id, &spec).unwrap().wait();
        std::fs::read_to_string(&out)
            .unwrap_or_default()
            .trim()
            .to_string()
    };

    let key_rule = RegistryRule {
        enabled: true,
        action: RuleAction::Block,
        access: RuleAccess::Any,
        path: key_dos.clone(),
        process: None,
    };
    let key_rule_id = key_rule.rule_id().unwrap();
    api.set_box_registry_rules(
        &rec.id,
        &RegistryRuleSet {
            rules: vec![key_rule],
        },
    )
    .unwrap();
    let block_result = run_probe("reg-burst \"A\"".to_string(), "reg-block.txt");
    assert!(
        block_result.starts_with("err:"),
        "blocked registry key rule must deny key creation: {block_result}"
    );
    let records = api.query_audit_details(&rec.id, 0).unwrap().records;
    let block_rec = records
        .iter()
        .find(|r| r.result == AuditResult::Blocked && r.rule_id == Some(key_rule_id))
        .unwrap_or_else(|| panic!("missing registry key rule audit: {records:?}"));
    assert_eq!(block_rec.rule_index, Some(0));

    api.set_box_registry_rules(&rec.id, &RegistryRuleSet::default())
        .unwrap();
    let value_rules = RegistryValueRuleSet {
        rules: vec![
            RegistryValueRule {
                enabled: true,
                action: RuleAction::Block,
                access: RuleAccess::Read,
                path: key_dos.clone(),
                value: "Blocked".to_string(),
                process: None,
            },
            RegistryValueRule {
                enabled: true,
                action: RuleAction::Isolate,
                access: RuleAccess::Any,
                path: key_dos.clone(),
                value: "(Default)".to_string(),
                process: None,
            },
        ],
    };
    api.set_box_registry_value_rules(&rec.id, &value_rules)
        .unwrap();

    let vblocked = run_probe("reg-get \"Blocked\"".to_string(), "reg-vblocked.txt");
    assert!(
        !vblocked.contains("host-blocked") && vblocked.starts_with("err="),
        "blocked value query must not expose host value: {vblocked}"
    );
    let records = api.query_audit_details(&rec.id, 0).unwrap().records;
    let value_block = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Blocked && r.path.to_ascii_lowercase().ends_with("\\blocked")
        })
        .unwrap_or_else(|| panic!("missing blocked value audit: {records:?}"));
    assert_eq!(value_block.rule_index, Some(0));

    let vdef_host = run_probe("reg-get \"\"".to_string(), "reg-vdef-host.txt");
    assert!(
        !vdef_host.contains("host-default") && vdef_host.starts_with("err="),
        "isolated default value query must hide host default: {vdef_host}"
    );
    let records = api.query_audit_details(&rec.id, 0).unwrap().records;
    let value_isolate = records
        .iter()
        .find(|r| {
            r.result == AuditResult::Isolated && r.path.to_ascii_lowercase().contains("(default)")
        })
        .unwrap_or_else(|| panic!("missing isolated default value audit: {records:?}"));
    assert_eq!(value_isolate.rule_index, Some(1));

    let venum1 = run_probe("reg-enum".to_string(), "reg-venum1.txt");
    assert!(
        venum1.contains("Visible")
            && !venum1.contains("host-blocked")
            && !venum1.contains("host-default"),
        "enumeration must hide blocked and isolated host values: {venum1}"
    );

    let vset = run_probe(
        "reg-set \"\" \"virt-default\"".to_string(),
        "reg-vsetdef.txt",
    );
    assert_eq!(vset, "ok", "isolated default write must succeed");
    let records = api.query_audit_details(&rec.id, 0).unwrap().records;
    assert!(
        records.iter().any(|r| r.result == AuditResult::Isolated
            && r.path.to_ascii_lowercase().contains("(default)")
            && r.rule_index == Some(1)),
        "missing isolated default write audit: {records:?}"
    );
    let vdef_virt = run_probe("reg-get \"\"".to_string(), "reg-vdef-virt.txt");
    assert_eq!(
        vdef_virt, "virt-default",
        "isolated default write must be readable in virtual view"
    );
    let venum2 = run_probe("reg-enum".to_string(), "reg-venum2.txt");
    assert!(
        venum2.contains("Visible")
            && venum2.contains("(Default)=virt-default")
            && !venum2.contains("host-blocked")
            && !venum2.contains("host-default"),
        "virtual enumeration must keep isolated default virtual and hide host values: {venum2}"
    );

    let host_default = std::process::Command::new("reg.exe")
        .args(["query", &key_dos, "/ve"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&host_default.stdout).contains("host-default"),
        "host default value must stay untouched"
    );
    let host_blocked = std::process::Command::new("reg.exe")
        .args(["query", &key_dos, "/v", "Blocked"])
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&host_blocked.stdout).contains("host-blocked"),
        "host Blocked value must stay untouched"
    );

    println!("SUMMARY|real-box-v3-registry-rules-values|ok");
    api.delete_box(&rec.id).unwrap();
    guard.disarm();
}

#[test]
fn driver_capabilities_report_v3_features() {
    require_admin();
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, helper());
    let status = api.driver_status().expect("driver status query");
    assert_eq!(status.protocol, 2);
    assert_eq!(status.icmp_protocol, 1);
    assert!(status.compatible());
    for capability in [
        isobox::driver::DRIVER_CAPABILITY_STATUS_QUERY,
        isobox::driver::DRIVER_CAPABILITY_AUDIT_QUERY,
        isobox::driver::DRIVER_CAPABILITY_FILE_RULES,
        isobox::driver::DRIVER_CAPABILITY_REGISTRY_RULES,
        isobox::driver::DRIVER_CAPABILITY_PROCESS_RULES,
        isobox::driver::DRIVER_CAPABILITY_REGISTRY_VALUE_RULES,
        isobox::driver::DRIVER_CAPABILITY_ICMP_RULES,
        isobox::driver::DRIVER_CAPABILITY_AUDIT_DETAILS,
    ] {
        assert!(
            status.supports(capability),
            "missing capability bit {capability:#x} in {status:?}"
        );
    }
    println!("SUMMARY|real-box-v3-driver-capabilities|ok");
}
