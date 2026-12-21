use isobox::platform::env::{
    encode_env_block, merge_env, sandbox_identity_env, sandbox_profile_env, sanitize_host_env,
};
use std::collections::BTreeMap;
use std::path::Path;

fn map(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

#[test]
fn merge_env_later_layers_win_case_insensitively() {
    let base = map(&[("Path", r"C:\a"), ("FOO", "1")]);
    let overlay = map(&[("PATH", r"C:\b"), ("BAR", "2")]);
    let merged = merge_env(&[base, overlay]);
    assert_eq!(merged.get("PATH").map(String::as_str), Some(r"C:\b"));
    assert_eq!(merged.get("Path"), None);
    assert_eq!(merged.get("FOO").map(String::as_str), Some("1"));
    assert_eq!(merged.get("BAR").map(String::as_str), Some("2"));
}

#[test]
fn encode_env_block_is_sorted_and_double_nul_terminated() {
    let env = map(&[("B", "2"), ("A", "1")]);
    let block = encode_env_block(&env);
    let expected: Vec<u16> = "A=1\0B=2\0\0".encode_utf16().collect();
    assert_eq!(block, expected);
}

#[test]
fn sandbox_profile_env_points_inside_profile() {
    let profile = Path::new(r"C:\isobox-root\boxes\ibx_0123456789ab\profile");
    let env = sandbox_profile_env(profile);
    assert_eq!(
        env["USERPROFILE"].as_str(),
        profile.to_string_lossy().as_ref()
    );
    assert!(env["APPDATA"].ends_with(r"profile\AppData\Roaming"));
    assert!(env["LOCALAPPDATA"].ends_with(r"profile\AppData\Local"));
    assert!(env["TEMP"].ends_with(r"profile\AppData\Local\Temp"));
    assert_eq!(env["TEMP"], env["TMP"]);
}

#[test]
fn sandbox_identity_env_sets_account_domain_and_home() {
    let profile = Path::new(r"D:\root\boxes\ibx_0123456789ab\profile");
    let env = sandbox_identity_env(profile, "ibx_0123456789ab");
    assert_eq!(env["USERNAME"], "ibx_0123456789ab");
    assert_eq!(env["HOMEDRIVE"], "D:");
    assert_eq!(env["HOMEPATH"], r"\root\boxes\ibx_0123456789ab\profile");
    if let Ok(computer) = std::env::var("COMPUTERNAME") {
        assert_eq!(env["USERDOMAIN"], computer);
        assert_eq!(env["LOGONSERVER"], format!(r"\\{computer}"));
    }
}

#[test]
fn host_env_is_filtered_to_system_allowlist() {
    let vars = map(&[
        ("Path", r"C:\Windows\system32"),
        ("SystemRoot", r"C:\Windows"),
        ("ProgramFiles", r"C:\Program Files"),
        ("COMPUTERNAME", "HOSTPC"),
        ("AWS_SECRET_ACCESS_KEY", "top-secret"),
        ("GITHUB_TOKEN", "ghp_secret"),
        ("USERNAME", "hostuser"),
        ("USERPROFILE", r"C:\Users\hostuser"),
        ("OneDrive", r"C:\Users\hostuser\OneDrive"),
        ("TEMP", r"C:\Users\hostuser\AppData\Local\Temp"),
    ]);
    let filtered = sanitize_host_env(vars);
    assert_eq!(
        filtered.get("Path").map(String::as_str),
        Some(r"C:\Windows\system32")
    );
    assert_eq!(
        filtered.get("SystemRoot").map(String::as_str),
        Some(r"C:\Windows")
    );
    assert_eq!(
        filtered.get("ProgramFiles").map(String::as_str),
        Some(r"C:\Program Files")
    );
    assert_eq!(
        filtered.get("COMPUTERNAME").map(String::as_str),
        Some("HOSTPC")
    );
    for dropped in [
        "AWS_SECRET_ACCESS_KEY",
        "GITHUB_TOKEN",
        "USERNAME",
        "USERPROFILE",
        "OneDrive",
        "TEMP",
    ] {
        assert!(!filtered.contains_key(dropped), "leaked {dropped}");
    }
}
