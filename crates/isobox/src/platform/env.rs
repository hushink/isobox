use std::collections::BTreeMap;
use std::path::Path;

/// Merge environment layers; later layers win on case-insensitive key match
/// (Windows environment names are case-insensitive).
pub fn merge_env(layers: &[BTreeMap<String, String>]) -> BTreeMap<String, String> {
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    for layer in layers {
        for (key, value) in layer {
            let lower = key.to_ascii_lowercase();
            let existing = merged
                .keys()
                .find(|k| k.to_ascii_lowercase() == lower)
                .cloned();
            if let Some(old_key) = existing {
                merged.remove(&old_key);
            }
            merged.insert(key.clone(), value.clone());
        }
    }
    merged
}

/// Encode as a UTF-16 environment block (sorted names, double NUL terminated).
pub fn encode_env_block(env: &BTreeMap<String, String>) -> Vec<u16> {
    let mut entries: Vec<(&String, &String)> = env.iter().collect();
    entries.sort_by_key(|(k, _)| k.to_ascii_lowercase());
    let mut block = Vec::new();
    for (key, value) in entries {
        block.extend(format!("{key}={value}").encode_utf16());
        block.push(0);
    }
    block.push(0);
    block
}

const HOST_ENV_ALLOWLIST: &[&str] = &[
    "ALLUSERSPROFILE",
    "COMSPEC",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMFILES(X86)",
    "COMMONPROGRAMW6432",
    "COMPUTERNAME",
    "DRIVERDATA",
    "NUMBER_OF_PROCESSORS",
    "OS",
    "PATH",
    "PATHEXT",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMFILES(X86)",
    "PROGRAMW6432",
    "PUBLIC",
    "SYSTEMDRIVE",
    "SYSTEMROOT",
    "WINDIR",
];

/// Copy only host variables that describe the Windows installation and
/// machine; user-specific paths, identity variables and arbitrary host
/// variables (which may hold credentials) must not leak into the sandbox.
/// Profile/identity layers and the policy `env` layer supply the rest.
pub fn sanitize_host_env(
    vars: impl IntoIterator<Item = (String, String)>,
) -> BTreeMap<String, String> {
    vars.into_iter()
        .filter(|(key, _)| {
            HOST_ENV_ALLOWLIST
                .iter()
                .any(|allowed| key.eq_ignore_ascii_case(allowed))
        })
        .collect()
}

pub fn host_env() -> BTreeMap<String, String> {
    sanitize_host_env(std::env::vars())
}

/// Profile-derived variables pointing into the box data directory so apps
/// write into the sandbox profile rather than the host profile.
pub fn sandbox_profile_env(profile_dir: &Path) -> BTreeMap<String, String> {
    let appdata = profile_dir.join("AppData").join("Roaming");
    let local = profile_dir.join("AppData").join("Local");
    let temp = local.join("Temp");
    let mut env = BTreeMap::new();
    env.insert(
        "USERPROFILE".to_string(),
        profile_dir.to_string_lossy().into_owned(),
    );
    env.insert(
        "APPDATA".to_string(),
        appdata.to_string_lossy().into_owned(),
    );
    env.insert(
        "LOCALAPPDATA".to_string(),
        local.to_string_lossy().into_owned(),
    );
    env.insert("TEMP".to_string(), temp.to_string_lossy().into_owned());
    env.insert("TMP".to_string(), temp.to_string_lossy().into_owned());
    env
}

/// Identity variables for the sandbox account. Host identity variables
/// (host user name, host home path, domain logon server) must not leak into
/// the sandbox or apps may address the host profile or wrong domain.
pub fn sandbox_identity_env(profile_dir: &Path, account: &str) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    env.insert("USERNAME".to_string(), account.to_string());
    if let Ok(computer) = std::env::var("COMPUTERNAME")
        && !computer.is_empty()
    {
        env.insert("USERDOMAIN".to_string(), computer.clone());
        env.insert("LOGONSERVER".to_string(), format!(r"\\{computer}"));
    }
    let profile = profile_dir.to_string_lossy();
    if profile.len() > 2
        && profile.as_bytes()[0].is_ascii_alphabetic()
        && profile.as_bytes()[1] == b':'
        && profile.as_bytes()[2] == b'\\'
    {
        env.insert("HOMEDRIVE".to_string(), profile[..2].to_string());
        env.insert("HOMEPATH".to_string(), profile[2..].to_string());
    } else {
        env.insert("HOMEDRIVE".to_string(), String::new());
        env.insert("HOMEPATH".to_string(), profile.into_owned());
    }
    env
}
