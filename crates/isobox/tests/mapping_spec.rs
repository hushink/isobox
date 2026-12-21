use isobox::{effective_mappings, validate_host_path, validate_mappings, Mapping, MappingAccess, Policy};
use std::path::{Path, PathBuf};

fn mapping(path: &str, access: MappingAccess) -> Mapping {
    Mapping {
        host_path: PathBuf::from(path),
        access,
    }
}

fn policy_with(mappings: Vec<Mapping>, auto_read_only_exe_dir: bool) -> Policy {
    Policy {
        mappings,
        auto_read_only_exe_dir,
        ..Policy::default()
    }
}

#[test]
fn auto_maps_executable_directory_read_only() {
    let policy = policy_with(vec![], true);
    let out = effective_mappings(&policy, Path::new(r"C:\Apps\Demo\app.exe")).unwrap();
    assert_eq!(
        out,
        vec![mapping(r"C:\Apps\Demo", MappingAccess::ReadOnly)]
    );
}

#[test]
fn auto_mapping_can_be_disabled() {
    let policy = policy_with(vec![], false);
    let out = effective_mappings(&policy, Path::new(r"C:\Apps\Demo\app.exe")).unwrap();
    assert!(out.is_empty());
}

#[test]
fn existing_rw_mapping_of_exe_dir_is_not_duplicated() {
    let policy = policy_with(
        vec![mapping(r"C:\Apps\Demo", MappingAccess::ReadWrite)],
        true,
    );
    let out = effective_mappings(&policy, Path::new(r"C:\Apps\Demo\app.exe")).unwrap();
    assert_eq!(
        out,
        vec![mapping(r"C:\Apps\Demo", MappingAccess::ReadWrite)]
    );
}

#[test]
fn parent_mapping_covers_exe_dir() {
    let policy = policy_with(vec![mapping(r"C:\Apps", MappingAccess::ReadOnly)], true);
    let out = effective_mappings(&policy, Path::new(r"C:\Apps\Demo\app.exe")).unwrap();
    assert_eq!(out, vec![mapping(r"C:\Apps", MappingAccess::ReadOnly)]);
}

#[test]
fn narrower_mapping_does_not_cover_exe_dir() {
    let policy = policy_with(
        vec![mapping(r"C:\Apps\Demo\sub", MappingAccess::ReadOnly)],
        true,
    );
    let out = effective_mappings(&policy, Path::new(r"C:\Apps\Demo\app.exe")).unwrap();
    assert_eq!(
        out,
        vec![
            mapping(r"C:\Apps\Demo\sub", MappingAccess::ReadOnly),
            mapping(r"C:\Apps\Demo", MappingAccess::ReadOnly),
        ]
    );
}

#[test]
fn coverage_is_case_insensitive() {
    let policy = policy_with(vec![mapping(r"c:\apps", MappingAccess::ReadOnly)], true);
    let out = effective_mappings(&policy, Path::new(r"C:\Apps\Demo\app.exe")).unwrap();
    assert_eq!(out, vec![mapping(r"c:\apps", MappingAccess::ReadOnly)]);
}

#[test]
fn relative_exe_path_is_rejected() {
    let policy = policy_with(vec![], true);
    assert!(effective_mappings(&policy, Path::new(r"Apps\Demo\app.exe")).is_err());
}

#[test]
fn executable_at_drive_root_does_not_auto_map_the_drive() {
    let policy = policy_with(vec![], true);
    let out = effective_mappings(&policy, Path::new(r"C:\app.exe")).unwrap();
    assert!(out.is_empty());
}

#[test]
fn validate_host_path_rejects_bad_paths() {
    assert!(validate_host_path(Path::new(r"data\input")).is_err());
    assert!(validate_host_path(Path::new(r"C:\Data\..\Windows")).is_err());
    assert!(validate_host_path(Path::new(r"C:\")).is_err());
    assert!(validate_host_path(Path::new(r"C:\Data\Input")).is_ok());
    assert!(validate_host_path(Path::new(r"C:\Data")).is_ok());
}

#[test]
fn validate_mappings_rejects_duplicates() {
    let exact = vec![
        mapping(r"C:\Data", MappingAccess::ReadOnly),
        mapping(r"C:\Data", MappingAccess::ReadOnly),
    ];
    assert!(validate_mappings(&exact).is_err());

    let case_variant = vec![
        mapping(r"C:\Data", MappingAccess::ReadOnly),
        mapping(r"c:\data", MappingAccess::ReadWrite),
    ];
    assert!(validate_mappings(&case_variant).is_err());

    let trailing_sep = vec![
        mapping(r"C:\Data", MappingAccess::ReadOnly),
        mapping(r"C:\Data\", MappingAccess::ReadOnly),
    ];
    assert!(validate_mappings(&trailing_sep).is_err());
}

#[test]
fn validate_mappings_accepts_nested_paths() {
    let nested = vec![
        mapping(r"C:\Data", MappingAccess::ReadOnly),
        mapping(r"C:\Data\Out", MappingAccess::ReadWrite),
    ];
    assert!(validate_mappings(&nested).is_ok());
}
