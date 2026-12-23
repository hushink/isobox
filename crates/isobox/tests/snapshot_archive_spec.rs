use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::{SnapshotKind, SnapshotMetaStore};
use isobox::snapshot::SnapshotError;
use isobox::snapshot_archive::SNAPSHOT_ARCHIVE_VERSION;
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-snaparc-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct NoopHelper;

impl HelperClient for NoopHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }
}

fn write_archive(path: &std::path::Path, manifest: &serde_json::Value, data: &[u8]) {
    let manifest_bytes = serde_json::to_vec(manifest).unwrap();
    let mut out = Vec::new();
    out.extend_from_slice(b"ISOBXSNP");
    out.extend_from_slice(&SNAPSHOT_ARCHIVE_VERSION.to_le_bytes());
    out.extend_from_slice(&(manifest_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(&manifest_bytes);
    out.extend_from_slice(data);
    std::fs::write(path, out).unwrap();
}

fn manifest(entries: &[(&str, &str, u64)]) -> serde_json::Value {
    serde_json::json!({
        "version": 1,
        "snapshot_name": "original",
        "snapshot_kind": "manual",
        "created_at_ms": 1234,
        "entries": entries.iter().map(|(layer, path, size)| {
            serde_json::json!({ "layer": layer, "path": path, "size_bytes": size })
        }).collect::<Vec<_>>(),
    })
}

#[test]
fn export_and_import_snapshot_archive_roundtrip() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();
    let profile = layout.profile_dir(&rec.id);
    std::fs::create_dir_all(profile.join("dir")).unwrap();
    std::fs::write(profile.join("p.txt"), b"profile-data").unwrap();
    std::fs::write(profile.join("dir").join("x.bin"), vec![7u8; 9]).unwrap();
    let virt = layout.virtual_dir(&rec.id);
    let virt_file = virt.join("C").join("Users").join("test").join("v.txt");
    std::fs::create_dir_all(virt_file.parent().unwrap()).unwrap();
    std::fs::write(&virt_file, b"virtual-data").unwrap();
    api.create_snapshot(&rec.id, "snap1").unwrap();
    let original = api
        .list_snapshot_info(&rec.id)
        .unwrap()
        .into_iter()
        .find(|info| info.name == "snap1")
        .unwrap();

    let archive_path = tmp.0.join("snap1.isosnap");
    let info = api
        .export_snapshot_archive(&rec.id, "snap1", &archive_path)
        .unwrap();
    assert_eq!(info.path, archive_path);
    assert_eq!(info.snapshot, "snap1");
    assert_eq!(info.version, SNAPSHOT_ARCHIVE_VERSION);
    assert_eq!(info.file_count, 3);
    assert_eq!(info.total_bytes, 12 + 9 + 12);
    assert!(archive_path.is_file());

    api.delete_snapshot(&rec.id, "snap1").unwrap();
    std::fs::remove_file(profile.join("p.txt")).unwrap();
    std::fs::remove_file(virt_file.clone()).unwrap();

    let imported = api
        .import_snapshot_archive(&rec.id, &archive_path, "restored")
        .unwrap();
    assert_eq!(imported.name, "restored");
    assert_eq!(imported.kind, SnapshotKind::Manual);
    assert_eq!(imported.created_at_ms, original.created_at_ms);
    assert_eq!(imported.file_count, 3);
    assert!(
        api.list_snapshots(&rec.id)
            .unwrap()
            .contains(&"restored".to_string())
    );
    assert_eq!(
        api.list_snapshot_info(&rec.id)
            .unwrap()
            .iter()
            .find(|s| s.name == "restored")
            .unwrap()
            .kind,
        SnapshotKind::Manual
    );

    api.restore_snapshot(&rec.id, "restored").unwrap();
    assert_eq!(
        std::fs::read(profile.join("p.txt")).unwrap(),
        b"profile-data"
    );
    assert_eq!(
        std::fs::read(profile.join("dir").join("x.bin")).unwrap(),
        vec![7u8; 9]
    );
    assert_eq!(std::fs::read(&virt_file).unwrap(), b"virtual-data");

    assert!(matches!(
        api.export_snapshot_archive(&rec.id, "missing", &tmp.0.join("x.isosnap")),
        Err(IsoboxError::Snapshot(SnapshotError::NotFound(_)))
    ));
    assert!(matches!(
        api.import_snapshot_archive(&rec.id, &archive_path, "restored"),
        Err(IsoboxError::Snapshot(SnapshotError::AlreadyExists(_)))
    ));
}

#[test]
fn import_rejects_malformed_and_unsafe_archives() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let layout = api.store().layout();
    let archive = tmp.0.join("bad.isosnap");

    for (entries, data) in [
        (manifest(&[("profile", "../evil.txt", 1)]), b"x".to_vec()),
        (
            manifest(&[("profile", "a/../../evil.txt", 1)]),
            b"x".to_vec(),
        ),
        (manifest(&[("profile", "/absolute.txt", 1)]), b"x".to_vec()),
        (manifest(&[("profile", r"dir\evil.txt", 1)]), b"x".to_vec()),
        (manifest(&[("profile", "bad:name.txt", 1)]), b"x".to_vec()),
        (
            manifest(&[("profile", "a.txt", 1), ("profile", "A.TXT", 1)]),
            b"xx".to_vec(),
        ),
        (manifest(&[("profile", "a.txt", 2)]), b"x".to_vec()),
    ] {
        write_archive(&archive, &entries, &data);
        let err = api
            .import_snapshot_archive(&rec.id, &archive, "unsafe")
            .unwrap_err();
        assert!(
            matches!(err, IsoboxError::Snapshot(SnapshotError::InvalidArchive(_))),
            "{err:?}"
        );
        assert!(!layout.snapshot_dir(&rec.id, "unsafe").unwrap().exists());
    }
    assert!(!tmp.0.join("evil.txt").exists());

    // Bad magic/version/truncation/trailing bytes.
    std::fs::write(&archive, b"BADMAGIC").unwrap();
    assert!(
        api.import_snapshot_archive(&rec.id, &archive, "bad")
            .is_err()
    );
    write_archive(&archive, &manifest(&[("profile", "ok.txt", 1)]), b"x");
    let mut bytes = std::fs::read(&archive).unwrap();
    let mut bad_version = bytes.clone();
    let version_off = 8;
    bad_version[version_off..version_off + 4].copy_from_slice(&99u32.to_le_bytes());
    std::fs::write(&archive, &bad_version).unwrap();
    assert!(matches!(
        api.import_snapshot_archive(&rec.id, &archive, "bad"),
        Err(IsoboxError::Snapshot(SnapshotError::InvalidArchive(_)))
    ));
    bytes.push(0);
    std::fs::write(&archive, &bytes).unwrap();
    assert!(matches!(
        api.import_snapshot_archive(&rec.id, &archive, "bad"),
        Err(IsoboxError::Snapshot(SnapshotError::InvalidArchive(_)))
    ));
    std::fs::write(&archive, &bytes[..bytes.len() - 2]).unwrap();
    assert!(matches!(
        api.import_snapshot_archive(&rec.id, &archive, "bad"),
        Err(IsoboxError::Snapshot(SnapshotError::InvalidArchive(_)))
    ));
    assert!(!layout.snapshot_dir(&rec.id, "bad").unwrap().exists());
    assert!(matches!(
        api.import_snapshot_archive(&rec.id, &archive, "bad/name"),
        Err(IsoboxError::Snapshot(SnapshotError::InvalidName(_)))
    ));
}

#[test]
fn import_preserves_snapshot_kind_from_manifest() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let archive = tmp.0.join("auto.isosnap");
    let mut m = manifest(&[("profile", "a.txt", 3), ("virtual", "C/Users/x/v.txt", 2)]);
    m["snapshot_kind"] = serde_json::json!("auto");
    write_archive(&archive, &m, b"abcde");
    let info = api
        .import_snapshot_archive(&rec.id, &archive, "imported-auto")
        .unwrap();
    assert_eq!(info.kind, SnapshotKind::Auto);
    assert_eq!(info.created_at_ms, 1234);
    assert_eq!(info.file_count, 2);
    let store = isobox::FileSnapshotMetaStore::new(&tmp.0);
    assert_eq!(
        store.get(&rec.id, "imported-auto").unwrap().unwrap().kind,
        SnapshotKind::Auto
    );
}
