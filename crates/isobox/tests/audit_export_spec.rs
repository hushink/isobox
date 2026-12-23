use std::path::PathBuf;
use std::sync::Arc;

use isobox::BoxId;
use isobox::api::{Isobox, IsoboxError};
use isobox::audit::AuditResult;
use isobox::audit_log::{AuditLogQuery, AuditLogRecord, AuditLogStore, FileAuditLogStore};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::rules::RuleAccess;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-audit-export-{}", BoxId::generate()));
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

fn record(box_id: &BoxId, seq: u64, timestamp_ms: u64, result: AuditResult) -> AuditLogRecord {
    AuditLogRecord {
        box_id: box_id.clone(),
        seq,
        timestamp_ms,
        pid: 100 + seq as u32,
        process: "msedge.exe".to_string(),
        path: format!(r"C:\Temp\f-{seq}.txt"),
        access: RuleAccess::Write,
        result,
        rule_index: Some(seq as u32),
        rule_id: Some(seq * 10),
        redirect: None,
    }
}

#[test]
fn export_audit_log_streams_filtered_pages_and_prunes_old_records() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Default::default()).unwrap();
    let file_store = FileAuditLogStore::new(&tmp.0);
    let records = vec![
        record(&rec.id, 1, 1_000, AuditResult::Blocked),
        record(&rec.id, 2, 2_000, AuditResult::Isolated),
        record(&rec.id, 3, 3_000, AuditResult::Blocked),
        record(&rec.id, 4, 4_000, AuditResult::Allowed),
        record(&rec.id, 5, 5_000, AuditResult::Blocked),
    ];
    file_store.append(&rec.id, &records).unwrap();
    file_store.set_last_seq(&rec.id, 5).unwrap();

    let export_path = tmp.0.join("blocked.jsonl");
    let info = api
        .export_audit_log(
            &rec.id,
            &AuditLogQuery {
                result: Some(AuditResult::Blocked),
                limit: 1,
                ..Default::default()
            },
            &export_path,
        )
        .unwrap();
    assert_eq!(info.path, export_path);
    assert_eq!(info.records, 3);
    assert_eq!(info.bytes, std::fs::metadata(&export_path).unwrap().len());
    let exported: Vec<AuditLogRecord> = std::fs::read_to_string(&export_path)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        exported,
        vec![records[0].clone(), records[2].clone(), records[4].clone()]
    );

    let page = api
        .query_audit_log(
            &rec.id,
            &AuditLogQuery {
                result: Some(AuditResult::Blocked),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page.records.len(), 3);

    let removed = api.prune_audit_log(&rec.id, 3_000).unwrap();
    assert_eq!(removed, 2);
    let remaining = api
        .query_audit_log(&rec.id, &AuditLogQuery::default())
        .unwrap();
    assert_eq!(
        remaining.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
    assert_eq!(file_store.last_seq(&rec.id).unwrap(), 5);

    let removed = api.prune_audit_log(&rec.id, 0).unwrap();
    assert_eq!(removed, 0);
    assert!(
        api.export_audit_log(&rec.id, &AuditLogQuery::default(), &export_path)
            .is_err()
    );
    assert!(matches!(
        api.export_audit_log(
            &BoxId::generate(),
            &AuditLogQuery::default(),
            &tmp.0.join("none.jsonl")
        ),
        Err(IsoboxError::Store(_))
    ));
    assert!(matches!(
        api.prune_audit_log(&BoxId::generate(), 10),
        Err(IsoboxError::Store(_))
    ));
}
