use std::path::PathBuf;
use std::sync::Arc;

use isobox::api::Isobox;
use isobox::audit::AuditResult;
use isobox::audit_log::{
    AuditLogExportFormat, AuditLogQuery, AuditLogRecord, AuditLogStore, FileAuditLogStore,
};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::rules::RuleAccess;
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-audit-csv-{}", BoxId::generate()));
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

#[test]
fn csv_export_has_stable_header_and_rfc4180_escaping() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let store = FileAuditLogStore::new(&tmp.0);
    let records = vec![
        AuditLogRecord {
            box_id: rec.id.clone(),
            seq: 1,
            timestamp_ms: 10,
            pid: 42,
            process: "cmd, \"evil\".exe".to_string(),
            path: r"C:\Temp\a,b.txt".to_string(),
            access: RuleAccess::Write,
            result: AuditResult::Blocked,
            rule_index: Some(0),
            rule_id: Some(7),
            redirect: Some("line1\nline2".to_string()),
        },
        AuditLogRecord {
            box_id: rec.id.clone(),
            seq: 2,
            timestamp_ms: 20,
            pid: 43,
            process: "msedge.exe".to_string(),
            path: r"C:\x".to_string(),
            access: RuleAccess::Read,
            result: AuditResult::Allowed,
            rule_index: None,
            rule_id: None,
            redirect: None,
        },
    ];
    store.append(&rec.id, &records).unwrap();

    let dest = tmp.0.join("audit.csv");
    let info = api
        .export_audit_log_with_format(
            &rec.id,
            &AuditLogQuery::default(),
            &dest,
            AuditLogExportFormat::Csv,
        )
        .unwrap();
    assert_eq!(info.records, 2);
    let text = std::fs::read_to_string(&dest).unwrap();
    assert_eq!(info.bytes, text.len() as u64);
    assert_eq!(
        text,
        concat!(
            "seq,timestamp_ms,pid,process,path,access,result,rule_index,rule_id,redirect\n",
            "1,10,42,\"cmd, \"\"evil\"\".exe\",\"C:\\Temp\\a,b.txt\",write,blocked,0,7,\"line1\nline2\"\n",
            "2,20,43,msedge.exe,C:\\x,read,allowed,,,\n",
        )
    );

    let filtered = tmp.0.join("blocked.csv");
    api.export_audit_log_with_format(
        &rec.id,
        &AuditLogQuery {
            result: Some(AuditResult::Blocked),
            ..Default::default()
        },
        &filtered,
        AuditLogExportFormat::Csv,
    )
    .unwrap();
    let text = std::fs::read_to_string(&filtered).unwrap();
    assert!(text.starts_with(
        "seq,timestamp_ms,pid,process,path,access,result,rule_index,rule_id,redirect\n"
    ));
    assert!(text.contains("\"line1\nline2\""));
    assert!(!text.contains("msedge.exe"));
    assert_eq!(text.lines().count(), 3);

    let jsonl = tmp.0.join("audit.jsonl");
    let info = api
        .export_audit_log_with_format(
            &rec.id,
            &AuditLogQuery::default(),
            &jsonl,
            AuditLogExportFormat::Jsonl,
        )
        .unwrap();
    assert_eq!(info.records, 2);
    assert!(
        std::fs::read_to_string(&jsonl)
            .unwrap()
            .contains("\"seq\":1")
    );

    let value = serde_json::to_value(AuditLogExportFormat::Csv).unwrap();
    assert_eq!(value, "csv");
    assert_eq!(AuditLogExportFormat::default(), AuditLogExportFormat::Jsonl);
    let audit_json = tmp.0.join("blocked.jsonl");
    api.export_audit_log(
        &rec.id,
        &AuditLogQuery {
            result: Some(AuditResult::Blocked),
            ..Default::default()
        },
        &audit_json,
    )
    .unwrap();
    assert_eq!(
        std::fs::read_to_string(&audit_json)
            .unwrap()
            .lines()
            .count(),
        1
    );
}
