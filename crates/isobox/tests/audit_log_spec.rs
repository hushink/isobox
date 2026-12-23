use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use isobox::api::{Isobox, IsoboxError, StartSpec};
use isobox::audit::{
    AUDIT_QUERY_LIMIT, AuditDetailBatch, AuditDetailRecord, AuditError, AuditResult,
};
use isobox::audit_log::{
    AuditLogQuery, AuditLogRecord, AuditLogStore, AuditSummary, AuditTimelineBucket,
    FileAuditLogStore,
};
use isobox::driver::{DriverBoxPolicy, DriverClient, DriverError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::persistence::MetadataStoreError;
use isobox::rules::RuleAccess;
use isobox::{BoxId, Policy};

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-audit-log-{}", BoxId::generate()));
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

fn record(seq: u64, timestamp_ms: u64, result: AuditResult, access: RuleAccess) -> AuditLogRecord {
    AuditLogRecord {
        box_id: BoxId::parse("ibx_0123456789ab").unwrap(),
        seq,
        timestamp_ms,
        pid: 100 + seq as u32,
        process: if seq.is_multiple_of(2) {
            "msedge.exe".to_string()
        } else {
            "cmd.exe".to_string()
        },
        path: format!(r"C:\Temp\file-{seq}.txt"),
        access,
        result,
        rule_index: (seq != 5).then_some(seq as u32 - 1),
        rule_id: (seq == 1).then_some(0x73B2_2CD5_A575_FC3B),
        redirect: (result == AuditResult::Isolated)
            .then(|| format!(r"C:\Box\virtual\file-{seq}.txt")),
    }
}

fn temp_layout(root: &TempRoot) -> isobox::Layout {
    isobox::Layout::new(&root.0)
}

#[test]
fn file_audit_log_appends_filters_paginates_and_tracks_cursor() {
    let tmp = TempRoot::new();
    let layout = temp_layout(&tmp);
    let id = BoxId::parse("ibx_0123456789ab").unwrap();
    let store = FileAuditLogStore::new(&tmp.0);
    assert_eq!(store.last_seq(&id).unwrap(), 0);
    let mut records = vec![
        record(1, 1_000, AuditResult::Blocked, RuleAccess::Write),
        record(2, 2_000, AuditResult::Isolated, RuleAccess::Write),
        record(3, 3_000, AuditResult::Allowed, RuleAccess::Read),
        record(4, 4_000, AuditResult::Blocked, RuleAccess::Delete),
        record(5, 5_000, AuditResult::Isolated, RuleAccess::Delete),
        record(6, 6_000, AuditResult::Blocked, RuleAccess::Write),
    ];
    records[2].process = "MsEdge.EXE".to_string();
    store.append(&id, &records).unwrap();
    store.append(&id, &[]).unwrap();
    store.set_last_seq(&id, 6).unwrap();
    assert_eq!(store.last_seq(&id).unwrap(), 6);
    assert!(layout.box_dir(&id).join("audit_log.jsonl").is_file());

    let page = store
        .query(
            &id,
            &AuditLogQuery {
                result: Some(AuditResult::Blocked),
                limit: 2,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        page.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1, 4]
    );
    assert!(page.has_more);
    assert_eq!(page.next_seq, Some(4));
    let page2 = store
        .query(
            &id,
            &AuditLogQuery {
                result: Some(AuditResult::Blocked),
                after_seq: page.next_seq,
                limit: 2,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        page2.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![6]
    );
    assert!(!page2.has_more);
    assert_eq!(page2.next_seq, Some(6));

    let by_process = store
        .query(
            &id,
            &AuditLogQuery {
                process: Some("msedge.exe".to_string()),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        by_process.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![2, 3, 4, 6]
    );

    let by_path = store
        .query(
            &id,
            &AuditLogQuery {
                path_contains: Some("FILE-4".to_string()),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        by_path.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![4]
    );

    let by_rule_id = store
        .query(
            &id,
            &AuditLogQuery {
                rule_id: Some(0x73B2_2CD5_A575_FC3B),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        by_rule_id.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![1]
    );

    let by_time = store
        .query(
            &id,
            &AuditLogQuery {
                from_ms: Some(2_000),
                to_ms: Some(4_000),
                access: Some(RuleAccess::Write),
                limit: 10,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(
        by_time.records.iter().map(|r| r.seq).collect::<Vec<_>>(),
        vec![2]
    );

    let all = store
        .query(
            &id,
            &AuditLogQuery {
                limit: 100,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(all.records, records);

    let other = BoxId::generate();
    assert!(
        store
            .query(&other, &AuditLogQuery::default())
            .unwrap()
            .records
            .is_empty()
    );
    store.remove_box(&id).unwrap();
    assert!(!layout.box_dir(&id).join("audit_log.jsonl").exists());
    assert_eq!(store.last_seq(&id).unwrap(), 0);
}

struct MemoryAuditLogStore {
    records: Mutex<Vec<AuditLogRecord>>,
    cursors: Mutex<Vec<(BoxId, u64)>>,
}

impl AuditLogStore for MemoryAuditLogStore {
    fn append(
        &self,
        _box_id: &BoxId,
        records: &[AuditLogRecord],
    ) -> Result<(), MetadataStoreError> {
        self.records.lock().unwrap().extend_from_slice(records);
        Ok(())
    }

    fn query(
        &self,
        box_id: &BoxId,
        query: &AuditLogQuery,
    ) -> Result<isobox::audit_log::AuditLogPage, MetadataStoreError> {
        let mut items: Vec<AuditLogRecord> = self
            .records
            .lock()
            .unwrap()
            .iter()
            .filter(|r| &r.box_id == box_id && query.matches(r))
            .cloned()
            .collect();
        items.sort_by_key(|r| r.seq);
        let limit = query.effective_limit() as usize;
        let has_more = items.len() > limit;
        items.truncate(limit);
        let next_seq = items.last().map(|r| r.seq);
        Ok(isobox::audit_log::AuditLogPage {
            records: items,
            next_seq,
            has_more,
        })
    }

    fn last_seq(&self, box_id: &BoxId) -> Result<u64, MetadataStoreError> {
        Ok(self
            .cursors
            .lock()
            .unwrap()
            .iter()
            .find(|(id, _)| id == box_id)
            .map(|(_, seq)| *seq)
            .unwrap_or(0))
    }

    fn set_last_seq(&self, box_id: &BoxId, seq: u64) -> Result<(), MetadataStoreError> {
        let mut cursors = self.cursors.lock().unwrap();
        cursors.retain(|(id, _)| id != box_id);
        cursors.push((box_id.clone(), seq));
        Ok(())
    }

    fn remove_box(&self, box_id: &BoxId) -> Result<(), MetadataStoreError> {
        self.records.lock().unwrap().retain(|r| &r.box_id != box_id);
        self.cursors.lock().unwrap().retain(|(id, _)| id != box_id);
        Ok(())
    }
}

type AuditCallLog = Mutex<Vec<(BoxId, [u8; 32], u64, u32)>>;

struct FakeDetailDriver {
    batches: Mutex<VecDeque<AuditDetailBatch>>,
    calls: AuditCallLog,
}

impl DriverClient for FakeDetailDriver {
    fn set_box_policy(&self, _policy: &DriverBoxPolicy) -> Result<(), DriverError> {
        unreachable!()
    }

    fn remove_box(&self, _box_id: &BoxId) -> Result<(), DriverError> {
        unreachable!()
    }

    fn query_audit_details(
        &self,
        box_id: &BoxId,
        token: &[u8; 32],
        after_seq: u64,
        max_records: u32,
    ) -> Result<AuditDetailBatch, DriverError> {
        self.calls
            .lock()
            .unwrap()
            .push((box_id.clone(), *token, after_seq, max_records));
        Ok(self
            .batches
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or(AuditDetailBatch {
                records: Vec::new(),
                next_seq: after_seq,
                dropped: 0,
                has_more: false,
            }))
    }
}

fn detail(seq: u64, timestamp_ms: u64, result: AuditResult) -> AuditDetailRecord {
    AuditDetailRecord {
        seq,
        timestamp_ms,
        pid: 42,
        process: "msedge.exe".to_string(),
        path: format!(r"C:\Temp\file-{seq}.txt"),
        access: RuleAccess::Write,
        result,
        rule_index: Some(seq as u32),
        rule_id: Some(seq * 10),
        redirect: (result == AuditResult::Isolated).then(|| r"C:\Box\virtual\x".to_string()),
    }
}

#[test]
fn sync_audit_pulls_all_driver_pages_into_log_store_and_cursor() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryAuditLogStore {
        records: Mutex::new(Vec::new()),
        cursors: Mutex::new(Vec::new()),
    });
    let api =
        Isobox::with_helper(&tmp.0, Arc::new(NoopHelper)).with_audit_log_store(memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let err = api
        .start_session(&rec.id, &StartSpec::new(r"C:\Windows\System32\notepad.exe"))
        .unwrap_err();
    assert!(matches!(err, IsoboxError::MissingCredential(_)), "{err:?}");
    let token_path = api.store().layout().box_dir(&rec.id).join("audit.token");
    let token_text = std::fs::read_to_string(&token_path).unwrap();
    let token_text = token_text.trim();
    assert_eq!(token_text.len(), 64);
    let mut token = [0u8; 32];
    for (index, pair) in token_text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hex = std::str::from_utf8(pair).unwrap();
        token[index] = u8::from_str_radix(hex, 16).unwrap();
    }

    let driver = Arc::new(FakeDetailDriver {
        batches: Mutex::new(VecDeque::from([
            AuditDetailBatch {
                records: vec![
                    detail(1, 1_000, AuditResult::Blocked),
                    detail(2, 2_000, AuditResult::Isolated),
                ],
                next_seq: 2,
                dropped: 0,
                has_more: true,
            },
            AuditDetailBatch {
                records: vec![detail(3, 3_000, AuditResult::Allowed)],
                next_seq: 3,
                dropped: 1,
                has_more: false,
            },
        ])),
        calls: Mutex::new(Vec::new()),
    });
    let api = api.with_driver_client(driver.clone());
    let outcome = api.sync_audit(&rec.id).unwrap();
    assert_eq!(outcome.fetched, 3);
    assert_eq!(outcome.stored, 3);
    assert_eq!(outcome.last_seq, 3);
    assert_eq!(outcome.batches, 2);
    assert!(!outcome.has_more);
    {
        let calls = driver.calls.lock().unwrap();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].0, rec.id);
        assert_eq!(calls[0].1, token);
        assert_eq!(calls[0].2, 0);
        assert_eq!(calls[0].3, AUDIT_QUERY_LIMIT);
        assert_eq!(calls[1].2, 2);
    }
    assert_eq!(memory.last_seq(&rec.id).unwrap(), 3);
    assert_eq!(memory.records.lock().unwrap().len(), 3);
    assert_eq!(memory.records.lock().unwrap()[2].seq, 3);
    assert!(token_path.is_file());

    let outcome = api.sync_audit(&rec.id).unwrap();
    assert_eq!(outcome.fetched, 0);
    assert_eq!(outcome.stored, 0);
    assert_eq!(outcome.last_seq, 3);
    assert_eq!(driver.calls.lock().unwrap()[2].2, 3);

    api.delete_box(&rec.id).unwrap();
    assert_eq!(memory.last_seq(&rec.id).unwrap(), 0);
    assert!(memory.records.lock().unwrap().is_empty());
}

#[test]
fn sync_audit_requires_valid_token_file() {
    let tmp = TempRoot::new();
    let api = Isobox::with_helper(&tmp.0, Arc::new(NoopHelper));
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let err = api.sync_audit(&rec.id).unwrap_err();
    assert!(
        matches!(err, IsoboxError::Audit(AuditError::NotConfigured(_))),
        "{err:?}"
    );
    let box_dir = api.store().layout().box_dir(&rec.id);
    std::fs::write(box_dir.join("audit.token"), "bad").unwrap();
    let err = api.sync_audit(&rec.id).unwrap_err();
    assert!(
        matches!(err, IsoboxError::Audit(AuditError::InvalidToken(_))),
        "{err:?}"
    );
}

#[test]
fn audit_log_query_summary_and_timeline_across_persisted_records() {
    let tmp = TempRoot::new();
    let memory = Arc::new(MemoryAuditLogStore {
        records: Mutex::new(Vec::new()),
        cursors: Mutex::new(Vec::new()),
    });
    let api =
        Isobox::with_helper(&tmp.0, Arc::new(NoopHelper)).with_audit_log_store(memory.clone());
    let rec = api.store().create("A", &Policy::default()).unwrap();
    let mut records = vec![
        record(1, 1_000, AuditResult::Blocked, RuleAccess::Write),
        record(2, 2_000, AuditResult::Isolated, RuleAccess::Write),
        record(3, 5_500, AuditResult::Blocked, RuleAccess::Read),
        record(4, 9_000, AuditResult::Allowed, RuleAccess::Read),
        record(5, 11_000, AuditResult::Isolated, RuleAccess::Delete),
    ];
    for item in &mut records {
        item.box_id = rec.id.clone();
    }
    memory.append(&rec.id, &records).unwrap();

    let page = api
        .query_audit_log(
            &rec.id,
            &AuditLogQuery {
                result: Some(AuditResult::Isolated),
                limit: 1,
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(page.records.len(), 1);
    assert_eq!(page.records[0].seq, 2);
    assert!(page.has_more);
    assert_eq!(page.next_seq, Some(2));

    let summary = api.audit_summary(&rec.id, None, None).unwrap();
    assert_eq!(
        summary,
        AuditSummary {
            total: 5,
            allowed: 1,
            blocked: 2,
            isolated: 2,
            rule_hits: 4,
        }
    );
    let summary_window = api
        .audit_summary(&rec.id, Some(2_000), Some(9_000))
        .unwrap();
    assert_eq!(summary_window.total, 3);
    assert_eq!(summary_window.blocked, 1);
    assert_eq!(summary_window.isolated, 1);
    assert_eq!(summary_window.allowed, 1);

    let timeline = api
        .audit_timeline(&rec.id, Some(0), Some(10_000), 5_000)
        .unwrap();
    assert_eq!(
        timeline,
        vec![
            AuditTimelineBucket {
                start_ms: 0,
                allowed: 0,
                blocked: 1,
                isolated: 1,
            },
            AuditTimelineBucket {
                start_ms: 5_000,
                allowed: 1,
                blocked: 1,
                isolated: 0,
            },
        ]
    );
    assert!(matches!(
        api.audit_timeline(&rec.id, None, None, 0),
        Err(IsoboxError::AuditLog(_))
    ));
    assert!(matches!(
        api.audit_summary(&rec.id, Some(10), Some(5)),
        Err(IsoboxError::AuditLog(_))
    ));
}
