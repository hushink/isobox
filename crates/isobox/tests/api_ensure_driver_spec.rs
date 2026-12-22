use isobox::api::{Isobox, IsoboxError};
use isobox::helper::{HelperClient, HelperCommand, HelperError};
use isobox::BoxId;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

struct TempRoot(PathBuf);

impl TempRoot {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("isobox-test-{}", BoxId::generate()));
        std::fs::create_dir_all(&dir).unwrap();
        TempRoot(dir)
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct DriverHelper {
    calls: Arc<AtomicUsize>,
    fail: bool,
}

impl HelperClient for DriverHelper {
    fn execute(&self, _command: HelperCommand) -> Result<(), HelperError> {
        Ok(())
    }

    fn install_driver(&self) -> Result<(), HelperError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            Err(HelperError::Rejected("driver install failed".to_string()))
        } else {
            Ok(())
        }
    }
}

#[test]
fn ensure_driver_forwards_to_helper_and_surfaces_failure() {
    let tmp = TempRoot::new();
    let calls = Arc::new(AtomicUsize::new(0));
    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(DriverHelper {
            calls: calls.clone(),
            fail: false,
        }),
    );
    api.ensure_driver().unwrap();
    api.ensure_driver().unwrap();
    assert_eq!(calls.load(Ordering::SeqCst), 2);

    let api = Isobox::with_helper(
        &tmp.0,
        Arc::new(DriverHelper {
            calls: calls.clone(),
            fail: true,
        }),
    );
    let err = api.ensure_driver().unwrap_err();
    match err {
        IsoboxError::Helper(HelperError::Rejected(msg)) => {
            assert!(msg.contains("driver install failed"), "{msg}");
        }
        other => panic!("expected helper rejection, got {other:?}"),
    }
    assert_eq!(calls.load(Ordering::SeqCst), 3);
}
