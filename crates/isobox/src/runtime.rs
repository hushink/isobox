//! UI-agnostic runtime queries: active sessions and live process details.

use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::id::BoxId;
use crate::persistence::BoxMetadata;
use crate::platform::job::Job;
use crate::proxy::{ProxyInfo, Socks5Proxy};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SessionInfo {
    pub box_id: BoxId,
    pub session_id: u64,
    pub root_pid: u32,
    pub started_at_ms: u64,
    pub exe_path: PathBuf,
    pub state: SessionState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum SessionState {
    Running,
    Frozen,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
#[non_exhaustive]
pub enum BoxState {
    Stopped,
    Running,
    Frozen,
    Archived,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoxSummary {
    pub box_id: BoxId,
    pub display_name: String,
    pub created_at_ms: u64,
    pub state: BoxState,
    pub metadata: BoxMetadata,
    pub active_session: Option<SessionInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: Option<PathBuf>,
    pub command_line: Option<String>,
    pub started_at_ms: Option<u64>,
    pub thread_count: u32,
    pub handle_count: Option<u32>,
    pub cpu_time_ms: Option<u64>,
    pub working_set_bytes: Option<u64>,
    pub private_bytes: Option<u64>,
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

struct ActiveSession {
    info: SessionInfo,
    job: Arc<Job>,
    proxy: Option<Arc<Socks5Proxy>>,
}

/// In-memory registry of sessions started by this library instance. Sessions
/// die with the host process because their Job Objects use kill-on-close, so
/// no persistent storage is needed.
#[derive(Default)]
pub(crate) struct SessionRegistry {
    inner: Mutex<HashMap<BoxId, ActiveSession>>,
}

impl SessionRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    #[allow(dead_code)]
    pub(crate) fn register(&self, info: SessionInfo, job: Arc<Job>) {
        self.register_with_proxy(info, job, None);
    }

    pub(crate) fn register_with_proxy(
        &self,
        info: SessionInfo,
        job: Arc<Job>,
        proxy: Option<Arc<Socks5Proxy>>,
    ) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.insert(
            info.box_id.clone(),
            ActiveSession { info, job, proxy },
        );
    }

    pub(crate) fn unregister(&self, id: &BoxId, session_id: u64) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if map
            .get(id)
            .is_some_and(|active| active.info.session_id == session_id)
        {
            map.remove(id);
        }
    }

    pub(crate) fn get(&self, id: &BoxId) -> Option<SessionInfo> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(id).map(|active| active.info.clone())
    }

    pub(crate) fn set_state(&self, id: &BoxId, state: SessionState) {
        let mut map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(active) = map.get_mut(id) {
            active.info.state = state;
        }
    }

    pub(crate) fn list(&self) -> Vec<SessionInfo> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut sessions: Vec<SessionInfo> = map.values().map(|a| a.info.clone()).collect();
        sessions.sort_by(|a, b| {
            a.started_at_ms
                .cmp(&b.started_at_ms)
                .then_with(|| a.box_id.cmp(&b.box_id))
                .then_with(|| a.session_id.cmp(&b.session_id))
        });
        sessions
    }

    pub(crate) fn job(&self, id: &BoxId) -> Option<Arc<Job>> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(id).map(|active| Arc::clone(&active.job))
    }

    pub(crate) fn proxy_info(&self, id: &BoxId) -> Option<ProxyInfo> {
        let map = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        map.get(id)
            .and_then(|active| active.proxy.as_ref())
            .map(|proxy| proxy.info())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn info(box_id: &str, session_id: u64, started_at_ms: u64) -> SessionInfo {
        SessionInfo {
            box_id: BoxId::parse(box_id).unwrap(),
            session_id,
            root_pid: 812,
            started_at_ms,
            exe_path: PathBuf::from(r"C:\Windows\System32\notepad.exe"),
            state: SessionState::Running,
        }
    }

    #[test]
    fn registry_tracks_and_removes_matching_session() {
        let registry = SessionRegistry::new();
        let id = BoxId::parse("ibx_0123456789ab").unwrap();
        let job = Arc::new(Job::new().unwrap());
        registry.register(info("ibx_0123456789ab", 7, 100), Arc::clone(&job));

        assert_eq!(registry.get(&id).unwrap().session_id, 7);
        assert!(registry.job(&id).is_some());
        registry.unregister(&id, 99);
        assert!(registry.get(&id).is_some());
        registry.unregister(&id, 7);
        assert!(registry.get(&id).is_none());
        assert!(registry.job(&id).is_none());
        assert!(registry.list().is_empty());
    }

    #[test]
    fn registry_lists_sessions_in_start_order() {
        let registry = SessionRegistry::new();
        let job = || Arc::new(Job::new().unwrap());
        registry.register(info("ibx_000000000002", 2, 200), job());
        registry.register(info("ibx_000000000001", 1, 100), job());

        let listed = registry.list();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].session_id, 1);
        assert_eq!(listed[1].session_id, 2);
    }
}
