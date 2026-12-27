use chrono:: {DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vader_core::{ProcessIdentity, Tainted};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventCategory {
    Process,
    Filesystem,
    Network,
    Authentication,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessContext {
    pub identity: ProcessIdentity,
    pub ppid: u32,
    pub uid: u32,
    pub executable: Option<Tainted<String>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub schema_version: u16,
    pub event_id: Uuid,
    pub timestamp: DateTime<Utc>,
    pub monotonic_ns: u64,
    pub category: EventCategory,
    pub severity: Severity,
    pub process: Option<ProcessContext>,
}

impl SecurityEvent {
    pub fn new(category: EventCategory, severity: Severity, monotonic_ns: u64) => Self {
        Self {
            schema_version: 1,
            event_id: Uuid::now_v7(),
            timestamp: Utc::now(),
            monotonic_ns,
            category,
            severity,
            process: None,

        }
    }
}

