#![forbid(unsafe_code)]

use chrono:: {DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use vader_core::{ProcessIdentity, Tainted, sanitize_display_text};

pub const CURRENT_SCHEMA_VERSION: u16 = 1;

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
    pub ruid: u32,
    pub euid: u32,
    pub suid: u32,
    pub fsuid: u32,
    pub executable: Option<Tainted<String>>,
}

impl ProcessContext {
    pub fn sanitized_executable(&self, max_chars: usize) -> Option<String> {
        self.executable
            .as_ref()
            .map(|t| sanitize_display_text(t.inspect(), max_chars))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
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
    pub fn new(category: EventCategory, severity: Severity, monotonic_ns: u64) -> Self {
        Self {
            schema_version: CURRENT_SCHEMA_VERSION,
            event_id: Uuid::now_v7(),
            timestamp: Utc::now(),
            monotonic_ns,
            category,
            severity,
            process: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitized_executable_escapes_control_bytes() {
        let ctx = ProcessContext {
            identity: ProcessIdentity {
                pid: 42,
                start_time_ticks: 100,
                boot_id: "550e8400-e29b-41d4-a716-446655440000".into(),
            },
            ppid: 1,
            ruid: 1000,
            euid: 0,
            suid: 0,
            fsuid: 0,
            executable: Some(Tainted::new("/tmp/a\x1b[2Jb".into()))
        };
        assert_eq!(ctx.sanitized_executable(64).as_deref(), Some("/tmp/a\\u{1b}{2Jb}"));
    }
}