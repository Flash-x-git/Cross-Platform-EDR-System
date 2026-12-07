use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, watch};

/// Unique process key combining OS PID and process start timestamp (in epoch ms)
/// to prevent PID reuse collisions in the process tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct ProcessKey {
    pub pid: u32,
    pub start_time_ms: u64,
}

impl ProcessKey {
    pub fn new(pid: u32, start_time_ms: u64) -> Self {
        Self { pid, start_time_ms }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Platform {
    Linux,
    Windows,
}

impl Platform {
    pub fn current() -> Self {
        if cfg!(target_os = "windows") {
            Platform::Windows
        } else {
            Platform::Linux
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FileOperation {
    Create,
    Write,
    Delete,
    Rename,
    Read,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RegistryOperation {
    SetValue,
    CreateKey,
    DeleteKey,
    DeleteValue,
}

/// Normalized cross-platform telemetry event produced by Linux (eBPF) and Windows (ETW) adapters.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EventKind {
    ProcessStart {
        ppid: u32,
        parent_start_time_ms: u64,
        image: String,
        cmdline: String,
        user: String,
        sha256: Option<String>,
    },
    ProcessExit {
        exit_code: i32,
    },
    NetConnect {
        protocol: String,
        src_ip: String,
        src_port: u16,
        dst_ip: String,
        dst_port: u16,
    },
    FileOp {
        op: FileOperation,
        path: String,
        new_path: Option<String>,
    },
    RegistryOp {
        op: RegistryOperation,
        key_path: String,
        value_name: Option<String>,
        value_data: Option<String>,
    },
    PrivChange {
        old_uid_or_sid: String,
        new_uid_or_sid: String,
        privilege: String,
    },
}

/// Common Event envelope consumed by the shared Rust core.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub platform: Platform,
    pub process: ProcessKey,
    pub process_name: String,
    pub kind: EventKind,
}

impl Event {
    pub fn new(platform: Platform, process: ProcessKey, process_name: impl Into<String>, kind: EventKind) -> Self {
        Self {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: Utc::now(),
            platform,
            process,
            process_name: process_name.into(),
            kind,
        }
    }

    pub fn kind_name(&self) -> &'static str {
        match &self.kind {
            EventKind::ProcessStart { .. } => "process_start",
            EventKind::ProcessExit { .. } => "process_exit",
            EventKind::NetConnect { .. } => "net_connect",
            EventKind::FileOp { .. } => "file_op",
            EventKind::RegistryOp { .. } => "registry_op",
            EventKind::PrivChange { .. } => "priv_change",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SensorStats {
    pub events_captured: u64,
    pub events_dropped: u64,
    pub sensor_name: String,
    pub active: bool,
}

/// Platform-agnostic telemetry sensor interface implemented by `edr-sensor-linux` and `edr-sensor-windows`.
#[async_trait]
pub trait Sensor: Send + Sync {
    async fn run(&self, tx: mpsc::Sender<Event>, mut shutdown: watch::Receiver<bool>) -> anyhow::Result<()>;
    fn stats(&self) -> SensorStats;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseAction {
    AlertOnly,
    Kill,
    Quarantine,
    Isolate,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceBundle {
    pub alert_id: String,
    pub collected_at: DateTime<Utc>,
    pub process_lineage: String,
    pub binary_path: Option<String>,
    pub binary_sha256: Option<String>,
    pub notes: String,
}

/// Platform-agnostic response interface implemented by `edr-respond-linux` and `edr-respond-windows`.
#[async_trait]
pub trait Responder: Send + Sync {
    async fn collect_evidence(&self, alert_id: &str, pid: u32, image_path: Option<&str>, lineage: &str) -> anyhow::Result<EvidenceBundle>;
    async fn kill(&self, pid: u32) -> anyhow::Result<String>;
    async fn quarantine(&self, file_path: &str) -> anyhow::Result<String>;
    async fn isolate(&self) -> anyhow::Result<String>;
    async fn undo_isolation(&self) -> anyhow::Result<String>;
}
