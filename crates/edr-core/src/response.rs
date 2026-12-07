use crate::detection::Alert;
use crate::event::{EvidenceBundle, Responder, ResponseAction};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::sync::Arc;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseMode {
    /// Default: log alerts & collect evidence, never auto-execute destructive actions.
    Monitor,
    /// Log what would be executed without touching the OS.
    DryRun,
    /// Automatically execute guarded actions (subject to protected list & circuit breaker).
    Enforce,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    PendingApproval,
    DryRunSimulated,
    Executed,
    BlockedProtected,
    BlockedCircuitBreaker,
    Undone,
    Failed,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResponseRecord {
    pub id: String,
    pub alert_id: String,
    pub timestamp: DateTime<Utc>,
    pub action: ResponseAction,
    pub mode: ResponseMode,
    pub status: ResponseStatus,
    pub pid: u32,
    pub process_name: String,
    pub target_path: Option<String>,
    pub details: String,
    pub evidence: Option<EvidenceBundle>,
}

/// Guarded response dispatcher with Monitor-mode default, protected-process list,
/// dry-run support, and a circuit breaker against noisy/bad rules.
pub struct ResponseDispatcher {
    mode: ResponseMode,
    protected_processes: Vec<String>,
    self_pid: u32,
    max_actions_per_minute: usize,
    recent_actions: VecDeque<DateTime<Utc>>,
    circuit_tripped: bool,
    responder: Arc<dyn Responder>,
}

impl ResponseDispatcher {
    pub fn new(mode: ResponseMode, max_actions_per_minute: usize, responder: Arc<dyn Responder>) -> Self {
        Self {
            mode,
            protected_processes: default_protected_processes(),
            self_pid: std::process::id(),
            max_actions_per_minute: max_actions_per_minute.max(1),
            recent_actions: VecDeque::new(),
            circuit_tripped: false,
            responder,
        }
    }

    pub fn mode(&self) -> ResponseMode {
        self.mode
    }

    pub fn set_mode(&mut self, mode: ResponseMode) {
        self.mode = mode;
        if mode != ResponseMode::Enforce {
            self.circuit_tripped = false;
        }
    }

    pub fn is_circuit_tripped(&self) -> bool {
        self.circuit_tripped
    }

    pub fn reset_circuit_breaker(&mut self) {
        self.circuit_tripped = false;
        self.recent_actions.clear();
    }

    pub fn is_protected(&self, pid: u32, process_name: &str) -> bool {
        if pid <= 4 || pid == self.self_pid {
            return true;
        }
        let name_l = process_name.to_lowercase();
        self.protected_processes.iter().any(|p| p == &name_l)
    }

    pub async fn handle_alert(&mut self, alert: &Alert) -> ResponseRecord {
        let evidence = self
            .responder
            .collect_evidence(
                &alert.id,
                alert.pid,
                alert.target_path.as_deref(),
                &alert.lineage,
            )
            .await
            .ok();

        if alert.recommended_action == ResponseAction::AlertOnly {
            return self.make_record(
                alert,
                ResponseStatus::PendingApproval,
                "Alert logged (no automated response required)".to_string(),
                evidence,
            );
        }

        if self.is_protected(alert.pid, &alert.process_name) {
            return self.make_record(
                alert,
                ResponseStatus::BlockedProtected,
                format!("Blocked {:?}: '{}' (pid {}) is on protected-process list", alert.recommended_action, alert.process_name, alert.pid),
                evidence,
            );
        }

        match self.mode {
            ResponseMode::Monitor => self.make_record(
                alert,
                ResponseStatus::PendingApproval,
                format!("Monitor mode: {:?} awaiting analyst approval", alert.recommended_action),
                evidence,
            ),
            ResponseMode::DryRun => self.make_record(
                alert,
                ResponseStatus::DryRunSimulated,
                format!("Dry-run: would execute {:?} on pid {} ({})", alert.recommended_action, alert.pid, alert.process_name),
                evidence,
            ),
            ResponseMode::Enforce => {
                if !self.check_circuit_breaker(alert.timestamp) {
                    return self.make_record(
                        alert,
                        ResponseStatus::BlockedCircuitBreaker,
                        "Circuit breaker tripped: too many actions in 60s; switched to safe hold".to_string(),
                        evidence,
                    );
                }
                self.execute_action(alert, evidence).await
            }
        }
    }

    /// Manually approves and executes a pending response record.
    pub async fn approve(&mut self, record: &ResponseRecord) -> ResponseRecord {
        if self.is_protected(record.pid, &record.process_name) {
            let mut updated = record.clone();
            updated.status = ResponseStatus::BlockedProtected;
            updated.details = format!("Protected process '{}' (pid {}) cannot be terminated", record.process_name, record.pid);
            return updated;
        }

        let res = match record.action {
            ResponseAction::AlertOnly => Ok("Alert acknowledged".to_string()),
            ResponseAction::Kill => self.responder.kill(record.pid).await,
            ResponseAction::Quarantine => match &record.target_path {
                Some(path) => self.responder.quarantine(path).await,
                None => Err(anyhow::anyhow!("No target_path available for quarantine")),
            },
            ResponseAction::Isolate => self.responder.isolate().await,
        };

        let mut updated = record.clone();
        match res {
            Ok(msg) => {
                updated.status = ResponseStatus::Executed;
                updated.details = format!("Approved & executed: {msg}");
            }
            Err(e) => {
                updated.status = ResponseStatus::Failed;
                updated.details = format!("Execution failed: {e}");
            }
        }
        updated
    }

    pub async fn undo(&self, record: &ResponseRecord) -> ResponseRecord {
        let mut updated = record.clone();
        if record.action == ResponseAction::Isolate {
            match self.responder.undo_isolation().await {
                Ok(msg) => {
                    updated.status = ResponseStatus::Undone;
                    updated.details = format!("Isolation undone: {msg}");
                }
                Err(e) => {
                    updated.details = format!("Undo failed: {e}");
                }
            }
        } else {
            updated.status = ResponseStatus::Undone;
            updated.details = "Marked undone by analyst".to_string();
        }
        updated
    }

    fn check_circuit_breaker(&mut self, now: DateTime<Utc>) -> bool {
        if self.circuit_tripped {
            return false;
        }
        let cutoff = now - Duration::seconds(60);
        while self.recent_actions.front().is_some_and(|t| *t < cutoff) {
            self.recent_actions.pop_front();
        }
        if self.recent_actions.len() >= self.max_actions_per_minute {
            self.circuit_tripped = true;
            return false;
        }
        self.recent_actions.push_back(now);
        true
    }

    async fn execute_action(&self, alert: &Alert, evidence: Option<EvidenceBundle>) -> ResponseRecord {
        let res = match alert.recommended_action {
            ResponseAction::AlertOnly => Ok("Alert logged".to_string()),
            ResponseAction::Kill => self.responder.kill(alert.pid).await,
            ResponseAction::Quarantine => match &alert.target_path {
                Some(path) => self.responder.quarantine(path).await,
                None => Err(anyhow::anyhow!("No target_path for quarantine")),
            },
            ResponseAction::Isolate => self.responder.isolate().await,
        };

        match res {
            Ok(msg) => self.make_record(alert, ResponseStatus::Executed, msg, evidence),
            Err(e) => self.make_record(alert, ResponseStatus::Failed, format!("Failed: {e}"), evidence),
        }
    }

    fn make_record(
        &self,
        alert: &Alert,
        status: ResponseStatus,
        details: String,
        evidence: Option<EvidenceBundle>,
    ) -> ResponseRecord {
        ResponseRecord {
            id: uuid::Uuid::new_v4().to_string(),
            alert_id: alert.id.clone(),
            timestamp: Utc::now(),
            action: alert.recommended_action,
            mode: self.mode,
            status,
            pid: alert.pid,
            process_name: alert.process_name.clone(),
            target_path: alert.target_path.clone(),
            details,
            evidence,
        }
    }
}

fn default_protected_processes() -> Vec<String> {
    [
        "system",
        "smss.exe",
        "csrss.exe",
        "wininit.exe",
        "services.exe",
        "lsass.exe",
        "svchost.exe",
        "winlogon.exe",
        "explorer.exe",
        "dwm.exe",
        "systemd",
        "init",
        "sshd",
        "journald",
        "edr-agent",
        "edr-agent.exe",
    ]
    .into_iter()
    .map(String::from)
    .collect()
}
