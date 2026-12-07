use crate::detection::Alert;
use crate::event::Event;
use crate::response::ResponseRecord;
use rusqlite::{params, Connection};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::Mutex;

/// SQLite persistence layer for alerts, response actions, and recent context events.
pub struct Storage {
    conn: Mutex<Connection>,
}

impl Storage {
    pub fn open(path: &Path) -> anyhow::Result<Self> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent)?;
            }
        }
        let conn = Connection::open(path)?;
        conn.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE IF NOT EXISTS alerts (
                 id TEXT PRIMARY KEY,
                 timestamp TEXT NOT NULL,
                 rule_id TEXT NOT NULL,
                 mitre_id TEXT NOT NULL,
                 severity TEXT NOT NULL,
                 score INTEGER NOT NULL,
                 pid INTEGER NOT NULL,
                 process_name TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS responses (
                 id TEXT PRIMARY KEY,
                 alert_id TEXT NOT NULL,
                 timestamp TEXT NOT NULL,
                 action TEXT NOT NULL,
                 status TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS context_events (
                 id TEXT PRIMARY KEY,
                 timestamp TEXT NOT NULL,
                 kind TEXT NOT NULL,
                 pid INTEGER NOT NULL,
                 process_name TEXT NOT NULL,
                 payload_json TEXT NOT NULL
             );",
        )?;
        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    pub fn insert_event(&self, event: &Event) -> anyhow::Result<()> {
        let json = serde_json::to_string(event)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO context_events (id, timestamp, kind, pid, process_name, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                event.id,
                event.timestamp.to_rfc3339(),
                event.kind_name(),
                event.process.pid,
                event.process_name,
                json
            ],
        )?;
        Ok(())
    }

    pub fn insert_alert(&self, alert: &Alert) -> anyhow::Result<()> {
        let json = serde_json::to_string(alert)?;
        let severity = serde_json::to_string(&alert.severity)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO alerts (id, timestamp, rule_id, mitre_id, severity, score, pid, process_name, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
            params![
                alert.id,
                alert.timestamp.to_rfc3339(),
                alert.rule_id,
                alert.mitre_id,
                severity,
                alert.score,
                alert.pid,
                alert.process_name,
                json
            ],
        )?;
        Ok(())
    }

    pub fn upsert_response(&self, record: &ResponseRecord) -> anyhow::Result<()> {
        let json = serde_json::to_string(record)?;
        let action = serde_json::to_string(&record.action)?;
        let status = serde_json::to_string(&record.status)?;
        let conn = self.conn.lock().unwrap();
        conn.execute(
            "INSERT OR REPLACE INTO responses (id, alert_id, timestamp, action, status, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                record.id,
                record.alert_id,
                record.timestamp.to_rfc3339(),
                action,
                status,
                json
            ],
        )?;
        Ok(())
    }

    pub fn list_alerts(&self, limit: usize) -> anyhow::Result<Vec<Alert>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM alerts ORDER BY timestamp DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn list_responses(&self, limit: usize) -> anyhow::Result<Vec<ResponseRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare(
            "SELECT payload_json FROM responses ORDER BY timestamp DESC LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit as i64], |row| row.get::<_, String>(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(serde_json::from_str(&row?)?);
        }
        Ok(out)
    }

    pub fn get_response(&self, id: &str) -> anyhow::Result<Option<ResponseRecord>> {
        let conn = self.conn.lock().unwrap();
        let mut stmt = conn.prepare("SELECT payload_json FROM responses WHERE id = ?1")?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            let json: String = row.get(0)?;
            Ok(Some(serde_json::from_str(&json)?))
        } else {
            Ok(None)
        }
    }

    pub fn count_events(&self) -> anyhow::Result<u64> {
        let conn = self.conn.lock().unwrap();
        let count: i64 = conn.query_row("SELECT COUNT(*) FROM context_events", [], |r| r.get(0))?;
        Ok(count as u64)
    }
}

/// Computes SHA-256 hex digest of a file on disk for forensic evidence bundles.
pub fn sha256_file(path: &Path) -> anyhow::Result<String> {
    let bytes = std::fs::read(path)?;
    let mut hasher = Sha256::new();
    hasher.update(&bytes);
    Ok(hex::encode(hasher.finalize()))
}
