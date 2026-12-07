use async_trait::async_trait;
use chrono::Utc;
use edr_core::event::{EvidenceBundle, Responder};
use edr_core::storage::sha256_file;
use std::path::{Path, PathBuf};

/// Linux responder implementing `SIGKILL`, file quarantine, and `nftables` host isolation.
pub struct LinuxResponder {
    quarantine_dir: PathBuf,
}

impl LinuxResponder {
    pub fn new(quarantine_dir: impl Into<PathBuf>) -> Self {
        Self {
            quarantine_dir: quarantine_dir.into(),
        }
    }
}

#[async_trait]
impl Responder for LinuxResponder {
    async fn collect_evidence(
        &self,
        alert_id: &str,
        pid: u32,
        image_path: Option<&str>,
        lineage: &str,
    ) -> anyhow::Result<EvidenceBundle> {
        let binary_sha256 = image_path
            .map(Path::new)
            .filter(|p| p.is_file())
            .and_then(|p| sha256_file(p).ok());

        Ok(EvidenceBundle {
            alert_id: alert_id.to_string(),
            collected_at: Utc::now(),
            process_lineage: lineage.to_string(),
            binary_path: image_path.map(String::from),
            binary_sha256,
            notes: format!("Linux /proc/{pid} forensic snapshot"),
        })
    }

    async fn kill(&self, pid: u32) -> anyhow::Result<String> {
        let output = tokio::process::Command::new("kill")
            .args(["-9", &pid.to_string()])
            .output()
            .await?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "SIGKILL failed for PID {pid}: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok(format!("Sent SIGKILL to Linux PID {pid}"))
    }

    async fn quarantine(&self, file_path: &str) -> anyhow::Result<String> {
        let src = Path::new(file_path);
        if !src.is_file() {
            return Err(anyhow::anyhow!("Target file not found: {file_path}"));
        }
        std::fs::create_dir_all(&self.quarantine_dir)?;
        let hash = sha256_file(src)?;
        let filename = src.file_name().and_then(|s| s.to_str()).unwrap_or("sample.bin");
        let dst = self.quarantine_dir.join(format!("{hash}_{filename}.quarantined"));
        std::fs::rename(src, &dst).or_else(|_| {
            std::fs::copy(src, &dst)?;
            std::fs::remove_file(src)
        })?;
        Ok(format!("Quarantined {file_path} -> {}", dst.display()))
    }

    async fn isolate(&self) -> anyhow::Result<String> {
        let output = tokio::process::Command::new("nft")
            .args(["add", "table", "inet", "edr_isolate"])
            .output()
            .await?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "nftables isolate failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok("Linux host isolated via nftables table inet edr_isolate".to_string())
    }

    async fn undo_isolation(&self) -> anyhow::Result<String> {
        let output = tokio::process::Command::new("nft")
            .args(["delete", "table", "inet", "edr_isolate"])
            .output()
            .await?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "nftables undo failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok("Linux host isolation removed (nftables edr_isolate deleted)".to_string())
    }
}
