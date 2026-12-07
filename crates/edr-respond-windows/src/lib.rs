use async_trait::async_trait;
use chrono::Utc;
use edr_core::event::{EvidenceBundle, Responder};
use edr_core::storage::sha256_file;
use std::path::{Path, PathBuf};

/// Windows responder implementing process termination (`TerminateProcess`),
/// file quarantine with SHA-256 hashing, and host isolation via Windows Firewall (`netsh advfirewall`).
pub struct WindowsResponder {
    quarantine_dir: PathBuf,
}

impl WindowsResponder {
    pub fn new(quarantine_dir: impl Into<PathBuf>) -> Self {
        Self {
            quarantine_dir: quarantine_dir.into(),
        }
    }
}

#[async_trait]
impl Responder for WindowsResponder {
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
            notes: format!("Windows forensic snapshot for PID {pid}"),
        })
    }

    async fn kill(&self, pid: u32) -> anyhow::Result<String> {
        #[cfg(target_os = "windows")]
        {
            use windows_sys::Win32::Foundation::CloseHandle;
            use windows_sys::Win32::System::Threading::{
                OpenProcess, TerminateProcess, PROCESS_TERMINATE,
            };
            unsafe {
                let handle = OpenProcess(PROCESS_TERMINATE, 0, pid);
                if handle.is_null() {
                    return Err(anyhow::anyhow!("OpenProcess failed for PID {pid}"));
                }
                let ok = TerminateProcess(handle, 1);
                CloseHandle(handle);
                if ok == 0 {
                    return Err(anyhow::anyhow!("TerminateProcess failed for PID {pid}"));
                }
            }
            Ok(format!("Terminated Windows PID {pid}"))
        }
        #[cfg(not(target_os = "windows"))]
        {
            Err(anyhow::anyhow!("WindowsResponder::kill({pid}) requires Windows"))
        }
    }

    async fn quarantine(&self, file_path: &str) -> anyhow::Result<String> {
        let src = Path::new(file_path);
        if !src.is_file() {
            return Err(anyhow::anyhow!("Target file not found: {file_path}"));
        }
        std::fs::create_dir_all(&self.quarantine_dir)?;
        let hash = sha256_file(src)?;
        let filename = src
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("sample.bin");
        let dst = self.quarantine_dir.join(format!("{hash}_{filename}.quarantined"));
        std::fs::rename(src, &dst).or_else(|_| {
            std::fs::copy(src, &dst)?;
            std::fs::remove_file(src)
        })?;
        Ok(format!("Quarantined {file_path} -> {}", dst.display()))
    }

    async fn isolate(&self) -> anyhow::Result<String> {
        let output = tokio::process::Command::new("netsh")
            .args([
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,blockoutbound",
            ])
            .output()
            .await?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "netsh isolate failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok("Windows host isolated via Windows Firewall (blockinbound,blockoutbound)".to_string())
    }

    async fn undo_isolation(&self) -> anyhow::Result<String> {
        let output = tokio::process::Command::new("netsh")
            .args([
                "advfirewall",
                "set",
                "allprofiles",
                "firewallpolicy",
                "blockinbound,allowoutbound",
            ])
            .output()
            .await?;
        if !output.status.success() {
            return Err(anyhow::anyhow!(
                "netsh undo_isolation failed: {}",
                String::from_utf8_lossy(&output.stderr)
            ));
        }
        Ok("Windows host isolation removed (blockinbound,allowoutbound)".to_string())
    }
}
