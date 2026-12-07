use crate::event::{Event, EventKind, Platform, ResponseAction};
use crate::process_tree::ProcessTree;
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RuleConditions {
    #[serde(default)]
    pub process_names: Vec<String>,
    #[serde(default)]
    pub parent_names: Vec<String>,
    #[serde(default)]
    pub ancestor_contains: Vec<String>,
    #[serde(default)]
    pub image_contains: Vec<String>,
    #[serde(default)]
    pub cmdline_contains_any: Vec<String>,
    #[serde(default)]
    pub cmdline_contains_all: Vec<String>,
    #[serde(default)]
    pub path_contains_any: Vec<String>,
    #[serde(default)]
    pub key_contains_any: Vec<String>,
    #[serde(default)]
    pub dst_ports_any: Vec<u16>,
    #[serde(default)]
    pub dst_ip_external: bool,
    #[serde(default)]
    pub threshold_count: Option<usize>,
    #[serde(default)]
    pub threshold_window_secs: Option<i64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub description: String,
    pub mitre_id: String,
    pub mitre_tactic: String,
    #[serde(default = "default_platform_any")]
    pub platform: String,
    pub event_kind: String,
    pub severity: Severity,
    pub score: u8,
    pub action: ResponseAction,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub conditions: RuleConditions,
}

fn default_platform_any() -> String {
    "any".to_string()
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Alert {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub rule_id: String,
    pub rule_name: String,
    pub mitre_id: String,
    pub mitre_tactic: String,
    pub severity: Severity,
    pub score: u8,
    pub platform: Platform,
    pub pid: u32,
    pub process_name: String,
    pub lineage: String,
    pub summary: String,
    pub target_path: Option<String>,
    pub recommended_action: ResponseAction,
}

#[derive(Debug, Deserialize)]
struct RuleFile {
    rules: Vec<Rule>,
}

/// Shared YAML-based behavioral detection engine with MITRE ATT&CK mapping and time-window thresholds.
pub struct DetectionEngine {
    rules: Vec<Rule>,
    /// Tracks recent hit timestamps per `(rule_id, pid)` for threshold rules.
    window_hits: HashMap<(String, u32), VecDeque<DateTime<Utc>>>,
}

impl DetectionEngine {
    pub fn new(rules: Vec<Rule>) -> Self {
        Self {
            rules,
            window_hits: HashMap::new(),
        }
    }

    pub fn from_dir(dir: &Path) -> anyhow::Result<Self> {
        let mut all_rules = Vec::new();
        if dir.exists() {
            let mut entries: Vec<_> = std::fs::read_dir(dir)?
                .filter_map(|e| e.ok())
                .map(|e| e.path())
                .filter(|p| matches!(p.extension().and_then(|s| s.to_str()), Some("yml" | "yaml")))
                .collect();
            entries.sort();

            for path in entries {
                let raw = std::fs::read_to_string(&path)?;
                let parsed: RuleFile = serde_yaml::from_str(&raw)?;
                all_rules.extend(parsed.rules);
            }
        }
        Ok(Self::new(all_rules))
    }

    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    pub fn evaluate(&mut self, event: &Event, tree: &ProcessTree) -> Vec<Alert> {
        let mut alerts = Vec::new();
        let ancestors = tree.ancestors(event.process);
        let parent_name = if ancestors.len() >= 2 {
            ancestors[ancestors.len() - 2].name.to_lowercase()
        } else {
            String::new()
        };
        let lineage_lower = ancestors
            .iter()
            .map(|a| a.name.to_lowercase())
            .collect::<Vec<_>>()
            .join(" -> ");

        let proc_name_lower = event.process_name.to_lowercase();

        for rule in &self.rules {
            if !rule.enabled {
                continue;
            }
            if !platform_matches(&rule.platform, event.platform) {
                continue;
            }
            if rule.event_kind != event.kind_name() {
                continue;
            }

            if !matches_conditions(
                &rule.conditions,
                event,
                &proc_name_lower,
                &parent_name,
                &lineage_lower,
            ) {
                continue;
            }

            if let (Some(count), Some(secs)) = (
                rule.conditions.threshold_count,
                rule.conditions.threshold_window_secs,
            ) {
                let key = (rule.id.clone(), event.process.pid);
                let queue = self.window_hits.entry(key).or_default();
                let cutoff = event.timestamp - Duration::seconds(secs);
                while queue.front().is_some_and(|t| *t < cutoff) {
                    queue.pop_front();
                }
                queue.push_back(event.timestamp);
                if queue.len() < count {
                    continue;
                }
                queue.clear();
            }

            let lineage = tree.lineage_string(event.process, &event.process_name);
            let (summary, target_path) = summarize_event(event);

            alerts.push(Alert {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: event.timestamp,
                rule_id: rule.id.clone(),
                rule_name: rule.name.clone(),
                mitre_id: rule.mitre_id.clone(),
                mitre_tactic: rule.mitre_tactic.clone(),
                severity: rule.severity,
                score: rule.score,
                platform: event.platform,
                pid: event.process.pid,
                process_name: event.process_name.clone(),
                lineage,
                summary,
                target_path,
                recommended_action: rule.action,
            });
        }

        alerts
    }
}

fn platform_matches(rule_platform: &str, event_platform: Platform) -> bool {
    match rule_platform.to_lowercase().as_str() {
        "any" => true,
        "windows" => event_platform == Platform::Windows,
        "linux" => event_platform == Platform::Linux,
        _ => false,
    }
}

fn matches_conditions(
    c: &RuleConditions,
    event: &Event,
    proc_name_lower: &str,
    parent_name_lower: &str,
    lineage_lower: &str,
) -> bool {
    if !c.process_names.is_empty()
        && !c.process_names.iter().any(|p| proc_name_lower == p.to_lowercase())
    {
        return false;
    }

    if !c.parent_names.is_empty()
        && !c.parent_names.iter().any(|p| parent_name_lower == p.to_lowercase())
    {
        return false;
    }

    if !c.ancestor_contains.is_empty()
        && !c.ancestor_contains.iter().any(|a| lineage_lower.contains(&a.to_lowercase()))
    {
        return false;
    }

    match &event.kind {
        EventKind::ProcessStart { image, cmdline, .. } => {
            let image_l = image.to_lowercase();
            let cmd_l = cmdline.to_lowercase();
            if !c.image_contains.is_empty()
                && !c.image_contains.iter().any(|s| image_l.contains(&s.to_lowercase()))
            {
                return false;
            }
            if !c.cmdline_contains_any.is_empty()
                && !c.cmdline_contains_any.iter().any(|s| cmd_l.contains(&s.to_lowercase()))
            {
                return false;
            }
            if !c.cmdline_contains_all.is_empty()
                && !c.cmdline_contains_all.iter().all(|s| cmd_l.contains(&s.to_lowercase()))
            {
                return false;
            }
        }
        EventKind::NetConnect { dst_ip, dst_port, .. } => {
            if !c.dst_ports_any.is_empty() && !c.dst_ports_any.contains(dst_port) {
                return false;
            }
            if c.dst_ip_external && is_private_or_loopback(dst_ip) {
                return false;
            }
        }
        EventKind::FileOp { path, .. } => {
            let path_l = path.to_lowercase();
            if !c.path_contains_any.is_empty()
                && !c.path_contains_any.iter().any(|s| path_l.contains(&s.to_lowercase()))
            {
                return false;
            }
        }
        EventKind::RegistryOp { key_path, value_data, .. } => {
            let key_l = key_path.to_lowercase();
            let data_l = value_data.as_deref().unwrap_or("").to_lowercase();
            if !c.key_contains_any.is_empty()
                && !c.key_contains_any.iter().any(|s| key_l.contains(&s.to_lowercase()))
            {
                return false;
            }
            if !c.cmdline_contains_any.is_empty()
                && !c.cmdline_contains_any.iter().any(|s| data_l.contains(&s.to_lowercase()))
            {
                return false;
            }
        }
        EventKind::PrivChange { privilege, .. } => {
            let priv_l = privilege.to_lowercase();
            if !c.cmdline_contains_any.is_empty()
                && !c.cmdline_contains_any.iter().any(|s| priv_l.contains(&s.to_lowercase()))
            {
                return false;
            }
        }
        EventKind::ProcessExit { .. } => {}
    }

    true
}

fn is_private_or_loopback(ip: &str) -> bool {
    ip == "127.0.0.1"
        || ip == "::1"
        || ip == "0.0.0.0"
        || ip.starts_with("10.")
        || ip.starts_with("192.168.")
        || ip.starts_with("169.254.")
        || is_rfc1918_172(ip)
}

fn is_rfc1918_172(ip: &str) -> bool {
    if let Some(rest) = ip.strip_prefix("172.") {
        if let Some((second, _)) = rest.split_once('.') {
            if let Ok(n) = second.parse::<u8>() {
                return (16..=31).contains(&n);
            }
        }
    }
    false
}

fn summarize_event(event: &Event) -> (String, Option<String>) {
    match &event.kind {
        EventKind::ProcessStart { image, cmdline, .. } => {
            (format!("Process started: {cmdline}"), Some(image.clone()))
        }
        EventKind::ProcessExit { exit_code } => {
            (format!("Process exited with code {exit_code}"), None)
        }
        EventKind::NetConnect { protocol, dst_ip, dst_port, .. } => {
            (format!("Outbound {protocol} connection to {dst_ip}:{dst_port}"), None)
        }
        EventKind::FileOp { op, path, .. } => {
            (format!("File {op:?} on {path}"), Some(path.clone()))
        }
        EventKind::RegistryOp { key_path, value_name, .. } => (
            format!(
                "Registry operation on {key_path} ({})",
                value_name.as_deref().unwrap_or("default")
            ),
            Some(key_path.clone()),
        ),
        EventKind::PrivChange { old_uid_or_sid, new_uid_or_sid, privilege } => (
            format!("Privilege change {old_uid_or_sid} -> {new_uid_or_sid} ({privilege})"),
            None,
        ),
    }
}
