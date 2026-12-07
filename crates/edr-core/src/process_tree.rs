use crate::event::{Event, EventKind, ProcessKey};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessNode {
    pub key: ProcessKey,
    pub parent_key: Option<ProcessKey>,
    pub name: String,
    pub image: String,
    pub cmdline: String,
    pub user: String,
    pub sha256: Option<String>,
    pub started_at: DateTime<Utc>,
    pub exited_at: Option<DateTime<Utc>>,
}

/// In-memory process lineage tracker keyed by `(pid, start_time_ms)` to prevent PID reuse bugs.
#[derive(Debug)]
pub struct ProcessTree {
    nodes: HashMap<ProcessKey, ProcessNode>,
    /// Latest known ProcessKey for a given PID (used when ETW/eBPF child events only report PID).
    active_by_pid: HashMap<u32, ProcessKey>,
    insertion_order: VecDeque<ProcessKey>,
    max_nodes: usize,
}

impl Default for ProcessTree {
    fn default() -> Self {
        Self::new(8192)
    }
}

impl ProcessTree {
    pub fn new(max_nodes: usize) -> Self {
        Self {
            nodes: HashMap::new(),
            active_by_pid: HashMap::new(),
            insertion_order: VecDeque::new(),
            max_nodes: max_nodes.max(64),
        }
    }

    /// Updates the process tree from an incoming telemetry event.
    pub fn ingest(&mut self, event: &Event) {
        match &event.kind {
            EventKind::ProcessStart {
                ppid,
                parent_start_time_ms,
                image,
                cmdline,
                user,
                sha256,
            } => {
                let parent_key = if *parent_start_time_ms > 0 {
                    Some(ProcessKey::new(*ppid, *parent_start_time_ms))
                } else {
                    self.active_by_pid.get(ppid).copied()
                };

                let node = ProcessNode {
                    key: event.process,
                    parent_key,
                    name: event.process_name.clone(),
                    image: image.clone(),
                    cmdline: cmdline.clone(),
                    user: user.clone(),
                    sha256: sha256.clone(),
                    started_at: event.timestamp,
                    exited_at: None,
                };

                self.insert_node(node);
            }
            EventKind::ProcessExit { .. } => {
                if let Some(node) = self.nodes.get_mut(&event.process) {
                    node.exited_at = Some(event.timestamp);
                } else if let Some(key) = self.active_by_pid.get(&event.process.pid).copied() {
                    if let Some(node) = self.nodes.get_mut(&key) {
                        node.exited_at = Some(event.timestamp);
                    }
                }
            }
            _ => {}
        }
    }

    fn insert_node(&mut self, node: ProcessNode) {
        let key = node.key;
        self.active_by_pid.insert(key.pid, key);
        if !self.nodes.contains_key(&key) {
            self.insertion_order.push_back(key);
        }
        self.nodes.insert(key, node);

        while self.nodes.len() > self.max_nodes {
            if let Some(oldest) = self.insertion_order.pop_front() {
                if let Some(removed) = self.nodes.remove(&oldest) {
                    if self.active_by_pid.get(&removed.key.pid) == Some(&oldest) {
                        self.active_by_pid.remove(&removed.key.pid);
                    }
                }
            } else {
                break;
            }
        }
    }

    pub fn resolve_key(&self, key: ProcessKey) -> Option<ProcessKey> {
        if self.nodes.contains_key(&key) {
            Some(key)
        } else {
            self.active_by_pid.get(&key.pid).copied()
        }
    }

    pub fn get(&self, key: ProcessKey) -> Option<&ProcessNode> {
        self.resolve_key(key).and_then(|k| self.nodes.get(&k))
    }

    pub fn get_by_pid(&self, pid: u32) -> Option<&ProcessNode> {
        self.active_by_pid.get(&pid).and_then(|k| self.nodes.get(k))
    }

    /// Returns ancestors from root -> ... -> parent -> self (up to `max_depth` hops).
    pub fn ancestors(&self, key: ProcessKey) -> Vec<ProcessNode> {
        let mut chain = Vec::new();
        let mut current = self.resolve_key(key);
        let mut depth = 0;

        while let Some(k) = current {
            if depth >= 32 {
                break;
            }
            if let Some(node) = self.nodes.get(&k) {
                chain.push(node.clone());
                current = node.parent_key.and_then(|pk| self.resolve_key(pk));
                depth += 1;
            } else {
                break;
            }
        }

        chain.reverse();
        chain
    }

    /// Formats the process lineage as `grandparent(pid) -> parent(pid) -> child(pid)`.
    pub fn lineage_string(&self, key: ProcessKey, fallback_name: &str) -> String {
        let chain = self.ancestors(key);
        if chain.is_empty() {
            return format!("{}({})", fallback_name, key.pid);
        }
        chain
            .iter()
            .map(|n| format!("{}({})", n.name, n.key.pid))
            .collect::<Vec<_>>()
            .join(" -> ")
    }

    pub fn snapshot(&self, limit: usize) -> Vec<ProcessNode> {
        self.nodes.values().take(limit).cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}
