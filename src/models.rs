use std::net::IpAddr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocol {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Protocol::Tcp4 => "TCP",
            Protocol::Tcp6 => "TCP6",
            Protocol::Udp4 => "UDP",
            Protocol::Udp6 => "UDP6",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignatureStatus {
    Valid,
    Unsigned,
    Invalid,
    AccessDenied,
    Unknown,
}

impl SignatureStatus {
    pub fn label_ru(self) -> &'static str {
        match self {
            SignatureStatus::Valid => "Подписан",
            SignatureStatus::Unsigned => "Нет подписи",
            SignatureStatus::Invalid => "Невалидна",
            SignatureStatus::AccessDenied => "Нет доступа",
            SignatureStatus::Unknown => "Неизвестно",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ConnectionEntry {
    pub proto: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub state: &'static str,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: String,
    pub signature: SignatureStatus,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
    pub is_external: bool,
}

#[derive(Debug, Clone)]
pub struct ProcessSummary {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: String,
    pub signature: SignatureStatus,
    pub risk_score: u8,
    pub risk_reasons: Vec<String>,
    pub total_conns: usize,
    pub external_conns: usize,
    pub recent_domains: Vec<String>,
    pub recent_files: Vec<String>,
    pub launched_children: Vec<String>,
    pub recent_events: Vec<EventLogEntry>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventKind {
    Dns,
    TcpConnect,
    ProcessStart,
    FileAccess,
}

impl EventKind {
    pub fn label(self) -> &'static str {
        match self {
            EventKind::Dns => "DNS",
            EventKind::TcpConnect => "TCP",
            EventKind::ProcessStart => "Запуск",
            EventKind::FileAccess => "Файл",
        }
    }
}

#[derive(Debug, Clone)]
pub struct EventLogEntry {
    pub timestamp: String,
    pub kind: EventKind,
    pub pid: u32,
    pub process_name: String,
    pub target: String,
    pub details: String,
    pub is_sensitive: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LaunchHistoryEntry {
    pub timestamp: String,
    pub parent_pid: u32,
    pub parent_name: String,
    pub parent_path: String,
    pub child_pid: u32,
    pub child_name: String,
    pub child_path: String,
    pub is_sensitive: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EtwStatus {
    Active,
    NeedsAdmin,
    Error(String),
}

#[derive(Debug, Clone)]
pub struct MonitorSnapshot {
    pub connections: Vec<ConnectionEntry>,
    pub processes: Vec<ProcessSummary>,
    pub events: Vec<EventLogEntry>,
    pub launch_history: Vec<LaunchHistoryEntry>,
    pub etw_status: EtwStatus,
    pub last_updated: String,
}

impl Default for MonitorSnapshot {
    fn default() -> Self {
        Self {
            connections: Vec::new(),
            processes: Vec::new(),
            events: Vec::new(),
            launch_history: Vec::new(),
            etw_status: EtwStatus::NeedsAdmin,
            last_updated: String::from("—"),
        }
    }
}
