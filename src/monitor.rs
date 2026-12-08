use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Local;
use crossbeam_channel::bounded;

use crate::etw::{start_etw, EtwEvent};
use crate::heuristics::{evaluate_risk, is_non_standard_port};
use crate::history::{
    append_launch_entry, clear_launch_history, load_launch_history, MAX_HISTORY_ENTRIES,
};
use crate::models::{
    ConnectionEntry, EtwStatus, EventKind, EventLogEntry, LaunchHistoryEntry, MonitorSnapshot,
    ProcessSummary, SignatureStatus,
};
use crate::network::{get_connections, is_external_ip};
use crate::process::{
    build_dos_device_map, enumerate_processes, nt_path_to_dos_path, verify_signature,
};
use crate::tray::TrayController;
use crate::whitelist::WhitelistConfig;

const POLL_INTERVAL: Duration = Duration::from_millis(1500);
const MAX_EVENTS: usize = 10_000;
const MAX_ITEMS_PER_PID: usize = 50;
const MAX_EVENTS_PER_PID: usize = 100;

#[allow(clippy::too_many_arguments)]
pub fn spawn_monitor(
    snapshot: Arc<Mutex<MonitorSnapshot>>,
    paused: Arc<AtomicBool>,
    clear_history: Arc<AtomicBool>,
    tray: Arc<TrayController>,
    notify_enabled: Arc<AtomicBool>,
    sound_enabled: Arc<AtomicBool>,
    whitelist: Arc<Mutex<WhitelistConfig>>,
    ctx: egui::Context,
) {
    std::thread::Builder::new()
        .name("netwatch-monitor".to_string())
        .spawn(move || {
            let (etw_tx, etw_rx) = bounded::<EtwEvent>(4096);
            let (etw_status, _etw_handle) = start_etw(etw_tx);
            let dos_device_map = build_dos_device_map();
            let self_pid = std::process::id();

            let mut sig_cache: HashMap<String, SignatureStatus> = HashMap::new();
            let mut events_ring: VecDeque<EventLogEntry> = VecDeque::with_capacity(MAX_EVENTS);
            let mut events_by_pid: HashMap<u32, VecDeque<EventLogEntry>> = HashMap::new();
            let mut launch_history: VecDeque<LaunchHistoryEntry> =
                load_launch_history().into_iter().collect();
            let mut domains_by_pid: HashMap<u32, VecDeque<String>> = HashMap::new();
            let mut files_by_pid: HashMap<u32, VecDeque<String>> = HashMap::new();
            let mut children_by_pid: HashMap<u32, VecDeque<String>> = HashMap::new();
            let mut recent_net_dedup: HashMap<(u32, String, u16), Instant> = HashMap::new();
            let mut recent_file_dedup: HashMap<(u32, String), Instant> = HashMap::new();
            let mut prev_procs: HashMap<u32, String> = HashMap::new();
            let mut seen_started_pids: HashSet<u32> = HashSet::new();
            let mut alerted_pids: HashSet<u32> = HashSet::new();
            let mut last_event_alert: Option<Instant> = None;
            let mut first_poll = true;

            loop {
                if clear_history.swap(false, Ordering::Relaxed) {
                    launch_history.clear();
                    children_by_pid.clear();
                    let _ = clear_launch_history();
                    if let Ok(mut snap) = snapshot.lock() {
                        snap.launch_history.clear();
                    }
                    ctx.request_repaint();
                }

                let is_paused = paused.load(Ordering::Relaxed);
                let wl = whitelist.lock().map(|g| g.clone()).unwrap_or_default();
                let procs = enumerate_processes();

                // Drain any pending ETW events.
                while let Ok(ev) = etw_rx.try_recv() {
                    if is_paused {
                        continue;
                    }
                    let now_str = Local::now().format("%H:%M:%S").to_string();
                    match ev {
                        EtwEvent::DnsQuery { pid, domain } => {
                            let pname = procs
                                .get(&pid)
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("PID {pid}"));

                            push_unique_front(&mut domains_by_pid, pid, domain.clone());

                            record_event(
                                &mut events_ring,
                                &mut events_by_pid,
                                EventLogEntry {
                                    timestamp: now_str,
                                    kind: EventKind::Dns,
                                    pid,
                                    process_name: pname,
                                    target: domain,
                                    details: "DNS-запрос".to_string(),
                                    is_sensitive: false,
                                },
                            );
                        }
                        EtwEvent::TcpConnect {
                            pid,
                            remote_ip,
                            remote_port,
                        } => {
                            let ip_str = remote_ip.to_string();
                            let key = (pid, ip_str.clone(), remote_port);
                            let now_inst = Instant::now();
                            let skip = recent_net_dedup
                                .get(&key)
                                .is_some_and(|prev| {
                                    now_inst.duration_since(*prev) < Duration::from_secs(5)
                                });
                            if skip {
                                continue;
                            }
                            recent_net_dedup.insert(key, now_inst);
                            if recent_net_dedup.len() > 2000 {
                                recent_net_dedup.retain(|_, ts| {
                                    now_inst.duration_since(*ts) < Duration::from_secs(15)
                                });
                            }

                            let pname = procs
                                .get(&pid)
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("PID {pid}"));
                            record_event(
                                &mut events_ring,
                                &mut events_by_pid,
                                EventLogEntry {
                                    timestamp: now_str,
                                    kind: EventKind::TcpConnect,
                                    pid,
                                    process_name: pname,
                                    target: format!("{ip_str}:{remote_port}"),
                                    details: if is_external_ip(remote_ip) {
                                        "Внешнее соединение".to_string()
                                    } else {
                                        "Локальное соединение".to_string()
                                    },
                                    is_sensitive: false,
                                },
                            );
                        }
                        EtwEvent::ProcessStart { pid, ppid } => {
                            seen_started_pids.insert(pid);
                            let child_info = procs.get(&pid);
                            let child_name = child_info
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("PID {pid}"));
                            let child_path = child_info
                                .map(|p| p.exe_path.clone())
                                .unwrap_or_default();
                            let parent_info = procs.get(&ppid);
                            let parent_name = parent_info
                                .map(|p| p.name.clone())
                                .unwrap_or_else(|| format!("PID {ppid}"));
                            let parent_path = parent_info
                                .map(|p| p.exe_path.clone())
                                .unwrap_or_default();

                            let child_label = format!("{child_name} ({pid})");
                            push_unique_front(&mut children_by_pid, ppid, child_label.clone());

                            let sensitive = is_suspicious_launch(&child_name, &child_path)
                                && !wl.is_process_trusted(&child_name, &child_path)
                                && !wl.is_path_trusted(&child_path);
                            if sensitive {
                                trigger_event_alert(
                                    &tray,
                                    &notify_enabled,
                                    &sound_enabled,
                                    &mut last_event_alert,
                                    "Подозрительный запуск программы",
                                    &format!("{parent_name} запустил {child_label}"),
                                );
                            }
                            let hist_entry = LaunchHistoryEntry {
                                timestamp: Local::now().format("%Y-%m-%d %H:%M:%S").to_string(),
                                parent_pid: ppid,
                                parent_name: parent_name.clone(),
                                parent_path,
                                child_pid: pid,
                                child_name,
                                child_path,
                                is_sensitive: sensitive,
                            };
                            push_history(&mut launch_history, hist_entry.clone());
                            append_launch_entry(&hist_entry);

                            record_event(
                                &mut events_ring,
                                &mut events_by_pid,
                                EventLogEntry {
                                    timestamp: now_str,
                                    kind: EventKind::ProcessStart,
                                    pid: ppid,
                                    process_name: parent_name.clone(),
                                    target: child_label,
                                    details: format!(
                                        "Запущен процессом {parent_name} (PPID {ppid})"
                                    ),
                                    is_sensitive: sensitive,
                                },
                            );
                        }
                        EtwEvent::FileActivity {
                            pid,
                            action,
                            nt_path,
                        } => {
                            if pid == self_pid || pid == 0 || pid == 4 {
                                continue;
                            }
                            let dos_path = nt_path_to_dos_path(&nt_path, &dos_device_map);
                            if is_noisy_file_access(action, &dos_path) {
                                continue;
                            }

                            let key = (pid, dos_path.to_lowercase());
                            let now_inst = Instant::now();
                            let skip = recent_file_dedup
                                .get(&key)
                                .is_some_and(|prev| {
                                    now_inst.duration_since(*prev) < Duration::from_secs(30)
                                });
                            if skip {
                                continue;
                            }
                            recent_file_dedup.insert(key, now_inst);
                            if recent_file_dedup.len() > 3000 {
                                recent_file_dedup.retain(|_, ts| {
                                    now_inst.duration_since(*ts) < Duration::from_secs(45)
                                });
                            }

                            let (pname, ppath) = procs
                                .get(&pid)
                                .map(|p| (p.name.clone(), p.exe_path.as_str()))
                                .unwrap_or_else(|| (format!("PID {pid}"), ""));

                            let exists_if_open = action != "Открытие/создание"
                                || std::path::Path::new(&dos_path).exists();
                            let sensitive = exists_if_open
                                && is_sensitive_file_access(&pname, action, &dos_path)
                                && !wl.is_path_trusted(&dos_path)
                                && !wl.is_process_trusted(&pname, ppath);
                            if sensitive {
                                trigger_event_alert(
                                    &tray,
                                    &notify_enabled,
                                    &sound_enabled,
                                    &mut last_event_alert,
                                    "Доступ к важному файлу",
                                    &format!("{pname}: {dos_path}"),
                                );
                            }
                            push_unique_front(&mut files_by_pid, pid, dos_path.clone());

                            let details = if sensitive {
                                format!("{action} [Важный файл]")
                            } else {
                                action.to_string()
                            };

                            record_event(
                                &mut events_ring,
                                &mut events_by_pid,
                                EventLogEntry {
                                    timestamp: now_str,
                                    kind: EventKind::FileAccess,
                                    pid,
                                    process_name: pname,
                                    target: dos_path,
                                    details,
                                    is_sensitive: sensitive,
                                },
                            );
                        }
                    }
                }

                if !is_paused {
                    // Polling fallback for process launches (works even without Admin/ETW).
                    if !first_poll {
                        let now_str = Local::now().format("%H:%M:%S").to_string();
                        let full_ts = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
                        for (pid, pinfo) in &procs {
                            if !prev_procs.contains_key(pid) && !seen_started_pids.contains(pid) {
                                let (parent_name, parent_path) = procs
                                    .get(&pinfo.ppid)
                                    .map(|p| (p.name.clone(), p.exe_path.clone()))
                                    .unwrap_or_else(|| {
                                        let fallback_name = prev_procs
                                            .get(&pinfo.ppid)
                                            .cloned()
                                            .unwrap_or_else(|| format!("PID {}", pinfo.ppid));
                                        (fallback_name, String::new())
                                    });

                                let child_label = format!("{} ({})", pinfo.name, pinfo.pid);
                                push_unique_front(
                                    &mut children_by_pid,
                                    pinfo.ppid,
                                    child_label.clone(),
                                );

                                let sensitive =
                                    is_suspicious_launch(&pinfo.name, &pinfo.exe_path)
                                        && !wl.is_process_trusted(&pinfo.name, &pinfo.exe_path)
                                        && !wl.is_path_trusted(&pinfo.exe_path);
                                if sensitive {
                                    trigger_event_alert(
                                        &tray,
                                        &notify_enabled,
                                        &sound_enabled,
                                        &mut last_event_alert,
                                        "Подозрительный запуск программы",
                                        &format!("{parent_name} запустил {child_label}"),
                                    );
                                }
                                let hist_entry = LaunchHistoryEntry {
                                    timestamp: full_ts.clone(),
                                    parent_pid: pinfo.ppid,
                                    parent_name: parent_name.clone(),
                                    parent_path,
                                    child_pid: pinfo.pid,
                                    child_name: pinfo.name.clone(),
                                    child_path: pinfo.exe_path.clone(),
                                    is_sensitive: sensitive,
                                };
                                push_history(&mut launch_history, hist_entry.clone());
                                append_launch_entry(&hist_entry);

                                record_event(
                                    &mut events_ring,
                                    &mut events_by_pid,
                                    EventLogEntry {
                                        timestamp: now_str.clone(),
                                        kind: EventKind::ProcessStart,
                                        pid: pinfo.ppid,
                                        process_name: parent_name.clone(),
                                        target: child_label,
                                        details: format!(
                                            "Запущен процессом {parent_name} (PPID {})",
                                            pinfo.ppid
                                        ),
                                        is_sensitive: sensitive,
                                    },
                                );
                            }
                        }
                    }
                    let was_first_poll = first_poll;
                    first_poll = false;
                    prev_procs = procs
                        .iter()
                        .map(|(&pid, p)| (pid, p.name.clone()))
                        .collect();
                    seen_started_pids.retain(|pid| procs.contains_key(pid));
                    if was_first_poll {
                        alerted_pids.extend(procs.keys().copied());
                    } else {
                        alerted_pids.retain(|pid| procs.contains_key(pid));
                    }

                    let raw_conns = get_connections();

                    // Aggregate connection stats per PID first so heuristics know external_conns & non_std_port.
                    let mut pid_conn_stats: HashMap<u32, (usize, usize, bool)> = HashMap::new();
                    for c in &raw_conns {
                        let ext = c.remote_port != 0 && is_external_ip(c.remote_ip);
                        let non_std = ext && is_non_standard_port(c.remote_port);
                        let entry = pid_conn_stats.entry(c.pid).or_insert((0, 0, false));
                        entry.0 += 1;
                        if ext {
                            entry.1 += 1;
                        }
                        if non_std {
                            entry.2 = true;
                        }
                    }

                    // Resolve signatures (cached) and risk scores per PID.
                    let mut pid_risks: HashMap<u32, (SignatureStatus, u8, Vec<String>)> =
                        HashMap::new();
                    for (pid, pinfo) in &procs {
                        let sig = if pinfo.access_denied {
                            SignatureStatus::AccessDenied
                        } else if pinfo.exe_path.is_empty() {
                            SignatureStatus::Unknown
                        } else {
                            let cache_key = pinfo.exe_path.to_lowercase();
                            if let Some(&cached) = sig_cache.get(&cache_key) {
                                cached
                            } else {
                                let verified = verify_signature(&pinfo.exe_path);
                                sig_cache.insert(cache_key, verified);
                                verified
                            }
                        };

                        let (_total, ext_conns, non_std) =
                            pid_conn_stats.get(pid).copied().unwrap_or((0, 0, false));
                        let (score, reasons) =
                            if wl.is_process_trusted(&pinfo.name, &pinfo.exe_path) {
                                (0, Vec::new())
                            } else {
                                evaluate_risk(&pinfo.name, &pinfo.exe_path, sig, ext_conns, non_std)
                            };
                        pid_risks.insert(*pid, (sig, score, reasons));
                    }

                    let mut connections = Vec::with_capacity(raw_conns.len());
                    for rc in raw_conns {
                        let ext = rc.remote_port != 0 && is_external_ip(rc.remote_ip);
                        let (pname, exe_path) = if let Some(p) = procs.get(&rc.pid) {
                            (p.name.clone(), p.exe_path.clone())
                        } else if rc.pid == 0 {
                            ("System Idle".to_string(), String::new())
                        } else {
                            (format!("PID {}", rc.pid), String::new())
                        };
                        let (sig, risk_score, risk_reasons) = pid_risks
                            .get(&rc.pid)
                            .cloned()
                            .unwrap_or((SignatureStatus::Unknown, 0, Vec::new()));

                        connections.push(ConnectionEntry {
                            proto: rc.proto,
                            local_ip: rc.local_ip,
                            local_port: rc.local_port,
                            remote_ip: rc.remote_ip,
                            remote_port: rc.remote_port,
                            state: rc.state,
                            pid: rc.pid,
                            process_name: pname,
                            exe_path,
                            signature: sig,
                            risk_score,
                            risk_reasons,
                            is_external: ext,
                        });
                    }

                    connections.sort_by(|a, b| {
                        b.risk_score
                            .cmp(&a.risk_score)
                            .then_with(|| b.is_external.cmp(&a.is_external))
                            .then_with(|| a.process_name.cmp(&b.process_name))
                    });

                    let mut processes: Vec<ProcessSummary> = procs
                        .values()
                        .map(|p| {
                            let (sig, risk_score, risk_reasons) = pid_risks
                                .get(&p.pid)
                                .cloned()
                                .unwrap_or((SignatureStatus::Unknown, 0, Vec::new()));
                            let (total_conns, external_conns, _) =
                                pid_conn_stats.get(&p.pid).copied().unwrap_or((0, 0, false));
                            let recent_domains = domains_by_pid
                                .get(&p.pid)
                                .map(|d| d.iter().cloned().collect())
                                .unwrap_or_default();
                            let recent_files = files_by_pid
                                .get(&p.pid)
                                .map(|f| f.iter().cloned().collect())
                                .unwrap_or_default();
                            let launched_children = children_by_pid
                                .get(&p.pid)
                                .map(|c| c.iter().cloned().collect())
                                .unwrap_or_default();
                            let recent_events = events_by_pid
                                .get(&p.pid)
                                .map(|e| e.iter().cloned().collect())
                                .unwrap_or_default();

                            ProcessSummary {
                                pid: p.pid,
                                ppid: p.ppid,
                                name: p.name.clone(),
                                exe_path: p.exe_path.clone(),
                                signature: sig,
                                risk_score,
                                risk_reasons,
                                total_conns,
                                external_conns,
                                recent_domains,
                                recent_files,
                                launched_children,
                                recent_events,
                            }
                        })
                        .collect();

                    processes.sort_by(|a, b| {
                        b.risk_score
                            .cmp(&a.risk_score)
                            .then_with(|| b.external_conns.cmp(&a.external_conns))
                            .then_with(|| a.name.cmp(&b.name))
                    });

                    if !was_first_poll {
                        for p in &processes {
                            if p.risk_score >= 50 && alerted_pids.insert(p.pid) {
                                let n_on = notify_enabled.load(Ordering::Relaxed);
                                let s_on = sound_enabled.load(Ordering::Relaxed);
                                if n_on {
                                    let msg = format!(
                                        "{} (PID {}, риск {}/100): {}",
                                        p.name,
                                        p.pid,
                                        p.risk_score,
                                        p.risk_reasons.join("; ")
                                    );
                                    tray.notify("Обнаружен опасный процесс", &msg, true, s_on);
                                } else if s_on {
                                    tray.play_sound(true);
                                }
                            }
                        }
                    }

                    domains_by_pid.retain(|pid, _| procs.contains_key(pid));
                    files_by_pid.retain(|pid, _| procs.contains_key(pid));
                    children_by_pid.retain(|pid, _| procs.contains_key(pid));
                    events_by_pid.retain(|pid, _| procs.contains_key(pid));

                    if let Ok(mut snap) = snapshot.lock() {
                        snap.connections = connections;
                        snap.processes = processes;
                        snap.events = events_ring.iter().cloned().collect();
                        snap.launch_history = launch_history.iter().cloned().collect();
                        snap.etw_status = etw_status.clone();
                        snap.last_updated = Local::now().format("%H:%M:%S").to_string();
                    }
                    ctx.request_repaint();
                } else if let Ok(mut snap) = snapshot.lock() {
                    if snap.etw_status == EtwStatus::NeedsAdmin && etw_status != EtwStatus::NeedsAdmin
                    {
                        snap.etw_status = etw_status.clone();
                    }
                }

                std::thread::sleep(POLL_INTERVAL);
            }
        })
        .expect("Failed to spawn monitor thread");
}

fn push_unique_front(map: &mut HashMap<u32, VecDeque<String>>, pid: u32, value: String) {
    let list = map.entry(pid).or_default();
    if !list.iter().any(|item| item.eq_ignore_ascii_case(&value)) {
        if list.len() >= MAX_ITEMS_PER_PID {
            list.pop_back();
        }
        list.push_front(value);
    }
}

fn record_event(
    ring: &mut VecDeque<EventLogEntry>,
    by_pid: &mut HashMap<u32, VecDeque<EventLogEntry>>,
    entry: EventLogEntry,
) {
    let per_pid = by_pid.entry(entry.pid).or_default();
    if per_pid.len() >= MAX_EVENTS_PER_PID {
        per_pid.pop_back();
    }
    per_pid.push_front(entry.clone());

    if ring.len() >= MAX_EVENTS {
        if let Some(evict_idx) = ring
            .iter()
            .rposition(|e| e.kind == EventKind::FileAccess && !e.is_sensitive)
        {
            ring.remove(evict_idx);
        } else {
            ring.pop_back();
        }
    }
    ring.push_front(entry);
}

fn push_history(ring: &mut VecDeque<LaunchHistoryEntry>, entry: LaunchHistoryEntry) {
    if ring.len() >= MAX_HISTORY_ENTRIES {
        ring.pop_back();
    }
    ring.push_front(entry);
}

fn trigger_event_alert(
    tray: &TrayController,
    notify_enabled: &AtomicBool,
    sound_enabled: &AtomicBool,
    last_event_alert: &mut Option<Instant>,
    title: &str,
    body: &str,
) {
    let cooldown_ok = last_event_alert
        .is_none_or(|prev| prev.elapsed() >= Duration::from_secs(10));
    if !cooldown_ok {
        return;
    }
    *last_event_alert = Some(Instant::now());
    let n_on = notify_enabled.load(Ordering::Relaxed);
    let s_on = sound_enabled.load(Ordering::Relaxed);
    if n_on {
        tray.notify(title, body, false, s_on);
    } else if s_on {
        tray.play_sound(false);
    }
}

fn is_suspicious_launch(name: &str, exe_path: &str) -> bool {
    let n = name.to_lowercase();
    let p = exe_path.to_lowercase();
    let is_lolbin = matches!(
        n.as_str(),
        "powershell.exe"
            | "pwsh.exe"
            | "cmd.exe"
            | "wscript.exe"
            | "cscript.exe"
            | "mshta.exe"
            | "rundll32.exe"
            | "regsvr32.exe"
            | "certutil.exe"
            | "bitsadmin.exe"
    );
    let in_temp = p.contains("\\temp\\") || p.contains("\\users\\public\\");
    is_lolbin || in_temp
}

pub fn is_noisy_file_path(path: &str) -> bool {
    let p = path.to_lowercase();
    p.contains("\\windows\\prefetch\\")
        || p.contains("\\windows\\system32\\catroot")
        || p.contains("\\windows\\winsxs\\")
        || p.contains("\\windows\\fonts\\")
        || p.contains("\\cache\\")
        || p.contains("\\code cache\\")
        || p.contains("\\gpucache\\")
        || p.contains("\\dawncache\\")
        || p.contains("\\crashpad\\")
        || p.contains("\\service worker\\")
        || p.contains("\\microsoft\\windows\\explorer\\")
        || p.contains("\\netwatch\\")
        || p.ends_with(".mui")
}

pub fn is_noisy_file_access(action: &str, path: &str) -> bool {
    if is_noisy_file_path(path) {
        return true;
    }
    let p = path.to_lowercase();
    let is_routine_open = action == "Открытие/создание";
    let in_dll_probe_dir = p.contains("\\windows\\system32\\")
        || p.contains("\\windows\\syswow64\\")
        || p.contains("\\program files\\windowsapps\\");
    is_routine_open && p.ends_with(".dll") && in_dll_probe_dir
}

pub fn is_sensitive_file_access(process_name: &str, action: &str, path: &str) -> bool {
    let proc_lower = process_name.to_lowercase();
    let p = path.to_lowercase();

    let is_browser_secret = p.contains("\\login data")
        || p.contains("\\cookies")
        || p.contains("\\web data")
        || p.contains("\\local state");
    if is_browser_secret {
        let is_known_browser = matches!(
            proc_lower.as_str(),
            "chrome.exe"
                | "msedge.exe"
                | "brave.exe"
                | "opera.exe"
                | "browser.exe"
                | "vivaldi.exe"
                | "firefox.exe"
                | "waterfox.exe"
        );
        return !is_known_browser;
    }

    if p.contains("\\tdata\\") {
        return proc_lower != "telegram.exe";
    }

    if p.ends_with(".kdbx") {
        return !proc_lower.contains("keepass");
    }

    if p.contains("\\keepass") {
        let is_dir_or_install = p.ends_with('\\')
            || p.contains("\\program files\\")
            || p.contains("\\program files (x86)\\");
        if is_dir_or_install {
            return false;
        }
        return !proc_lower.contains("keepass");
    }

    if p.contains("\\.ssh\\") {
        return !matches!(
            proc_lower.as_str(),
            "ssh.exe" | "ssh-agent.exe" | "scp.exe" | "sftp.exe" | "git.exe"
        );
    }

    if p.contains("\\.aws\\") || p.contains("\\credentials\\") || p.contains("\\startup\\") {
        return true;
    }

    let is_script = p.ends_with(".ps1")
        || p.ends_with(".bat")
        || p.ends_with(".cmd")
        || p.ends_with(".vbs")
        || p.ends_with(".scr");
    if is_script {
        return true;
    }

    if p.ends_with(".exe") || p.ends_with(".dll") {
        let in_system_or_install = p.contains("\\windows\\system32\\")
            || p.contains("\\windows\\syswow64\\")
            || p.contains("\\program files\\windowsapps\\")
            || p.contains("\\program files\\")
            || p.contains("\\program files (x86)\\");
        if in_system_or_install {
            return action != "Открытие/создание";
        }
        return p.contains("\\temp\\")
            || p.contains("\\appdata\\")
            || p.contains("\\downloads\\")
            || p.contains("\\users\\public\\")
            || p.contains("\\programdata\\");
    }

    false
}

pub fn is_sensitive_file(path: &str) -> bool {
    let p = path.to_lowercase();
    let in_system_or_install = p.contains("\\windows\\system32\\")
        || p.contains("\\windows\\syswow64\\")
        || p.contains("\\program files\\")
        || p.contains("\\program files (x86)\\");
    let is_bin = p.ends_with(".exe") || p.ends_with(".dll");
    if is_bin && in_system_or_install {
        return false;
    }
    p.contains("\\login data")
        || p.contains("\\cookies")
        || p.contains("\\web data")
        || p.contains("\\local state")
        || p.contains("\\tdata\\")
        || p.contains("\\keepass")
        || p.ends_with(".kdbx")
        || p.contains("\\.ssh\\")
        || p.contains("\\.aws\\")
        || p.contains("\\credentials\\")
        || p.contains("\\startup\\")
        || p.ends_with(".exe")
        || p.ends_with(".dll")
        || p.ends_with(".ps1")
        || p.ends_with(".bat")
        || p.ends_with(".cmd")
        || p.ends_with(".vbs")
        || p.ends_with(".scr")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_sensitive_files() {
        assert!(is_sensitive_file(
            r"C:\Users\user\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        ));
        assert!(is_sensitive_file(r"C:\Users\user\.ssh\id_rsa"));
        assert!(is_sensitive_file(r"C:\Users\user\AppData\Roaming\Telegram Desktop\tdata\D877F783D5D3EF8C"));
        assert!(is_sensitive_file(r"C:\Users\user\Downloads\dropper.ps1"));
        assert!(!is_sensitive_file(r"C:\Windows\System32\policymanager.dll"));
        assert!(!is_sensitive_file(r"C:\Users\user\Documents\notes.txt"));
    }

    #[test]
    fn context_aware_file_access_filters_false_positives() {
        assert!(is_noisy_file_access(
            "Открытие/создание",
            r"C:\Windows\System32\policymanager.dll"
        ));
        assert!(is_noisy_file_access(
            "Открытие/создание",
            r"C:\Program Files\WindowsApps\Microsoft.GamingServices_39.119.25001.0_x64__8wekyb3d8bbwe\policymanager.dll"
        ));
        assert!(!is_sensitive_file_access(
            "gamingservices.exe",
            "Открытие/создание",
            r"C:\Windows\System32\policymanager.dll"
        ));
        assert!(!is_sensitive_file_access(
            "chrome.exe",
            "Открытие/создание",
            r"C:\Users\user\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies-wal"
        ));
        assert!(!is_sensitive_file_access(
            "PID 11748",
            "Открытие/создание",
            r"C:\Program Files\KeePassXC\"
        ));
        assert!(is_sensitive_file_access(
            "stealer.exe",
            "Открытие/создание",
            r"C:\Users\user\Documents\vault.kdbx"
        ));
        assert!(is_sensitive_file_access(
            "powershell.exe",
            "Открытие/создание",
            r"C:\Users\user\AppData\Local\Google\Chrome\User Data\Default\Login Data"
        ));
        assert!(is_sensitive_file_access(
            "stealer.exe",
            "Открытие/создание",
            r"C:\Users\user\AppData\Roaming\Telegram Desktop\tdata\D877F783D5D3EF8C"
        ));
        assert!(is_sensitive_file_access(
            "dropper.exe",
            "Создание файла",
            r"C:\Users\user\AppData\Local\Temp\payload.exe"
        ));
    }

    #[test]
    fn filters_noisy_cache_and_prefetch_paths() {
        assert!(is_noisy_file_path(r"C:\Windows\Prefetch\CHROME.EXE-1234.pf"));
        assert!(is_noisy_file_path(
            r"C:\Users\user\AppData\Local\Google\Chrome\User Data\Default\Cache\Cache_Data\f_001"
        ));
        assert!(!is_noisy_file_path(r"C:\Users\user\Documents\report.docx"));
    }
}
