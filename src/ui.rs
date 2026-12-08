use std::collections::{HashMap, HashSet};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use egui::{Margin, RichText, Rounding, Stroke};
use egui_extras::{Column, TableBuilder};

use crate::history::history_file_path;
use crate::models::{
    EtwStatus, EventKind, EventLogEntry, MonitorSnapshot, ProcessSummary, SignatureStatus,
};
use crate::monitor::is_sensitive_file;
use crate::process::compute_sha256;
use crate::theme::{
    self, kpi_card, pill_badge, tab_button, ACCENT, ACCENT_LIGHT, BG_ELEVATED, BG_SURFACE, BORDER,
    DANGER, DANGER_BG, DANGER_BORDER, INFO, INFO_BG, INFO_BORDER, NEUTRAL_BG, NEUTRAL_BORDER,
    SUCCESS, SUCCESS_BG, SUCCESS_BORDER, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY, WARNING,
    WARNING_BG, WARNING_BORDER,
};
use crate::tray::{TrayAction, TrayController};
use crate::vt::{save_config, VtClient, VtConfig, VtLookupState};
use crate::whitelist::{folder_prefix_for_path, save_whitelist, WhitelistConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ActiveTab {
    Alerts,
    Traffic,
    Processes,
    Events,
    LaunchHistory,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum DetailsTab {
    AllEvents,
    Files,
    Domains,
    Children,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TrafficSortCol {
    Risk,
    Process,
    Proto,
    Local,
    Remote,
    State,
    Signature,
    Path,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProcessSortCol {
    Risk,
    Process,
    Signature,
    Vt,
    Conns,
    Domains,
    Reasons,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventSortCol {
    Time,
    Kind,
    Process,
    Target,
    Details,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum HistorySortCol {
    Time,
    Parent,
    Child,
    ChildPath,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventFilter {
    All,
    ProcessStart,
    FileAccess,
    Dns,
    Tcp,
}

#[derive(Debug, Clone)]
struct SelectedItem {
    pid: u32,
    ppid: u32,
    name: String,
    exe_path: String,
    signature: SignatureStatus,
    risk_score: u8,
    risk_reasons: Vec<String>,
    recent_domains: Vec<String>,
    recent_files: Vec<String>,
    launched_children: Vec<String>,
    recent_events: Vec<EventLogEntry>,
    remote_ip: Option<String>,
}

pub struct NetWatchApp {
    snapshot: Arc<Mutex<MonitorSnapshot>>,
    paused: Arc<AtomicBool>,
    clear_history: Arc<AtomicBool>,
    tray: Arc<TrayController>,
    notify_enabled: Arc<AtomicBool>,
    sound_enabled: Arc<AtomicBool>,
    whitelist: Arc<Mutex<WhitelistConfig>>,
    vt: Arc<VtClient>,
    vt_config: VtConfig,
    show_vt_settings: bool,
    vt_settings_msg: String,
    new_whitelist_path: String,
    really_quit: Arc<AtomicBool>,
    notified_minimized_once: bool,
    tab: ActiveTab,
    search: String,
    only_external: bool,
    only_suspicious: bool,
    event_filter: EventFilter,
    only_sensitive_events: bool,
    only_sensitive_history: bool,
    traffic_sort_col: TrafficSortCol,
    traffic_sort_desc: bool,
    process_sort_col: ProcessSortCol,
    process_sort_desc: bool,
    event_sort_col: EventSortCol,
    event_sort_desc: bool,
    history_sort_col: HistorySortCol,
    history_sort_desc: bool,
    details_tab: DetailsTab,
    selected: Option<SelectedItem>,
    sha256_cache: Arc<Mutex<HashMap<String, Result<String, String>>>>,
    hashing_in_flight: Arc<Mutex<HashSet<String>>>,
    auto_enqueued_paths: HashSet<String>,
    dismissed_alert_sig: Option<(usize, usize)>,
    status_hint: String,
    history_msg: String,
}

impl NetWatchApp {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        cc: &eframe::CreationContext<'_>,
        snapshot: Arc<Mutex<MonitorSnapshot>>,
        paused: Arc<AtomicBool>,
        clear_history: Arc<AtomicBool>,
        really_quit: Arc<AtomicBool>,
        tray: Arc<TrayController>,
        notify_enabled: Arc<AtomicBool>,
        sound_enabled: Arc<AtomicBool>,
        whitelist: Arc<Mutex<WhitelistConfig>>,
        vt: Arc<VtClient>,
        vt_config: VtConfig,
    ) -> Self {
        theme::apply_modern_theme(&cc.egui_ctx);
        Self {
            snapshot,
            paused,
            clear_history,
            tray,
            notify_enabled,
            sound_enabled,
            whitelist,
            vt,
            vt_config,
            show_vt_settings: false,
            vt_settings_msg: String::new(),
            new_whitelist_path: String::new(),
            really_quit,
            notified_minimized_once: false,
            tab: ActiveTab::Traffic,
            search: String::new(),
            only_external: true,
            only_suspicious: false,
            event_filter: EventFilter::All,
            only_sensitive_events: false,
            only_sensitive_history: false,
            traffic_sort_col: TrafficSortCol::Risk,
            traffic_sort_desc: true,
            process_sort_col: ProcessSortCol::Risk,
            process_sort_desc: true,
            event_sort_col: EventSortCol::Time,
            event_sort_desc: true,
            history_sort_col: HistorySortCol::Time,
            history_sort_desc: true,
            details_tab: DetailsTab::AllEvents,
            selected: None,
            sha256_cache: Arc::new(Mutex::new(HashMap::new())),
            hashing_in_flight: Arc::new(Mutex::new(HashSet::new())),
            auto_enqueued_paths: HashSet::new(),
            dismissed_alert_sig: None,
            status_hint: String::new(),
            history_msg: String::new(),
        }
    }

    fn queue_hash_and_vt(
        &self,
        ctx: &egui::Context,
        exe_path: &str,
        trigger_vt: bool,
        priority: bool,
    ) {
        if exe_path.is_empty() {
            return;
        }
        if let Some(Ok(sha)) = self
            .sha256_cache
            .lock()
            .ok()
            .and_then(|m| m.get(exe_path).cloned())
        {
            if trigger_vt {
                self.vt.request_file(sha, priority);
            }
            return;
        }

        if let Ok(mut inflight) = self.hashing_in_flight.lock() {
            if !inflight.insert(exe_path.to_string()) {
                return;
            }
        }

        let path = exe_path.to_string();
        let sha_cache = Arc::clone(&self.sha256_cache);
        let inflight = Arc::clone(&self.hashing_in_flight);
        let vt = Arc::clone(&self.vt);
        let ctx_clone = ctx.clone();

        std::thread::spawn(move || {
            let res = compute_sha256(&path);
            if let Ok(sha) = &res {
                if trigger_vt {
                    vt.request_file(sha.clone(), priority);
                }
            }
            if let Ok(mut map) = sha_cache.lock() {
                map.insert(path.clone(), res);
            }
            if let Ok(mut set) = inflight.lock() {
                set.remove(&path);
            }
            ctx_clone.request_repaint();
        });
    }

    fn enqueue_auto_vt(&mut self, ctx: &egui::Context, snap: &MonitorSnapshot) {
        if !self.vt_config.auto_check_suspicious || !self.vt.has_api_key() {
            return;
        }
        for proc_item in &snap.processes {
            if proc_item.risk_score >= 25
                && !proc_item.exe_path.is_empty()
                && !self.auto_enqueued_paths.contains(&proc_item.exe_path)
            {
                self.auto_enqueued_paths.insert(proc_item.exe_path.clone());
                self.queue_hash_and_vt(ctx, &proc_item.exe_path, true, false);
            }
        }
    }

    fn vt_malicious_for_path(
        &self,
        sha_snapshot: &HashMap<String, Result<String, String>>,
        exe_path: &str,
    ) -> u32 {
        sha_snapshot
            .get(exe_path)
            .and_then(|r| r.as_ref().ok())
            .and_then(|sha| self.vt.get_file_state(sha))
            .and_then(|st| match st {
                VtLookupState::Found(v) => Some(v.malicious),
                _ => None,
            })
            .unwrap_or(0)
    }

    fn is_critical_process(
        &self,
        sha_snapshot: &HashMap<String, Result<String, String>>,
        p: &ProcessSummary,
    ) -> bool {
        p.risk_score >= 50 || self.vt_malicious_for_path(sha_snapshot, &p.exe_path) > 0
    }

    fn select_process(&mut self, p: &ProcessSummary, remote_ip: Option<String>) {
        self.selected = Some(SelectedItem {
            pid: p.pid,
            ppid: p.ppid,
            name: p.name.clone(),
            exe_path: p.exe_path.clone(),
            signature: p.signature,
            risk_score: p.risk_score,
            risk_reasons: p.risk_reasons.clone(),
            recent_domains: p.recent_domains.clone(),
            recent_files: p.recent_files.clone(),
            launched_children: p.launched_children.clone(),
            recent_events: p.recent_events.clone(),
            remote_ip,
        });
        self.status_hint.clear();
    }

    fn trust_process(&self, name: &str, exe_path: &str) {
        let entry = if !exe_path.trim().is_empty() {
            exe_path.to_string()
        } else {
            name.to_string()
        };
        if let Ok(mut wl) = self.whitelist.lock() {
            if wl.add_trusted_process(entry) {
                let _ = save_whitelist(&wl);
            }
        }
    }

    fn ignore_path(&self, path: &str) {
        if let Ok(mut wl) = self.whitelist.lock() {
            if wl.add_trusted_path(path.to_string()) {
                let _ = save_whitelist(&wl);
            }
        }
    }
}

impl eframe::App for NetWatchApp {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Some(action) = self.tray.try_recv_action() {
            match action {
                TrayAction::ShowWindow => {
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::ShowAlerts => {
                    self.tab = ActiveTab::Alerts;
                    ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                    ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
                }
                TrayAction::Quit => {
                    self.really_quit.store(true, Ordering::SeqCst);
                    self.tray.shutdown();
                    crate::etw::stop_etw_session();
                    ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                }
            }
        }

        if ctx.input(|i| i.viewport().close_requested()) {
            if self.vt_config.minimize_to_tray && !self.really_quit.load(Ordering::SeqCst) {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
                ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                if !self.notified_minimized_once {
                    self.notified_minimized_once = true;
                    self.tray.notify_info(
                        "NetWatch свёрнут в трей",
                        "Мониторинг продолжается в фоне. Кликните по иконке щита, чтобы открыть.",
                    );
                }
                return;
            } else {
                self.tray.shutdown();
                crate::etw::stop_etw_session();
            }
        }

        let snap = self
            .snapshot
            .lock()
            .map(|s| s.clone())
            .unwrap_or_default();

        self.enqueue_auto_vt(ctx, &snap);

        let sha_snapshot = self
            .sha256_cache
            .lock()
            .map(|m| m.clone())
            .unwrap_or_default();

        let wl_snap = self
            .whitelist
            .lock()
            .map(|w| w.clone())
            .unwrap_or_default();

        let threat_procs: Vec<&ProcessSummary> = snap
            .processes
            .iter()
            .filter(|p| {
                !wl_snap.is_process_trusted(&p.name, &p.exe_path)
                    && self.is_critical_process(&sha_snapshot, p)
            })
            .collect();
        let sensitive_events_count = snap
            .events
            .iter()
            .filter(|e| {
                e.is_sensitive
                    && !wl_snap.is_path_trusted(&e.target)
                    && !wl_snap.is_process_trusted(&e.process_name, "")
            })
            .count();
        let total_alerts = threat_procs.len() + sensitive_events_count;
        let current_sig = (threat_procs.len(), sensitive_events_count);

        // Reset dismissal automatically if new threats or sensitive events arrive.
        if let Some(prev_sig) = self.dismissed_alert_sig {
            if current_sig.0 > prev_sig.0 || current_sig.1 > prev_sig.1 {
                self.dismissed_alert_sig = None;
            }
        }

        let ext_conns_count = snap.connections.iter().filter(|c| c.is_external).count();
        let ext_procs_count = snap
            .connections
            .iter()
            .filter(|c| c.is_external)
            .map(|c| c.pid)
            .collect::<HashSet<_>>()
            .len();
        let suspicious_launches = snap
            .launch_history
            .iter()
            .filter(|h| h.is_sensitive)
            .count();

        egui::TopBottomPanel::top("top_controls")
            .frame(
                egui::Frame::none()
                    .fill(theme::BG_BASE)
                    .inner_margin(Margin::symmetric(14.0, 10.0)),
            )
            .show(ctx, |ui| {
                // Row 1: Brand + Status Pills + Controls
                ui.horizontal(|ui| {
                    ui.label(RichText::new("NetWatch").color(TEXT_PRIMARY).size(19.0).strong());
                    ui.label(
                        RichText::new("Монитор безопасности и трафика")
                            .color(TEXT_MUTED)
                            .small(),
                    );
                    ui.add_space(6.0);

                    match &snap.etw_status {
                        EtwStatus::Active => {
                            pill_badge(ui, "● ETW: Активен", SUCCESS, SUCCESS_BG, SUCCESS_BORDER);
                        }
                        EtwStatus::NeedsAdmin => {
                            pill_badge(
                                ui,
                                "● ETW: Нужен админ",
                                WARNING,
                                WARNING_BG,
                                WARNING_BORDER,
                            );
                        }
                        EtwStatus::Error(err) => {
                            pill_badge(ui, "● ETW: Ошибка", DANGER, DANGER_BG, DANGER_BORDER);
                            ui.label(RichText::new(err).color(DANGER).small());
                        }
                    }

                    if self.vt.has_api_key() {
                        pill_badge(ui, "● VT API: Готов", SUCCESS, SUCCESS_BG, SUCCESS_BORDER);
                    } else {
                        pill_badge(
                            ui,
                            "● VT API: Нет ключа",
                            TEXT_SECONDARY,
                            NEUTRAL_BG,
                            NEUTRAL_BORDER,
                        );
                    }

                    if ui.button("Настройки / VT").clicked() {
                        self.show_vt_settings = !self.show_vt_settings;
                        self.vt_settings_msg.clear();
                    }

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new(format!("Обновлено: {}", snap.last_updated))
                                .color(TEXT_MUTED)
                                .small(),
                        );
                        if ui.button("В трей").clicked() {
                            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
                            if !self.notified_minimized_once {
                                self.notified_minimized_once = true;
                                self.tray.notify_info(
                                    "NetWatch свёрнут в трей",
                                    "Мониторинг продолжается в фоне. Кликните по иконке щита, чтобы открыть.",
                                );
                            }
                        }
                        let is_paused = self.paused.load(Ordering::Relaxed);
                        let btn_text = if is_paused {
                            "Возобновить"
                        } else {
                            "Пауза"
                        };
                        if ui.button(btn_text).clicked() {
                            self.paused.store(!is_paused, Ordering::Relaxed);
                        }
                    });
                });

                ui.add_space(8.0);

                // Row 2: 4-card KPI Strip
                ui.columns(4, |cols| {
                    let (t_accent, t_val, t_sub, t_alert) = if !threat_procs.is_empty() {
                        (
                            DANGER,
                            format!("{}", threat_procs.len()),
                            "высокий риск или детекты VT".to_string(),
                            true,
                        )
                    } else {
                        (
                            SUCCESS,
                            "0 (Чисто)".to_string(),
                            "критичных процессов не найдено".to_string(),
                            false,
                        )
                    };
                    if kpi_card(
                        &mut cols[0],
                        "kpi_threats",
                        "УГРОЗЫ И НАРУШЕНИЯ",
                        &t_val,
                        &t_sub,
                        t_accent,
                        t_alert,
                    )
                    .clicked()
                    {
                        self.tab = ActiveTab::Alerts;
                    }

                    let (s_accent, s_sub, s_alert) = if sensitive_events_count > 0 {
                        (
                            WARNING,
                            "доступ к секретам / LOLBins / скриптам",
                            true,
                        )
                    } else {
                        (INFO, "подозрительных обращений нет", false)
                    };
                    if kpi_card(
                        &mut cols[1],
                        "kpi_sensitive",
                        "ВАЖНЫЕ СОБЫТИЯ",
                        &sensitive_events_count.to_string(),
                        s_sub,
                        s_accent,
                        s_alert,
                    )
                    .clicked()
                    {
                        self.tab = ActiveTab::Events;
                        self.only_sensitive_events = true;
                        self.event_filter = EventFilter::All;
                    }

                    let ext_sub = format!("уникальных процессов: {ext_procs_count}");
                    if kpi_card(
                        &mut cols[2],
                        "kpi_net",
                        "ВНЕШНИЙ ТРАФИК",
                        &ext_conns_count.to_string(),
                        &ext_sub,
                        ACCENT_LIGHT,
                        false,
                    )
                    .clicked()
                    {
                        self.tab = ActiveTab::Traffic;
                        self.only_external = true;
                    }

                    let hist_sub = if suspicious_launches > 0 {
                        format!("подозрительных запусков: {suspicious_launches}")
                    } else {
                        "сохраняется на диск".to_string()
                    };
                    if kpi_card(
                        &mut cols[3],
                        "kpi_hist",
                        "ИСТОРИЯ ЗАПУСКОВ",
                        &snap.launch_history.len().to_string(),
                        &hist_sub,
                        if suspicious_launches > 0 {
                            WARNING
                        } else {
                            TEXT_PRIMARY
                        },
                        false,
                    )
                    .clicked()
                    {
                        self.tab = ActiveTab::LaunchHistory;
                    }
                });

                // Prominent Critical Alert Banner
                let show_banner = (total_alerts > 0)
                    && self.dismissed_alert_sig != Some(current_sig)
                    && self.tab != ActiveTab::Alerts;
                if show_banner {
                    ui.add_space(8.0);
                    let (b_fill, b_stroke, b_title_color) = if !threat_procs.is_empty() {
                        (DANGER_BG, DANGER_BORDER, DANGER)
                    } else {
                        (WARNING_BG, WARNING_BORDER, WARNING)
                    };

                    egui::Frame::none()
                        .fill(b_fill)
                        .stroke(Stroke::new(1.2_f32, b_stroke))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::symmetric(12.0, 8.0))
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                let headline = if !threat_procs.is_empty() {
                                    "ВОЗМОЖНАЯ УГРОЗА:"
                                } else {
                                    "ВНИМАНИЕ:"
                                };
                                ui.label(RichText::new(headline).color(b_title_color).strong());

                                let names: Vec<String> = threat_procs
                                    .iter()
                                    .take(3)
                                    .map(|p| format!("{} (PID {})", p.name, p.pid))
                                    .collect();
                                let summary = if !names.is_empty() && sensitive_events_count > 0 {
                                    format!(
                                        "опасные процессы: {}; важных событий: {}",
                                        names.join(", "),
                                        sensitive_events_count
                                    )
                                } else if !names.is_empty() {
                                    format!("обнаружены опасные процессы: {}", names.join(", "))
                                } else {
                                    format!(
                                        "зафиксированы обращения к важным файлам или подозрительные запуски ({})",
                                        sensitive_events_count
                                    )
                                };
                                ui.label(RichText::new(summary).color(TEXT_PRIMARY));

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.small_button("Скрыть").clicked() {
                                            self.dismissed_alert_sig = Some(current_sig);
                                        }
                                        if ui.button("Перейти к тревогам →").clicked() {
                                            self.tab = ActiveTab::Alerts;
                                        }
                                    },
                                );
                            });
                        });
                }

                ui.add_space(8.0);

                // Row 3: Navigation Tabs + Search + Contextual Filters
                ui.horizontal(|ui| {
                    if tab_button(
                        ui,
                        self.tab == ActiveTab::Alerts,
                        "Тревоги",
                        Some(total_alerts),
                        !threat_procs.is_empty(),
                    ) {
                        self.tab = ActiveTab::Alerts;
                    }
                    if tab_button(ui, self.tab == ActiveTab::Traffic, "Трафик (TCP/UDP)", None, false)
                    {
                        self.tab = ActiveTab::Traffic;
                    }
                    if tab_button(
                        ui,
                        self.tab == ActiveTab::Processes,
                        "Процессы и риски",
                        None,
                        false,
                    ) {
                        self.tab = ActiveTab::Processes;
                    }
                    if tab_button(ui, self.tab == ActiveTab::Events, "События", None, false) {
                        self.tab = ActiveTab::Events;
                    }
                    if tab_button(
                        ui,
                        self.tab == ActiveTab::LaunchHistory,
                        "История запусков",
                        None,
                        false,
                    ) {
                        self.tab = ActiveTab::LaunchHistory;
                    }

                    ui.separator();
                    ui.label(RichText::new("Поиск:").color(TEXT_SECONDARY));
                    ui.add(
                        egui::TextEdit::singleline(&mut self.search)
                            .hint_text("процесс, IP, домен, файл, путь...")
                            .desired_width(210.0),
                    );
                    if !self.search.is_empty() && ui.button("X").clicked() {
                        self.search.clear();
                    }

                    if self.tab == ActiveTab::Traffic {
                        ui.checkbox(&mut self.only_external, "Только внешние");
                    }
                    if self.tab == ActiveTab::Traffic || self.tab == ActiveTab::Processes {
                        ui.checkbox(&mut self.only_suspicious, "Подозрительные (≥25)");
                    }
                });
            });

        if self.show_vt_settings {
            self.render_vt_settings_window(ctx);
        }

        if self.selected.is_some() {
            egui::TopBottomPanel::bottom("details_panel")
                .resizable(true)
                .default_height(250.0)
                .min_height(180.0)
                .max_height(460.0)
                .frame(
                    egui::Frame::none()
                        .fill(BG_SURFACE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .inner_margin(Margin::symmetric(14.0, 10.0)),
                )
                .show(ctx, |ui| {
                    self.render_details_panel(ui, ctx, &snap, &sha_snapshot);
                });
        }

        egui::CentralPanel::default()
            .frame(
                egui::Frame::none()
                    .fill(theme::BG_BASE)
                    .inner_margin(Margin::symmetric(14.0, 6.0)),
            )
            .show(ctx, |ui| {
                let query = self.search.trim().to_lowercase();
                match self.tab {
                    ActiveTab::Alerts => {
                        self.render_alerts_tab(ui, ctx, &snap, &sha_snapshot, &wl_snap, &query)
                    }
                    ActiveTab::Traffic => self.render_traffic_tab(ui, &snap, &query),
                    ActiveTab::Processes => {
                        self.render_processes_tab(ui, &snap, &sha_snapshot, &query)
                    }
                    ActiveTab::Events => self.render_events_tab(ui, &snap, &query),
                    ActiveTab::LaunchHistory => self.render_history_tab(ui, &snap, &query),
                }
            });
    }
}

impl NetWatchApp {
    fn render_vt_settings_window(&mut self, ctx: &egui::Context) {
        let mut open = self.show_vt_settings;
        egui::Window::new("Настройки NetWatch и VirusTotal")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(470.0)
            .show(ctx, |ui| {
                ui.label(RichText::new("Режим трея и оповещения").strong());
                ui.checkbox(
                    &mut self.vt_config.minimize_to_tray,
                    "Сворачивать в трей при закрытии окна",
                );
                if ui
                    .checkbox(
                        &mut self.vt_config.notifications_enabled,
                        "Уведомления в трее о подозрительной активности",
                    )
                    .changed()
                {
                    self.notify_enabled
                        .store(self.vt_config.notifications_enabled, Ordering::Relaxed);
                }
                if ui
                    .checkbox(
                        &mut self.vt_config.sound_alerts_enabled,
                        "Звуковой сигнал при тревоге",
                    )
                    .changed()
                {
                    self.sound_enabled
                        .store(self.vt_config.sound_alerts_enabled, Ordering::Relaxed);
                }

                ui.horizontal(|ui| {
                    if ui.button("Проверить уведомление и звук").clicked() {
                        self.tray.notify(
                            "NetWatch: проверка оповещения",
                            "Так выглядят уведомления и звуковой сигнал при обнаружении угрозы.",
                            false,
                            self.vt_config.sound_alerts_enabled,
                        );
                    }
                    if ui.button("Выход из программы").clicked() {
                        self.really_quit.store(true, Ordering::SeqCst);
                        self.tray.shutdown();
                        crate::etw::stop_etw_session();
                        ctx.send_viewport_cmd(egui::ViewportCommand::Close);
                    }
                });

                ui.separator();
                ui.label(RichText::new("VirusTotal API v3").strong());
                ui.label("Бесплатный ключ можно получить в профиле на virustotal.com (раздел API Key).");
                ui.label(
                    RichText::new("Файлы не загружаются на сервер — проверяется только SHA-256 и IP.")
                        .color(TEXT_MUTED)
                        .small(),
                );
                ui.add_space(6.0);

                ui.horizontal(|ui| {
                    ui.label("API-ключ:");
                    ui.add(
                        egui::TextEdit::singleline(&mut self.vt_config.api_key)
                            .password(true)
                            .desired_width(340.0),
                    );
                });

                ui.checkbox(
                    &mut self.vt_config.auto_check_suspicious,
                    "Авто-проверка подозрительных процессов (риск ≥25, не чаще 1 зап / 16 с)",
                );

                ui.add_space(6.0);
                ui.label(
                    RichText::new(format!(
                        "Записей в локальном кэше VT: {}",
                        self.vt.cached_count()
                    ))
                    .color(TEXT_MUTED)
                    .small(),
                );

                ui.add_space(8.0);
                ui.horizontal(|ui| {
                    if ui.button("Сохранить").clicked() {
                        self.vt.set_api_key(self.vt_config.api_key.clone());
                        self.notify_enabled
                            .store(self.vt_config.notifications_enabled, Ordering::Relaxed);
                        self.sound_enabled
                            .store(self.vt_config.sound_alerts_enabled, Ordering::Relaxed);
                        match save_config(&self.vt_config) {
                            Ok(()) => {
                                self.vt_settings_msg = "Настройки сохранены.".to_string();
                            }
                            Err(e) => {
                                self.vt_settings_msg = e;
                            }
                        }
                    }

                    if ui.button("Открыть VirusTotal").clicked() {
                        let _ = Command::new("explorer.exe")
                            .arg("https://www.virustotal.com/gui/my-apikey")
                            .spawn();
                    }

                    if ui.button("Очистить кэш").clicked() {
                        self.vt.clear_cache();
                        self.auto_enqueued_paths.clear();
                        self.vt_settings_msg = "Кэш VirusTotal очищен.".to_string();
                    }
                });

                if !self.vt_settings_msg.is_empty() {
                    ui.add_space(4.0);
                    ui.label(RichText::new(&self.vt_settings_msg).color(SUCCESS));
                }

                ui.separator();
                ui.label(RichText::new("Белый список (исключения от ложных тревог)").strong());
                ui.horizontal(|ui| {
                    ui.add(
                        egui::TextEdit::singleline(&mut self.new_whitelist_path)
                            .hint_text(r"Путь или папка, напр. C:\Tools\my-scripts\")
                            .desired_width(330.0),
                    );
                    if ui.button("Добавить путь").clicked() && !self.new_whitelist_path.trim().is_empty() {
                        self.ignore_path(&self.new_whitelist_path);
                        self.new_whitelist_path.clear();
                        self.vt_settings_msg = "Путь добавлен в белый список.".to_string();
                    }
                });

                let mut wl_copy = self
                    .whitelist
                    .lock()
                    .map(|w| w.clone())
                    .unwrap_or_default();
                let mut wl_changed = false;

                if wl_copy.trusted_processes.is_empty() && wl_copy.trusted_paths.is_empty() {
                    ui.label(
                        RichText::new("Список пуст. Нажмите «Доверять» или «Игнор. папку» во вкладке «Тревоги».")
                            .color(TEXT_MUTED)
                            .small(),
                    );
                } else {
                    egui::ScrollArea::vertical()
                        .id_salt("whitelist_mgr_scroll")
                        .max_height(130.0)
                        .show(ui, |ui| {
                            let mut remove_proc: Option<usize> = None;
                            for (idx, proc_entry) in wl_copy.trusted_processes.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    if ui.small_button("X").clicked() {
                                        remove_proc = Some(idx);
                                    }
                                    ui.label(
                                        RichText::new(format!("[Процесс] {proc_entry}"))
                                            .color(TEXT_SECONDARY)
                                            .small(),
                                    );
                                });
                            }
                            if let Some(i) = remove_proc {
                                wl_copy.remove_trusted_process(i);
                                wl_changed = true;
                            }

                            let mut remove_path: Option<usize> = None;
                            for (idx, path_entry) in wl_copy.trusted_paths.iter().enumerate() {
                                ui.horizontal(|ui| {
                                    if ui.small_button("X").clicked() {
                                        remove_path = Some(idx);
                                    }
                                    ui.label(
                                        RichText::new(format!("[Путь] {path_entry}"))
                                            .color(TEXT_SECONDARY)
                                            .small(),
                                    );
                                });
                            }
                            if let Some(i) = remove_path {
                                wl_copy.remove_trusted_path(i);
                                wl_changed = true;
                            }
                        });
                }

                if wl_changed {
                    let _ = save_whitelist(&wl_copy);
                    if let Ok(mut guard) = self.whitelist.lock() {
                        *guard = wl_copy;
                    }
                }
            });
        self.show_vt_settings = open;
    }

    fn render_alerts_tab(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        snap: &MonitorSnapshot,
        sha_snapshot: &HashMap<String, Result<String, String>>,
        wl_snap: &WhitelistConfig,
        query: &str,
    ) {
        let high_risk_procs: Vec<&ProcessSummary> = snap
            .processes
            .iter()
            .filter(|p| {
                if wl_snap.is_process_trusted(&p.name, &p.exe_path) {
                    return false;
                }
                let crit = self.is_critical_process(sha_snapshot, p);
                if !crit {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                p.name.to_lowercase().contains(query)
                    || p.exe_path.to_lowercase().contains(query)
                    || p.pid.to_string().contains(query)
            })
            .collect();

        let sensitive_events: Vec<&EventLogEntry> = snap
            .events
            .iter()
            .filter(|ev| {
                if !ev.is_sensitive {
                    return false;
                }
                if wl_snap.is_path_trusted(&ev.target)
                    || wl_snap.is_process_trusted(&ev.process_name, "")
                {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                ev.process_name.to_lowercase().contains(query)
                    || ev.target.to_lowercase().contains(query)
                    || ev.details.to_lowercase().contains(query)
                    || ev.pid.to_string().contains(query)
            })
            .collect();

        if high_risk_procs.is_empty() && sensitive_events.is_empty() {
            egui::Frame::none()
                .fill(SUCCESS_BG)
                .stroke(Stroke::new(1.0_f32, SUCCESS_BORDER))
                .rounding(Rounding::same(10.0))
                .inner_margin(Margin::symmetric(16.0, 14.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("Критичных угроз и нарушений не обнаружено")
                            .color(SUCCESS)
                            .size(16.0)
                            .strong(),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new("Процессы с высоким риском (≥50), детекты VirusTotal и подозрительные обращения к важным файлам отсутствуют.")
                            .color(TEXT_SECONDARY),
                    );
                });
            return;
        }

        egui::ScrollArea::vertical()
            .id_salt("alerts_tab_scroll")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                if !high_risk_procs.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "Опасные и высокорисковые процессы ({})",
                            high_risk_procs.len()
                        ))
                        .color(DANGER)
                        .size(15.0)
                        .strong(),
                    );
                    ui.add_space(6.0);

                    for p in &high_risk_procs {
                        let vt_mal = self.vt_malicious_for_path(sha_snapshot, &p.exe_path);
                        let (fill, border) = if vt_mal > 0 || p.risk_score >= 65 {
                            (DANGER_BG, DANGER_BORDER)
                        } else {
                            (WARNING_BG, WARNING_BORDER)
                        };

                        let vt_state = sha_snapshot
                            .get(&p.exe_path)
                            .and_then(|r| r.as_ref().ok())
                            .and_then(|sha| self.vt.get_file_state(sha));

                        egui::Frame::none()
                            .fill(fill)
                            .stroke(Stroke::new(1.2_f32, border))
                            .rounding(Rounding::same(8.0))
                            .inner_margin(Margin::symmetric(12.0, 10.0))
                            .show(ui, |ui| {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("{} (PID {})", p.name, p.pid))
                                            .color(TEXT_PRIMARY)
                                            .size(15.0)
                                            .strong(),
                                    );
                                    render_risk_pill(ui, p.risk_score);
                                    render_signature_pill(ui, p.signature);
                                    render_vt_pill(ui, vt_state.as_ref());

                                    ui.with_layout(
                                        egui::Layout::right_to_left(egui::Align::Center),
                                        |ui| {
                                            if ui.button("Доверять").clicked() {
                                                self.trust_process(&p.name, &p.exe_path);
                                            }
                                            if !p.exe_path.is_empty()
                                                && ui.button("Открыть папку").clicked()
                                            {
                                                let arg = format!("/select,{}", p.exe_path);
                                                let _ = Command::new("explorer.exe").arg(arg).spawn();
                                            }
                                            if !p.exe_path.is_empty()
                                                && ui.button("Проверить в VT").clicked()
                                            {
                                                if !self.vt.has_api_key() {
                                                    self.show_vt_settings = true;
                                                    self.vt_settings_msg =
                                                        "Укажите API-ключ VirusTotal для проверки."
                                                            .to_string();
                                                } else {
                                                    self.queue_hash_and_vt(ctx, &p.exe_path, true, true);
                                                }
                                            }
                                            if ui.button("Подробнее").clicked() {
                                                self.select_process(p, None);
                                            }
                                        },
                                    );
                                });

                                if !p.exe_path.is_empty() {
                                    ui.label(RichText::new(&p.exe_path).color(TEXT_SECONDARY).small());
                                }
                                if !p.risk_reasons.is_empty() {
                                    ui.label(
                                        RichText::new(format!(
                                            "Причины: {}",
                                            p.risk_reasons.join(" • ")
                                        ))
                                        .color(DANGER),
                                    );
                                }
                                if p.external_conns > 0 || !p.recent_domains.is_empty() {
                                    let doms = if p.recent_domains.is_empty() {
                                        "—".to_string()
                                    } else {
                                        p.recent_domains.join(", ")
                                    };
                                    ui.label(
                                        RichText::new(format!(
                                            "Внешних соединений: {} | Домены: {}",
                                            p.external_conns, doms
                                        ))
                                        .color(TEXT_SECONDARY)
                                        .small(),
                                    );
                                }
                            });
                        ui.add_space(6.0);
                    }
                    ui.add_space(8.0);
                }

                if !sensitive_events.is_empty() {
                    ui.label(
                        RichText::new(format!(
                            "Важные события безопасности ({})",
                            sensitive_events.len()
                        ))
                        .color(WARNING)
                        .size(15.0)
                        .strong(),
                    );
                    ui.label(
                        RichText::new("Обращения к паролям/куки браузеров, Telegram tdata, KeePass, .ssh, автозагрузке, создание скриптов/EXE и запуски LOLBins.")
                            .color(TEXT_MUTED)
                            .small(),
                    );
                    ui.add_space(6.0);

                    egui::Frame::none()
                        .fill(BG_SURFACE)
                        .stroke(Stroke::new(1.0_f32, BORDER))
                        .rounding(Rounding::same(8.0))
                        .inner_margin(Margin::same(10.0))
                        .show(ui, |ui| {
                            egui::Grid::new("alerts_sensitive_events_grid")
                                .striped(true)
                                .spacing([12.0, 6.0])
                                .num_columns(5)
                                .show(ui, |ui| {
                                    for ev in sensitive_events.iter().take(120) {
                                        ui.label(RichText::new(&ev.timestamp).color(TEXT_MUTED));
                                        render_event_kind_pill(ui, ev.kind, true);
                                        ui.label(
                                            RichText::new(format!(
                                                "{} ({})",
                                                ev.process_name, ev.pid
                                            ))
                                            .color(TEXT_PRIMARY)
                                            .strong(),
                                        );
                                        ui.label(
                                            RichText::new(format!("{} — {}", ev.target, ev.details))
                                                .color(WARNING),
                                        );
                                        let btn_lbl = if ev.kind == EventKind::FileAccess {
                                            "Игнор. папку"
                                        } else {
                                            "Доверять"
                                        };
                                        if ui.small_button(btn_lbl).clicked() {
                                            let rule = if ev.kind == EventKind::FileAccess {
                                                folder_prefix_for_path(&ev.target)
                                            } else {
                                                ev.target.clone()
                                            };
                                            self.ignore_path(&rule);
                                        }
                                        ui.end_row();
                                    }
                                });
                        });
                }
            });
    }

    fn render_traffic_tab(&mut self, ui: &mut egui::Ui, snap: &MonitorSnapshot, query: &str) {
        let mut filtered: Vec<_> = snap
            .connections
            .iter()
            .filter(|c| {
                if self.only_external && !c.is_external {
                    return false;
                }
                if self.only_suspicious && c.risk_score < 25 {
                    return false;
                }
                if !query.is_empty() {
                    let remote = format!("{}:{}", c.remote_ip, c.remote_port);
                    let local = format!("{}:{}", c.local_ip, c.local_port);
                    let pid_str = c.pid.to_string();
                    let matches = c.process_name.to_lowercase().contains(query)
                        || c.exe_path.to_lowercase().contains(query)
                        || remote.to_lowercase().contains(query)
                        || local.to_lowercase().contains(query)
                        || pid_str.contains(query);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .collect();

        let sort_col = self.traffic_sort_col;
        let sort_desc = self.traffic_sort_desc;
        filtered.sort_by(|a, b| {
            let ord = match sort_col {
                TrafficSortCol::Risk => a.risk_score.cmp(&b.risk_score),
                TrafficSortCol::Process => a
                    .process_name
                    .to_lowercase()
                    .cmp(&b.process_name.to_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid)),
                TrafficSortCol::Proto => a.proto.as_str().cmp(b.proto.as_str()),
                TrafficSortCol::Local => (a.local_ip, a.local_port).cmp(&(b.local_ip, b.local_port)),
                TrafficSortCol::Remote => {
                    (a.remote_ip, a.remote_port).cmp(&(b.remote_ip, b.remote_port))
                }
                TrafficSortCol::State => a.state.cmp(b.state),
                TrafficSortCol::Signature => a.signature.cmp(&b.signature),
                TrafficSortCol::Path => a.exe_path.to_lowercase().cmp(&b.exe_path.to_lowercase()),
            };
            if sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });

        ui.label(
            RichText::new(format!(
                "Показано соединений: {} (всего: {})",
                filtered.len(),
                snap.connections.len()
            ))
            .color(TEXT_MUTED)
            .small(),
        );
        ui.add_space(4.0);

        let selected_pid = self.selected.as_ref().map(|s| s.pid);
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(78.0).at_least(58.0)) // Risk
            .column(Column::initial(180.0).at_least(110.0)) // Process + PID
            .column(Column::initial(62.0).at_least(48.0)) // Proto
            .column(Column::initial(155.0).at_least(100.0)) // Local
            .column(Column::initial(165.0).at_least(110.0)) // Remote
            .column(Column::initial(95.0).at_least(70.0)) // State
            .column(Column::initial(112.0).at_least(85.0)) // Signature
            .column(Column::remainder().at_least(140.0)) // Path
            .header(26.0, |mut header| {
                let cols = [
                    ("Риск", TrafficSortCol::Risk, true),
                    ("Процесс (PID)", TrafficSortCol::Process, false),
                    ("Прото", TrafficSortCol::Proto, false),
                    ("Локальный адрес", TrafficSortCol::Local, false),
                    ("Удалённый адрес", TrafficSortCol::Remote, false),
                    ("Статус", TrafficSortCol::State, false),
                    ("Подпись", TrafficSortCol::Signature, false),
                    ("Путь", TrafficSortCol::Path, false),
                ];
                for (title, col, def_desc) in cols {
                    header.col(|ui| {
                        sortable_col_header(
                            ui,
                            title,
                            col,
                            &mut self.traffic_sort_col,
                            &mut self.traffic_sort_desc,
                            def_desc,
                        );
                    });
                }
            })
            .body(|body| {
                body.rows(25.0, filtered.len(), |mut row| {
                    let conn = filtered[row.index()];
                    row.set_selected(selected_pid == Some(conn.pid));

                    row.col(|ui| {
                        render_risk_pill(ui, conn.risk_score);
                    });
                    row.col(|ui| {
                        let label = format!("{} ({})", conn.process_name, conn.pid);
                        let txt = if conn.risk_score >= 50 {
                            RichText::new(label).color(DANGER).strong()
                        } else if conn.risk_score >= 25 {
                            RichText::new(label).color(WARNING).strong()
                        } else {
                            RichText::new(label).color(TEXT_PRIMARY)
                        };
                        ui.label(txt);
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(conn.proto.as_str()).color(TEXT_SECONDARY));
                    });
                    row.col(|ui| {
                        ui.label(format!("{}:{}", conn.local_ip, conn.local_port));
                    });
                    row.col(|ui| {
                        let remote_str = if conn.remote_port == 0 {
                            "—".to_string()
                        } else {
                            format!("{}:{}", conn.remote_ip, conn.remote_port)
                        };
                        ui.label(remote_str);
                    });
                    row.col(|ui| {
                        ui.label(RichText::new(conn.state).color(TEXT_SECONDARY));
                    });
                    row.col(|ui| {
                        render_signature_pill(ui, conn.signature);
                    });
                    row.col(|ui| {
                        let path_text = if conn.exe_path.is_empty() {
                            "—"
                        } else {
                            &conn.exe_path
                        };
                        ui.label(RichText::new(path_text).color(TEXT_SECONDARY));
                    });

                    if row.response().clicked() {
                        let proc_meta = snap.processes.iter().find(|p| p.pid == conn.pid);
                        let remote_ip = if conn.is_external && conn.remote_port != 0 {
                            Some(conn.remote_ip.to_string())
                        } else {
                            None
                        };
                        if let Some(p) = proc_meta {
                            self.select_process(p, remote_ip);
                        } else {
                            self.selected = Some(SelectedItem {
                                pid: conn.pid,
                                ppid: 0,
                                name: conn.process_name.clone(),
                                exe_path: conn.exe_path.clone(),
                                signature: conn.signature,
                                risk_score: conn.risk_score,
                                risk_reasons: conn.risk_reasons.clone(),
                                recent_domains: Vec::new(),
                                recent_files: Vec::new(),
                                launched_children: Vec::new(),
                                recent_events: Vec::new(),
                                remote_ip,
                            });
                            self.status_hint.clear();
                        }
                    }
                });
            });
    }

    fn render_processes_tab(
        &mut self,
        ui: &mut egui::Ui,
        snap: &MonitorSnapshot,
        sha_snapshot: &HashMap<String, Result<String, String>>,
        query: &str,
    ) {
        let mut filtered: Vec<_> = snap
            .processes
            .iter()
            .filter(|p| {
                if self.only_suspicious && p.risk_score < 25 {
                    return false;
                }
                if !query.is_empty() {
                    let pid_str = p.pid.to_string();
                    let domains = p.recent_domains.join(" ").to_lowercase();
                    let files = p.recent_files.join(" ").to_lowercase();
                    let children = p.launched_children.join(" ").to_lowercase();
                    let matches = p.name.to_lowercase().contains(query)
                        || p.exe_path.to_lowercase().contains(query)
                        || domains.contains(query)
                        || files.contains(query)
                        || children.contains(query)
                        || pid_str.contains(query);
                    if !matches {
                        return false;
                    }
                }
                true
            })
            .collect();

        let sort_col = self.process_sort_col;
        let sort_desc = self.process_sort_desc;
        filtered.sort_by(|a, b| {
            let ord = match sort_col {
                ProcessSortCol::Risk => a.risk_score.cmp(&b.risk_score),
                ProcessSortCol::Process => a
                    .name
                    .to_lowercase()
                    .cmp(&b.name.to_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid)),
                ProcessSortCol::Signature => a.signature.cmp(&b.signature),
                ProcessSortCol::Vt => {
                    let score_of = |exe_path: &str| -> i32 {
                        let st = sha_snapshot
                            .get(exe_path)
                            .and_then(|r| r.as_ref().ok())
                            .and_then(|sha| self.vt.get_file_state(sha));
                        match st {
                            Some(VtLookupState::Found(v)) => v.malicious as i32,
                            Some(VtLookupState::NotFound) => -1,
                            Some(VtLookupState::Pending) => -2,
                            Some(VtLookupState::Error(_)) => -3,
                            None => -4,
                        }
                    };
                    score_of(&a.exe_path).cmp(&score_of(&b.exe_path))
                }
                ProcessSortCol::Conns => {
                    (a.external_conns, a.total_conns).cmp(&(b.external_conns, b.total_conns))
                }
                ProcessSortCol::Domains => a.recent_domains.len().cmp(&b.recent_domains.len()),
                ProcessSortCol::Reasons => a.risk_reasons.join(";").cmp(&b.risk_reasons.join(";")),
            };
            if sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });

        ui.label(
            RichText::new(format!(
                "Показано процессов: {} (всего: {})",
                filtered.len(),
                snap.processes.len()
            ))
            .color(TEXT_MUTED)
            .small(),
        );
        ui.add_space(4.0);

        let selected_pid = self.selected.as_ref().map(|s| s.pid);
        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .sense(egui::Sense::click())
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(78.0).at_least(58.0)) // Risk
            .column(Column::initial(180.0).at_least(110.0)) // Name + PID
            .column(Column::initial(112.0).at_least(85.0)) // Signature
            .column(Column::initial(90.0).at_least(70.0)) // VT
            .column(Column::initial(100.0).at_least(75.0)) // Conns
            .column(Column::initial(205.0).at_least(120.0)) // Domains
            .column(Column::remainder().at_least(170.0)) // Reasons
            .header(26.0, |mut header| {
                let cols = [
                    ("Риск", ProcessSortCol::Risk, true),
                    ("Процесс (PID)", ProcessSortCol::Process, false),
                    ("Подпись", ProcessSortCol::Signature, false),
                    ("VT", ProcessSortCol::Vt, true),
                    ("Внешн./Всего", ProcessSortCol::Conns, true),
                    ("Недавние домены (ETW)", ProcessSortCol::Domains, true),
                    ("Причины риска", ProcessSortCol::Reasons, true),
                ];
                for (title, col, def_desc) in cols {
                    header.col(|ui| {
                        sortable_col_header(
                            ui,
                            title,
                            col,
                            &mut self.process_sort_col,
                            &mut self.process_sort_desc,
                            def_desc,
                        );
                    });
                }
            })
            .body(|body| {
                body.rows(25.0, filtered.len(), |mut row| {
                    let proc_item = filtered[row.index()];
                    row.set_selected(selected_pid == Some(proc_item.pid));

                    let vt_state = sha_snapshot
                        .get(&proc_item.exe_path)
                        .and_then(|r| r.as_ref().ok())
                        .and_then(|sha| self.vt.get_file_state(sha));
                    let vt_mal = matches!(&vt_state, Some(VtLookupState::Found(v)) if v.malicious > 0);

                    row.col(|ui| {
                        render_risk_pill(ui, proc_item.risk_score);
                    });
                    row.col(|ui| {
                        let label = format!("{} ({})", proc_item.name, proc_item.pid);
                        let txt = if proc_item.risk_score >= 50 || vt_mal {
                            RichText::new(label).color(DANGER).strong()
                        } else if proc_item.risk_score >= 25 {
                            RichText::new(label).color(WARNING).strong()
                        } else {
                            RichText::new(label).color(TEXT_PRIMARY)
                        };
                        ui.label(txt);
                    });
                    row.col(|ui| {
                        render_signature_pill(ui, proc_item.signature);
                    });
                    row.col(|ui| {
                        render_vt_pill(ui, vt_state.as_ref());
                    });
                    row.col(|ui| {
                        ui.label(format!(
                            "{} / {}",
                            proc_item.external_conns, proc_item.total_conns
                        ));
                    });
                    row.col(|ui| {
                        let doms = if proc_item.recent_domains.is_empty() {
                            "—".to_string()
                        } else {
                            proc_item.recent_domains.join(", ")
                        };
                        ui.label(RichText::new(doms).color(TEXT_SECONDARY));
                    });
                    row.col(|ui| {
                        let reasons = if proc_item.risk_reasons.is_empty() {
                            "—".to_string()
                        } else {
                            proc_item.risk_reasons.join("; ")
                        };
                        let txt = if proc_item.risk_score >= 50 {
                            RichText::new(reasons).color(DANGER)
                        } else if proc_item.risk_score >= 25 {
                            RichText::new(reasons).color(WARNING)
                        } else {
                            RichText::new(reasons).color(TEXT_MUTED)
                        };
                        ui.label(txt);
                    });

                    if row.response().clicked() {
                        self.select_process(proc_item, None);
                    }
                });
            });
    }

    fn render_events_tab(&mut self, ui: &mut egui::Ui, snap: &MonitorSnapshot, query: &str) {
        if snap.etw_status != EtwStatus::Active {
            egui::Frame::none()
                .fill(WARNING_BG)
                .stroke(Stroke::new(1.0_f32, WARNING_BORDER))
                .rounding(Rounding::same(8.0))
                .inner_margin(Margin::symmetric(12.0, 8.0))
                .show(ui, |ui| {
                    ui.label(
                        RichText::new("ETW-мониторинг сейчас не активен.")
                            .color(WARNING)
                            .strong(),
                    );
                    ui.label(
                        RichText::new("Запуск программ отслеживается и без прав администратора, но для отслеживания обращений к файлам, DNS-запросов и кратковременных TCP-подключений запустите netwatch.exe от имени администратора.")
                            .color(TEXT_SECONDARY)
                            .small(),
                    );
                });
            ui.add_space(6.0);
        }

        ui.horizontal(|ui| {
            ui.label(RichText::new("Фильтр:").color(TEXT_SECONDARY));
            ui.selectable_value(&mut self.event_filter, EventFilter::All, "Все");
            ui.selectable_value(
                &mut self.event_filter,
                EventFilter::ProcessStart,
                "Запуск программ",
            );
            ui.selectable_value(&mut self.event_filter, EventFilter::FileAccess, "Файлы");
            ui.selectable_value(&mut self.event_filter, EventFilter::Dns, "DNS");
            ui.selectable_value(&mut self.event_filter, EventFilter::Tcp, "TCP");
            ui.separator();
            ui.checkbox(&mut self.only_sensitive_events, "Только важные");
        });
        ui.add_space(4.0);

        let mut filtered: Vec<(usize, &_)> = snap
            .events
            .iter()
            .enumerate()
            .filter(|(_, ev)| {
                let kind_ok = match self.event_filter {
                    EventFilter::All => true,
                    EventFilter::ProcessStart => ev.kind == EventKind::ProcessStart,
                    EventFilter::FileAccess => ev.kind == EventKind::FileAccess,
                    EventFilter::Dns => ev.kind == EventKind::Dns,
                    EventFilter::Tcp => ev.kind == EventKind::TcpConnect,
                };
                if !kind_ok {
                    return false;
                }
                if self.only_sensitive_events && !ev.is_sensitive {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                ev.process_name.to_lowercase().contains(query)
                    || ev.target.to_lowercase().contains(query)
                    || ev.details.to_lowercase().contains(query)
                    || ev.pid.to_string().contains(query)
            })
            .collect();

        let sort_col = self.event_sort_col;
        let sort_desc = self.event_sort_desc;
        filtered.sort_by(|(idx_a, a), (idx_b, b)| {
            let ord = match sort_col {
                EventSortCol::Time => idx_b.cmp(idx_a),
                EventSortCol::Kind => a.kind.cmp(&b.kind),
                EventSortCol::Process => a
                    .process_name
                    .to_lowercase()
                    .cmp(&b.process_name.to_lowercase())
                    .then_with(|| a.pid.cmp(&b.pid)),
                EventSortCol::Target => a.target.to_lowercase().cmp(&b.target.to_lowercase()),
                EventSortCol::Details => a.details.to_lowercase().cmp(&b.details.to_lowercase()),
            };
            if sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });

        ui.label(
            RichText::new(format!("Событий в журнале: {}", filtered.len()))
                .color(TEXT_MUTED)
                .small(),
        );
        ui.add_space(4.0);

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(78.0).at_least(60.0)) // Time
            .column(Column::initial(85.0).at_least(65.0)) // Kind
            .column(Column::initial(175.0).at_least(100.0)) // Process
            .column(Column::initial(310.0).at_least(150.0)) // Target
            .column(Column::remainder().at_least(150.0)) // Details
            .header(26.0, |mut header| {
                let cols = [
                    ("Время", EventSortCol::Time, true),
                    ("Тип", EventSortCol::Kind, false),
                    ("Процесс (PID)", EventSortCol::Process, false),
                    ("Цель (Программа / Файл / Домен / IP)", EventSortCol::Target, false),
                    ("Детали", EventSortCol::Details, false),
                ];
                for (title, col, def_desc) in cols {
                    header.col(|ui| {
                        sortable_col_header(
                            ui,
                            title,
                            col,
                            &mut self.event_sort_col,
                            &mut self.event_sort_desc,
                            def_desc,
                        );
                    });
                }
            })
            .body(|body| {
                body.rows(25.0, filtered.len(), |mut row| {
                    let (_, ev) = filtered[row.index()];
                    row.col(|ui| {
                        ui.label(RichText::new(&ev.timestamp).color(TEXT_MUTED));
                    });
                    row.col(|ui| {
                        render_event_kind_pill(ui, ev.kind, ev.is_sensitive);
                    });
                    row.col(|ui| {
                        ui.label(format!("{} ({})", ev.process_name, ev.pid));
                    });
                    row.col(|ui| {
                        let txt = if ev.is_sensitive {
                            RichText::new(&ev.target).color(WARNING)
                        } else {
                            RichText::new(&ev.target).color(TEXT_PRIMARY)
                        };
                        ui.label(txt);
                    });
                    row.col(|ui| {
                        let txt = if ev.is_sensitive {
                            RichText::new(&ev.details).color(DANGER)
                        } else {
                            RichText::new(&ev.details).color(TEXT_SECONDARY)
                        };
                        ui.label(txt);
                    });
                });
            });
    }

    fn render_history_tab(&mut self, ui: &mut egui::Ui, snap: &MonitorSnapshot, query: &str) {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Сохранено запусков в истории: {} (файл: %APPDATA%\\NetWatch\\launch_history.jsonl)",
                    snap.launch_history.len()
                ))
                .color(TEXT_MUTED)
                .small(),
            );
        });
        ui.add_space(4.0);

        ui.horizontal(|ui| {
            ui.checkbox(&mut self.only_sensitive_history, "Только подозрительные");
            ui.separator();
            if ui.button("Открыть файл истории").clicked() {
                if let Some(path) = history_file_path() {
                    if path.exists() {
                        let arg = format!("/select,{}", path.display());
                        let _ = Command::new("explorer.exe").arg(arg).spawn();
                    } else if let Some(parent) = path.parent() {
                        let _ = Command::new("explorer.exe").arg(parent).spawn();
                    }
                }
            }
            if ui.button("Очистить историю").clicked() {
                self.clear_history.store(true, Ordering::Relaxed);
                self.history_msg = "История запусков очищена.".to_string();
            }
            if !self.history_msg.is_empty() {
                ui.label(RichText::new(&self.history_msg).color(SUCCESS));
            }
        });
        ui.add_space(4.0);

        let mut filtered: Vec<(usize, &_)> = snap
            .launch_history
            .iter()
            .enumerate()
            .filter(|(_, h)| {
                if self.only_sensitive_history && !h.is_sensitive {
                    return false;
                }
                if query.is_empty() {
                    return true;
                }
                h.parent_name.to_lowercase().contains(query)
                    || h.parent_path.to_lowercase().contains(query)
                    || h.child_name.to_lowercase().contains(query)
                    || h.child_path.to_lowercase().contains(query)
                    || h.parent_pid.to_string().contains(query)
                    || h.child_pid.to_string().contains(query)
            })
            .collect();

        let sort_col = self.history_sort_col;
        let sort_desc = self.history_sort_desc;
        filtered.sort_by(|(idx_a, a), (idx_b, b)| {
            let ord = match sort_col {
                HistorySortCol::Time => a.timestamp.cmp(&b.timestamp).then_with(|| idx_b.cmp(idx_a)),
                HistorySortCol::Parent => a
                    .parent_name
                    .to_lowercase()
                    .cmp(&b.parent_name.to_lowercase())
                    .then_with(|| a.parent_pid.cmp(&b.parent_pid)),
                HistorySortCol::Child => a
                    .child_name
                    .to_lowercase()
                    .cmp(&b.child_name.to_lowercase())
                    .then_with(|| a.child_pid.cmp(&b.child_pid)),
                HistorySortCol::ChildPath => {
                    a.child_path.to_lowercase().cmp(&b.child_path.to_lowercase())
                }
            };
            if sort_desc {
                ord.reverse()
            } else {
                ord
            }
        });

        ui.label(
            RichText::new(format!("Показано записей: {}", filtered.len()))
                .color(TEXT_MUTED)
                .small(),
        );
        ui.add_space(4.0);

        TableBuilder::new(ui)
            .striped(true)
            .resizable(true)
            .cell_layout(egui::Layout::left_to_right(egui::Align::Center))
            .column(Column::initial(145.0).at_least(120.0)) // Timestamp
            .column(Column::initial(200.0).at_least(120.0)) // Parent
            .column(Column::initial(210.0).at_least(120.0)) // Child
            .column(Column::remainder().at_least(200.0)) // Child path
            .header(26.0, |mut header| {
                let cols = [
                    ("Дата и время", HistorySortCol::Time, true),
                    ("Кто запустил (PID)", HistorySortCol::Parent, false),
                    ("Что запущено (PID)", HistorySortCol::Child, false),
                    ("Путь запущенной программы", HistorySortCol::ChildPath, false),
                ];
                for (title, col, def_desc) in cols {
                    header.col(|ui| {
                        sortable_col_header(
                            ui,
                            title,
                            col,
                            &mut self.history_sort_col,
                            &mut self.history_sort_desc,
                            def_desc,
                        );
                    });
                }
            })
            .body(|body| {
                body.rows(25.0, filtered.len(), |mut row| {
                    let (_, item) = filtered[row.index()];
                    row.col(|ui| {
                        ui.label(RichText::new(&item.timestamp).color(TEXT_MUTED));
                    });
                    row.col(|ui| {
                        ui.label(format!("{} ({})", item.parent_name, item.parent_pid));
                    });
                    row.col(|ui| {
                        let txt = format!("{} ({})", item.child_name, item.child_pid);
                        if item.is_sensitive {
                            ui.label(RichText::new(txt).color(DANGER).strong());
                        } else {
                            ui.label(txt);
                        }
                    });
                    row.col(|ui| {
                        let p = if item.child_path.is_empty() {
                            "—"
                        } else {
                            item.child_path.as_str()
                        };
                        if item.is_sensitive {
                            ui.label(RichText::new(p).color(WARNING));
                        } else {
                            ui.label(RichText::new(p).color(TEXT_SECONDARY));
                        }
                    });
                });
            });
    }

    fn render_details_panel(
        &mut self,
        ui: &mut egui::Ui,
        ctx: &egui::Context,
        snap: &MonitorSnapshot,
        sha_snapshot: &HashMap<String, Result<String, String>>,
    ) {
        let Some(mut item) = self.selected.clone() else {
            return;
        };

        if let Some(live) = snap.processes.iter().find(|p| p.pid == item.pid) {
            item.ppid = live.ppid;
            item.recent_domains = live.recent_domains.clone();
            item.recent_files = live.recent_files.clone();
            item.launched_children = live.launched_children.clone();
            item.recent_events = live.recent_events.clone();
            item.risk_score = live.risk_score;
            item.risk_reasons = live.risk_reasons.clone();
        }

        let vt_mal = self.vt_malicious_for_path(sha_snapshot, &item.exe_path);
        if item.risk_score >= 50 || vt_mal > 0 {
            let (bg, br, fg) = if vt_mal > 0 || item.risk_score >= 65 {
                (DANGER_BG, DANGER_BORDER, DANGER)
            } else {
                (WARNING_BG, WARNING_BORDER, WARNING)
            };
            egui::Frame::none()
                .fill(bg)
                .stroke(Stroke::new(1.0_f32, br))
                .rounding(Rounding::same(6.0))
                .inner_margin(Margin::symmetric(10.0, 5.0))
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let msg = if vt_mal > 0 {
                            format!("ВНИМАНИЕ: VirusTotal обнаружил {vt_mal} детектов для этого файла!")
                        } else {
                            format!(
                                "ВНИМАНИЕ: процесс имеет высокий уровень риска ({}/100) — проверьте файл!",
                                item.risk_score
                            )
                        };
                        ui.label(RichText::new(msg).color(fg).strong());
                    });
                });
            ui.add_space(4.0);
        }

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "{} (PID {}, PPID {})",
                    item.name, item.pid, item.ppid
                ))
                .color(TEXT_PRIMARY)
                .size(15.0)
                .strong(),
            );
            render_risk_pill(ui, item.risk_score);
            render_signature_pill(ui, item.signature);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("Закрыть").clicked() {
                    self.selected = None;
                }
            });
        });

        ui.label(
            RichText::new(format!(
                "Путь: {}",
                if item.exe_path.is_empty() {
                    "недоступен (системный процесс или не хватает прав)"
                } else {
                    &item.exe_path
                }
            ))
            .color(TEXT_SECONDARY)
            .small(),
        );

        if !item.risk_reasons.is_empty() {
            ui.label(
                RichText::new(format!("Причины: {}", item.risk_reasons.join(" • ")))
                    .color(DANGER)
                    .small(),
            );
        }

        let cached_hash = if item.exe_path.is_empty() {
            None
        } else {
            sha_snapshot.get(&item.exe_path).cloned()
        };

        if let Some(res) = &cached_hash {
            match res {
                Ok(h) => {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(format!("SHA-256: {h}")).color(TEXT_SECONDARY).small());
                        if let Some(vt_state) = self.vt.get_file_state(h) {
                            ui.separator();
                            ui.label(RichText::new("VT (файл):").color(TEXT_SECONDARY).small());
                            ui.label(vt_detail_text(&vt_state));
                        }
                    });
                }
                Err(e) => {
                    ui.label(RichText::new(e).color(DANGER).small());
                }
            }
        }

        if let Some(ip) = &item.remote_ip {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("Удалённый IP: {ip}")).color(TEXT_SECONDARY).small());
                if let Some(ip_state) = self.vt.get_ip_state(ip) {
                    ui.separator();
                    ui.label(RichText::new("VT (IP):").color(TEXT_SECONDARY).small());
                    ui.label(vt_detail_text(&ip_state));
                }
            });
        }

        ui.add_space(4.0);
        ui.horizontal(|ui| {
            let has_path = !item.exe_path.is_empty();
            if ui
                .add_enabled(has_path, egui::Button::new("Посчитать SHA-256"))
                .clicked()
            {
                self.queue_hash_and_vt(ctx, &item.exe_path, false, false);
            }

            if ui
                .add_enabled(has_path, egui::Button::new("Проверить файл в VT"))
                .clicked()
            {
                if !self.vt.has_api_key() {
                    self.show_vt_settings = true;
                    self.vt_settings_msg = "Укажите API-ключ VirusTotal для проверки.".to_string();
                } else {
                    self.queue_hash_and_vt(ctx, &item.exe_path, true, true);
                }
            }

            let has_ext_ip = item.remote_ip.is_some();
            if ui
                .add_enabled(has_ext_ip, egui::Button::new("Проверить IP в VT"))
                .clicked()
            {
                if !self.vt.has_api_key() {
                    self.show_vt_settings = true;
                    self.vt_settings_msg = "Укажите API-ключ VirusTotal для проверки.".to_string();
                } else if let Some(ip) = &item.remote_ip {
                    self.vt.request_ip(ip.clone(), true);
                }
            }

            if ui
                .add_enabled(has_path, egui::Button::new("Открыть VT в браузере"))
                .clicked()
            {
                let sha_opt = cached_hash
                    .as_ref()
                    .and_then(|r| r.as_ref().ok().cloned())
                    .or_else(|| {
                        let res = compute_sha256(&item.exe_path);
                        let ok = res.as_ref().ok().cloned();
                        if let Ok(mut map) = self.sha256_cache.lock() {
                            map.insert(item.exe_path.clone(), res);
                        }
                        ok
                    });
                if let Some(h) = sha_opt {
                    let url = format!("https://www.virustotal.com/gui/file/{h}");
                    let _ = Command::new("explorer.exe").arg(url).spawn();
                }
            }

            if ui
                .add_enabled(has_path, egui::Button::new("Открыть папку"))
                .clicked()
            {
                let arg = format!("/select,{}", item.exe_path);
                let _ = Command::new("explorer.exe").arg(arg).spawn();
            }

            if ui
                .add_enabled(has_path, egui::Button::new("Копировать путь"))
                .clicked()
            {
                ctx.copy_text(item.exe_path.clone());
                self.status_hint = "Путь скопирован в буфер обмена.".to_string();
            }

            if ui.button("Доверять процессу").clicked() {
                self.trust_process(&item.name, &item.exe_path);
                self.status_hint = "Процесс добавлен в белый список.".to_string();
            }

            if !self.status_hint.is_empty() {
                ui.label(RichText::new(&self.status_hint).color(SUCCESS));
            }
        });

        ui.separator();

        let proc_events = &item.recent_events;
        let hist_children: Vec<_> = snap
            .launch_history
            .iter()
            .filter(|h| h.parent_name.eq_ignore_ascii_case(&item.name))
            .take(50)
            .collect();
        let children_count = hist_children.len().max(item.launched_children.len());

        ui.horizontal(|ui| {
            ui.selectable_value(
                &mut self.details_tab,
                DetailsTab::AllEvents,
                format!("События ({})", proc_events.len()),
            );
            ui.selectable_value(
                &mut self.details_tab,
                DetailsTab::Files,
                format!("Файлы ({})", item.recent_files.len()),
            );
            ui.selectable_value(
                &mut self.details_tab,
                DetailsTab::Domains,
                format!("Домены ({})", item.recent_domains.len()),
            );
            ui.selectable_value(
                &mut self.details_tab,
                DetailsTab::Children,
                format!("Запуски ({})", children_count),
            );

            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Открыть в журнале →").clicked() {
                    self.tab = ActiveTab::Events;
                    self.event_filter = EventFilter::All;
                    self.search = item.pid.to_string();
                }
            });
        });

        ui.add_space(4.0);
        egui::Frame::none()
            .fill(BG_ELEVATED)
            .stroke(Stroke::new(1.0_f32, BORDER))
            .rounding(Rounding::same(6.0))
            .inner_margin(Margin::same(8.0))
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(("details_scroll", item.pid, self.details_tab as u8))
                    .auto_shrink([false, false])
                    .show(ui, |ui| match self.details_tab {
                        DetailsTab::AllEvents => {
                            if proc_events.is_empty() {
                                let msg = if snap.etw_status == EtwStatus::Active {
                                    "Для этого процесса пока нет зафиксированных событий."
                                } else {
                                    "Нет событий. Запустите netwatch.exe от администратора, чтобы видеть файлы, DNS и TCP."
                                };
                                ui.label(RichText::new(msg).color(TEXT_MUTED));
                            } else {
                                egui::Grid::new("details_events_grid")
                                    .striped(true)
                                    .spacing([12.0, 5.0])
                                    .num_columns(4)
                                    .show(ui, |ui| {
                                        for ev in proc_events {
                                            ui.label(
                                                RichText::new(&ev.timestamp).color(TEXT_MUTED),
                                            );
                                            render_event_kind_pill(ui, ev.kind, ev.is_sensitive);
                                            let target_txt = if ev.is_sensitive {
                                                RichText::new(&ev.target).color(WARNING)
                                            } else {
                                                RichText::new(&ev.target).color(TEXT_PRIMARY)
                                            };
                                            ui.label(target_txt);
                                            let detail_txt = if ev.is_sensitive {
                                                RichText::new(&ev.details).color(DANGER)
                                            } else {
                                                RichText::new(&ev.details).color(TEXT_SECONDARY)
                                            };
                                            ui.label(detail_txt);
                                            ui.end_row();
                                        }
                                    });
                            }
                        }
                        DetailsTab::Files => {
                            if item.recent_files.is_empty() {
                                let msg = if snap.etw_status == EtwStatus::Active {
                                    "Обращения к файлам пока не зафиксированы."
                                } else {
                                    "Отслеживание файлов требует запуска от имени администратора (ETW)."
                                };
                                ui.label(RichText::new(msg).color(TEXT_MUTED));
                            } else {
                                for path in &item.recent_files {
                                    let sensitive = is_sensitive_file(path);
                                    let file_name = std::path::Path::new(path)
                                        .file_name()
                                        .and_then(|n| n.to_str())
                                        .unwrap_or(path.as_str());
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Копировать").clicked() {
                                            ctx.copy_text(path.clone());
                                            self.status_hint =
                                                "Путь файла скопирован в буфер обмена.".to_string();
                                        }
                                        let name_txt = if sensitive {
                                            RichText::new(file_name).strong().color(DANGER)
                                        } else {
                                            RichText::new(file_name).strong().color(TEXT_PRIMARY)
                                        };
                                        ui.label(name_txt);
                                        if file_name != path.as_str() {
                                            ui.label(
                                                RichText::new(path).color(TEXT_SECONDARY).small(),
                                            );
                                        }
                                    });
                                }
                            }
                        }
                        DetailsTab::Domains => {
                            if item.recent_domains.is_empty() {
                                let msg = if snap.etw_status == EtwStatus::Active {
                                    "DNS-запросы для этого процесса пока не зафиксированы."
                                } else {
                                    "Отслеживание DNS-доменов требует запуска от имени администратора (ETW)."
                                };
                                ui.label(RichText::new(msg).color(TEXT_MUTED));
                            } else {
                                for dom in &item.recent_domains {
                                    ui.horizontal(|ui| {
                                        if ui.small_button("Копировать").clicked() {
                                            ctx.copy_text(dom.clone());
                                            self.status_hint =
                                                "Домен скопирован в буфер обмена.".to_string();
                                        }
                                        ui.label(RichText::new(dom).color(TEXT_PRIMARY));
                                    });
                                }
                            }
                        }
                        DetailsTab::Children => {
                            if !hist_children.is_empty() {
                                egui::Grid::new("details_children_hist_grid")
                                    .striped(true)
                                    .spacing([12.0, 5.0])
                                    .num_columns(3)
                                    .show(ui, |ui| {
                                        for h in &hist_children {
                                            ui.label(
                                                RichText::new(&h.timestamp).color(TEXT_MUTED),
                                            );
                                            let child_txt =
                                                format!("→ {} ({})", h.child_name, h.child_pid);
                                            if h.is_sensitive {
                                                ui.label(
                                                    RichText::new(child_txt)
                                                        .color(DANGER)
                                                        .strong(),
                                                );
                                            } else {
                                                ui.label(
                                                    RichText::new(child_txt)
                                                        .color(TEXT_PRIMARY)
                                                        .strong(),
                                                );
                                            }
                                            let p = if h.child_path.is_empty() {
                                                "—"
                                            } else {
                                                h.child_path.as_str()
                                            };
                                            ui.label(RichText::new(p).color(TEXT_SECONDARY).small());
                                            ui.end_row();
                                        }
                                    });
                            } else if item.launched_children.is_empty() {
                                ui.label(
                                    RichText::new("Запуски дочерних программ пока не зафиксированы.")
                                        .color(TEXT_MUTED),
                                );
                            } else {
                                for child in &item.launched_children {
                                    ui.label(format!("• {child}"));
                                }
                            }
                        }
                    });
            });
    }
}

fn sortable_col_header<T: Copy + PartialEq>(
    ui: &mut egui::Ui,
    label: &str,
    col: T,
    current_col: &mut T,
    sort_desc: &mut bool,
    default_desc: bool,
) {
    let text = if *current_col == col {
        let arrow = if *sort_desc { "▼" } else { "▲" };
        format!("{label} {arrow}")
    } else {
        label.to_string()
    };
    let color = if *current_col == col {
        ACCENT_LIGHT
    } else {
        TEXT_SECONDARY
    };
    let resp = ui
        .add(egui::Label::new(RichText::new(text).color(color).strong()).sense(egui::Sense::click()))
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    if resp.clicked() {
        if *current_col == col {
            *sort_desc = !*sort_desc;
        } else {
            *current_col = col;
            *sort_desc = default_desc;
        }
    }
}

fn render_risk_pill(ui: &mut egui::Ui, score: u8) {
    if score >= 50 {
        pill_badge(
            ui,
            &format!("КРИТ {score}"),
            DANGER,
            DANGER_BG,
            DANGER_BORDER,
        );
    } else if score >= 25 {
        pill_badge(
            ui,
            &format!("РИСК {score}"),
            WARNING,
            WARNING_BG,
            WARNING_BORDER,
        );
    } else {
        pill_badge(
            ui,
            &format!("{score}"),
            SUCCESS,
            SUCCESS_BG,
            SUCCESS_BORDER,
        );
    }
}

fn render_signature_pill(ui: &mut egui::Ui, sig: SignatureStatus) {
    let (fg, bg, br) = match sig {
        SignatureStatus::Valid => (SUCCESS, SUCCESS_BG, SUCCESS_BORDER),
        SignatureStatus::Unsigned => (WARNING, WARNING_BG, WARNING_BORDER),
        SignatureStatus::Invalid => (DANGER, DANGER_BG, DANGER_BORDER),
        SignatureStatus::AccessDenied | SignatureStatus::Unknown => {
            (TEXT_MUTED, NEUTRAL_BG, NEUTRAL_BORDER)
        }
    };
    pill_badge(ui, sig.label_ru(), fg, bg, br);
}

fn render_vt_pill(ui: &mut egui::Ui, state: Option<&VtLookupState>) {
    match state {
        None => {
            ui.label(RichText::new("—").color(TEXT_MUTED));
        }
        Some(VtLookupState::Pending) => {
            pill_badge(ui, "...", WARNING, WARNING_BG, WARNING_BORDER);
        }
        Some(VtLookupState::NotFound) => {
            pill_badge(ui, "Нет в VT", TEXT_MUTED, NEUTRAL_BG, NEUTRAL_BORDER);
        }
        Some(VtLookupState::Error(_)) => {
            pill_badge(ui, "Ошибка", DANGER, DANGER_BG, DANGER_BORDER);
        }
        Some(VtLookupState::Found(v)) => {
            let text = format!("{}/{}", v.malicious, v.total());
            let (fg, bg, br) = if v.malicious > 0 {
                (DANGER, DANGER_BG, DANGER_BORDER)
            } else if v.suspicious > 0 {
                (WARNING, WARNING_BG, WARNING_BORDER)
            } else {
                (SUCCESS, SUCCESS_BG, SUCCESS_BORDER)
            };
            pill_badge(ui, &text, fg, bg, br);
        }
    }
}

fn render_event_kind_pill(ui: &mut egui::Ui, kind: EventKind, is_sensitive: bool) {
    let (fg, bg, br) = match kind {
        EventKind::ProcessStart => {
            if is_sensitive {
                (DANGER, DANGER_BG, DANGER_BORDER)
            } else {
                (INFO, INFO_BG, INFO_BORDER)
            }
        }
        EventKind::FileAccess => {
            if is_sensitive {
                (DANGER, DANGER_BG, DANGER_BORDER)
            } else {
                (WARNING, WARNING_BG, WARNING_BORDER)
            }
        }
        EventKind::Dns => (ACCENT_LIGHT, theme::ACCENT_BG, ACCENT),
        EventKind::TcpConnect => (SUCCESS, SUCCESS_BG, SUCCESS_BORDER),
    };
    pill_badge(ui, kind.label(), fg, bg, br);
}

fn vt_detail_text(state: &VtLookupState) -> RichText {
    match state {
        VtLookupState::Pending => RichText::new("Запрос к VirusTotal...").color(WARNING),
        VtLookupState::NotFound => {
            RichText::new("Хэш/IP не найден в базе VirusTotal").color(TEXT_MUTED)
        }
        VtLookupState::Error(e) => RichText::new(e).color(DANGER),
        VtLookupState::Found(v) => {
            let mut txt = format!(
                "{}/{} детектов (подозрит.: {}, проверено {})",
                v.malicious,
                v.total(),
                v.suspicious,
                v.checked_at
            );
            if let Some(label) = &v.label {
                txt.push_str(&format!(" — {label}"));
            }
            let color = if v.malicious > 0 {
                DANGER
            } else if v.suspicious > 0 {
                WARNING
            } else {
                SUCCESS
            };
            RichText::new(txt).color(color).strong()
        }
    }
}
