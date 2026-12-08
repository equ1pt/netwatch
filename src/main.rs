#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod etw;
mod heuristics;
mod history;
mod models;
mod monitor;
mod network;
mod process;
mod theme;
mod tray;
mod ui;
mod vt;
mod whitelist;

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use models::MonitorSnapshot;
use monitor::spawn_monitor;
use tray::TrayController;
use ui::NetWatchApp;
use vt::{load_config, VtClient};
use whitelist::load_whitelist;

fn main() -> eframe::Result<()> {
    let snapshot = Arc::new(Mutex::new(MonitorSnapshot::default()));
    let paused = Arc::new(AtomicBool::new(false));
    let clear_history = Arc::new(AtomicBool::new(false));
    let really_quit = Arc::new(AtomicBool::new(false));
    let vt_config = load_config();
    let whitelist = Arc::new(Mutex::new(load_whitelist()));
    let notify_enabled = Arc::new(AtomicBool::new(vt_config.notifications_enabled));
    let sound_enabled = Arc::new(AtomicBool::new(vt_config.sound_alerts_enabled));

    let native_options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_inner_size([1240.0, 760.0])
            .with_min_inner_size([880.0, 540.0])
            .with_title("NetWatch — Монитор трафика и процессов"),
        ..Default::default()
    };

    eframe::run_native(
        "NetWatch",
        native_options,
        Box::new(move |cc| {
            let tray = Arc::new(TrayController::new(
                cc.egui_ctx.clone(),
                Arc::clone(&really_quit),
            ));
            spawn_monitor(
                Arc::clone(&snapshot),
                Arc::clone(&paused),
                Arc::clone(&clear_history),
                Arc::clone(&tray),
                Arc::clone(&notify_enabled),
                Arc::clone(&sound_enabled),
                Arc::clone(&whitelist),
                cc.egui_ctx.clone(),
            );
            let vt_client = Arc::new(VtClient::new(
                cc.egui_ctx.clone(),
                vt_config.api_key.clone(),
                Arc::clone(&tray),
                Arc::clone(&notify_enabled),
                Arc::clone(&sound_enabled),
            ));
            Ok(Box::new(NetWatchApp::new(
                cc,
                snapshot,
                paused,
                clear_history,
                really_quit,
                tray,
                notify_enabled,
                sound_enabled,
                whitelist,
                vt_client,
                vt_config,
            )))
        }),
    )
}
