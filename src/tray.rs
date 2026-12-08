use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use crossbeam_channel::{bounded, unbounded, Receiver, Sender};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
use windows::Win32::System::Diagnostics::Debug::MessageBeep;
use windows::Win32::System::LibraryLoader::GetModuleHandleW;
use windows::Win32::UI::Shell::{
    Shell_NotifyIconW, NIIF_ERROR, NIIF_INFO, NIIF_WARNING, NIF_ICON, NIF_INFO, NIF_MESSAGE,
    NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
};
use windows::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DestroyWindow,
    GetCursorPos, GetMessageW, LoadIconW, PostMessageW, PostQuitMessage, RegisterClassW,
    SetForegroundWindow, TrackPopupMenu, TranslateMessage, DispatchMessageW, HWND_MESSAGE,
    IDI_SHIELD, MB_ICONEXCLAMATION, MB_ICONHAND, MF_SEPARATOR, MF_STRING, MSG, TPM_BOTTOMALIGN,
    TPM_LEFTALIGN, TPM_RIGHTBUTTON, WINDOW_EX_STYLE, WINDOW_STYLE, WM_CLOSE, WM_COMMAND,
    WM_DESTROY, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_RBUTTONUP, WM_USER, WNDCLASSW,
};

const WM_TRAY_CALLBACK: u32 = WM_USER + 1;
const ID_TRAY_OPEN: usize = 1001;
const ID_TRAY_ALERTS: usize = 1002;
const ID_TRAY_EXIT: usize = 1003;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayAction {
    ShowWindow,
    ShowAlerts,
    Quit,
}

struct TrayShared {
    action_tx: Sender<TrayAction>,
    egui_ctx: egui::Context,
    really_quit: Arc<AtomicBool>,
}

static TRAY_SHARED: OnceLock<Mutex<Option<TrayShared>>> = OnceLock::new();

pub struct TrayController {
    hwnd_val: isize,
    action_rx: Receiver<TrayAction>,
    cleaned_up: AtomicBool,
}

impl TrayController {
    pub fn new(egui_ctx: egui::Context, really_quit: Arc<AtomicBool>) -> Self {
        let (action_tx, action_rx) = unbounded::<TrayAction>();
        let lock = TRAY_SHARED.get_or_init(|| Mutex::new(None));
        if let Ok(mut guard) = lock.lock() {
            *guard = Some(TrayShared {
                action_tx,
                egui_ctx,
                really_quit,
            });
        }

        let (hwnd_tx, hwnd_rx) = bounded::<isize>(1);
        std::thread::Builder::new()
            .name("netwatch-tray".to_string())
            .spawn(move || {
                run_tray_loop(hwnd_tx);
            })
            .expect("Failed to spawn tray thread");

        let hwnd_val = hwnd_rx
            .recv_timeout(Duration::from_secs(2))
            .unwrap_or(0);

        Self {
            hwnd_val,
            action_rx,
            cleaned_up: AtomicBool::new(false),
        }
    }

    pub fn try_recv_action(&self) -> Option<TrayAction> {
        self.action_rx.try_recv().ok()
    }

    pub fn notify(&self, title: &str, body: &str, is_critical: bool, play_beep: bool) {
        self.notify_with_level(
            title,
            body,
            if is_critical {
                NotifyLevel::Error
            } else {
                NotifyLevel::Warning
            },
            play_beep,
        );
    }

    pub fn notify_info(&self, title: &str, body: &str) {
        self.notify_with_level(title, body, NotifyLevel::Info, false);
    }

    fn notify_with_level(&self, title: &str, body: &str, level: NotifyLevel, play_beep: bool) {
        if self.hwnd_val != 0 {
            let mut nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: HWND(self.hwnd_val as *mut c_void),
                uID: 1,
                uFlags: NIF_INFO,
                dwInfoFlags: match level {
                    NotifyLevel::Error => NIIF_ERROR,
                    NotifyLevel::Warning => NIIF_WARNING,
                    NotifyLevel::Info => NIIF_INFO,
                },
                ..Default::default()
            };
            write_utf16_fixed(&mut nid.szInfoTitle, title);
            write_utf16_fixed(&mut nid.szInfo, body);
            unsafe {
                let _ = Shell_NotifyIconW(NIM_MODIFY, &nid);
            }
        }

        if play_beep {
            self.play_sound(matches!(level, NotifyLevel::Error));
        }
    }

    pub fn play_sound(&self, is_critical: bool) {
        unsafe {
            let style = if is_critical {
                MB_ICONHAND
            } else {
                MB_ICONEXCLAMATION
            };
            let _ = MessageBeep(style);
        }
    }

    pub fn shutdown(&self) {
        if self.cleaned_up.swap(true, Ordering::SeqCst) {
            return;
        }
        if self.hwnd_val != 0 {
            let hwnd = HWND(self.hwnd_val as *mut c_void);
            let nid = NOTIFYICONDATAW {
                cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                hWnd: hwnd,
                uID: 1,
                ..Default::default()
            };
            unsafe {
                let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
            }
        }
        if let Some(lock) = TRAY_SHARED.get() {
            if let Ok(mut guard) = lock.lock() {
                *guard = None;
            }
        }
    }
}

impl Drop for TrayController {
    fn drop(&mut self) {
        self.shutdown();
    }
}

#[derive(Debug, Clone, Copy)]
enum NotifyLevel {
    Error,
    Warning,
    Info,
}

fn run_tray_loop(hwnd_tx: Sender<isize>) {
    unsafe {
        let hinstance = match GetModuleHandleW(None) {
            Ok(h) => windows::Win32::Foundation::HINSTANCE(h.0),
            Err(_) => {
                let _ = hwnd_tx.send(0);
                return;
            }
        };

        let class_name = to_wide_z("NetWatchTrayWnd");
        let wc = WNDCLASSW {
            lpfnWndProc: Some(tray_wnd_proc),
            hInstance: hinstance,
            lpszClassName: PCWSTR(class_name.as_ptr()),
            ..Default::default()
        };
        let _ = RegisterClassW(&wc);

        let hwnd = match CreateWindowExW(
            WINDOW_EX_STYLE(0),
            PCWSTR(class_name.as_ptr()),
            PCWSTR(class_name.as_ptr()),
            WINDOW_STYLE(0),
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            None,
            hinstance,
            None,
        ) {
            Ok(h) => h,
            Err(_) => {
                let _ = hwnd_tx.send(0);
                return;
            }
        };

        let mut nid = NOTIFYICONDATAW {
            cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: hwnd,
            uID: 1,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP,
            uCallbackMessage: WM_TRAY_CALLBACK,
            hIcon: LoadIconW(None, IDI_SHIELD).unwrap_or_default(),
            ..Default::default()
        };
        write_utf16_fixed(&mut nid.szTip, "NetWatch — Монитор безопасности");
        let _ = Shell_NotifyIconW(NIM_ADD, &nid);

        let _ = hwnd_tx.send(hwnd.0 as isize);

        let mut msg = MSG::default();
        while GetMessageW(&mut msg, HWND::default(), 0, 0).as_bool() {
            let _ = TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
}

unsafe extern "system" fn tray_wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_TRAY_CALLBACK => {
            let event = (lparam.0 as u32) & 0xFFFF;
            if event == WM_LBUTTONUP || event == WM_LBUTTONDBLCLK {
                emit_action(TrayAction::ShowWindow);
            } else if event == WM_RBUTTONUP {
                show_context_menu(hwnd);
            }
            LRESULT(0)
        }
        WM_COMMAND => {
            let cmd_id = wparam.0 & 0xFFFF;
            match cmd_id {
                ID_TRAY_OPEN => emit_action(TrayAction::ShowWindow),
                ID_TRAY_ALERTS => emit_action(TrayAction::ShowAlerts),
                ID_TRAY_EXIT => {
                    let nid = NOTIFYICONDATAW {
                        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
                        hWnd: hwnd,
                        uID: 1,
                        ..Default::default()
                    };
                    let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
                    crate::etw::stop_etw_session();
                    emit_action(TrayAction::Quit);
                    let _ = PostMessageW(hwnd, WM_CLOSE, WPARAM(0), LPARAM(0));
                }
                _ => {}
            }
            LRESULT(0)
        }
        WM_CLOSE => {
            let _ = DestroyWindow(hwnd);
            LRESULT(0)
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            LRESULT(0)
        }
        _ => DefWindowProcW(hwnd, msg, wparam, lparam),
    }
}

unsafe fn show_context_menu(hwnd: HWND) {
    let Ok(hmenu) = CreatePopupMenu() else {
        return;
    };
    let open_w = to_wide_z("Открыть NetWatch");
    let alerts_w = to_wide_z("Открыть вкладку «Тревоги»");
    let exit_w = to_wide_z("Выход");

    let _ = AppendMenuW(hmenu, MF_STRING, ID_TRAY_OPEN, PCWSTR(open_w.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_STRING, ID_TRAY_ALERTS, PCWSTR(alerts_w.as_ptr()));
    let _ = AppendMenuW(hmenu, MF_SEPARATOR, 0, PCWSTR::null());
    let _ = AppendMenuW(hmenu, MF_STRING, ID_TRAY_EXIT, PCWSTR(exit_w.as_ptr()));

    let mut pt = POINT::default();
    let _ = GetCursorPos(&mut pt);
    let _ = SetForegroundWindow(hwnd);
    let _ = TrackPopupMenu(
        hmenu,
        TPM_BOTTOMALIGN | TPM_LEFTALIGN | TPM_RIGHTBUTTON,
        pt.x,
        pt.y,
        0,
        hwnd,
        None,
    );
    let _ = PostMessageW(hwnd, WM_NULL, WPARAM(0), LPARAM(0));
    let _ = DestroyMenu(hmenu);
}

fn emit_action(action: TrayAction) {
    if let Some(lock) = TRAY_SHARED.get() {
        if let Ok(guard) = lock.lock() {
            if let Some(shared) = guard.as_ref() {
                let _ = shared.action_tx.send(action);
                match action {
                    TrayAction::ShowWindow | TrayAction::ShowAlerts => {
                        shared
                            .egui_ctx
                            .send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        shared
                            .egui_ctx
                            .send_viewport_cmd(egui::ViewportCommand::Focus);
                    }
                    TrayAction::Quit => {
                        shared.really_quit.store(true, Ordering::SeqCst);
                        shared
                            .egui_ctx
                            .send_viewport_cmd(egui::ViewportCommand::Visible(true));
                        shared
                            .egui_ctx
                            .send_viewport_cmd(egui::ViewportCommand::Close);
                        std::thread::spawn(|| {
                            std::thread::sleep(Duration::from_millis(300));
                            std::process::exit(0);
                        });
                    }
                }
                shared.egui_ctx.request_repaint();
            }
        }
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn write_utf16_fixed(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let max_units = dst.len() - 1;
    let mut i = 0;
    for unit in text.encode_utf16() {
        if i >= max_units {
            break;
        }
        dst[i] = unit;
        i += 1;
    }
    dst[i] = 0;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_utf16_fixed_truncates_and_null_terminates() {
        let mut buf = [0xFFFFu16; 8];
        write_utf16_fixed(&mut buf, "Проверка длинной строки");
        assert_eq!(buf[7], 0);
        let decoded = String::from_utf16_lossy(&buf[..7]);
        assert_eq!(decoded, "Проверк");
    }
}
