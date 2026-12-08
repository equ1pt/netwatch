use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::fs;
use std::os::windows::ffi::OsStrExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use chrono::Local;
use crossbeam_channel::{unbounded, Sender};
use serde::{Deserialize, Serialize};
use windows::core::PCWSTR;
use windows::Win32::Networking::WinHttp::{
    WinHttpCloseHandle, WinHttpConnect, WinHttpOpen, WinHttpOpenRequest, WinHttpQueryDataAvailable,
    WinHttpQueryHeaders, WinHttpReadData, WinHttpReceiveResponse, WinHttpSendRequest,
    WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, WINHTTP_FLAG_SECURE, WINHTTP_QUERY_FLAG_NUMBER,
    WINHTTP_QUERY_STATUS_CODE,
};

use crate::tray::TrayController;

const AUTO_RATE_LIMIT: Duration = Duration::from_secs(16);

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VtVerdict {
    pub malicious: u32,
    pub suspicious: u32,
    pub harmless: u32,
    pub undetected: u32,
    pub label: Option<String>,
    pub checked_at: String,
}

impl VtVerdict {
    pub fn total(&self) -> u32 {
        self.malicious + self.suspicious + self.harmless + self.undetected
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum VtCacheEntry {
    Found(VtVerdict),
    NotFound,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtLookupState {
    Pending,
    Found(VtVerdict),
    NotFound,
    Error(String),
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VtConfig {
    #[serde(default)]
    pub api_key: String,
    #[serde(default)]
    pub auto_check_suspicious: bool,
    #[serde(default = "default_true")]
    pub minimize_to_tray: bool,
    #[serde(default = "default_true")]
    pub notifications_enabled: bool,
    #[serde(default = "default_true")]
    pub sound_alerts_enabled: bool,
}

impl Default for VtConfig {
    fn default() -> Self {
        Self {
            api_key: String::new(),
            auto_check_suspicious: false,
            minimize_to_tray: true,
            notifications_enabled: true,
            sound_alerts_enabled: true,
        }
    }
}

#[derive(Debug, Clone)]
enum VtTarget {
    File(String),
    Ip(String),
}

#[derive(Debug, Clone)]
struct VtRequest {
    key: String,
    target: VtTarget,
    priority: bool,
}

pub struct VtClient {
    results: Arc<Mutex<HashMap<String, VtLookupState>>>,
    api_key: Arc<Mutex<String>>,
    tx: Sender<VtRequest>,
}

impl VtClient {
    pub fn new(
        ctx: egui::Context,
        initial_api_key: String,
        tray: Arc<TrayController>,
        notify_enabled: Arc<AtomicBool>,
        sound_enabled: Arc<AtomicBool>,
    ) -> Self {
        let disk_cache = load_cache();
        let mut initial_results = HashMap::with_capacity(disk_cache.len());
        for (k, v) in disk_cache {
            let state = match v {
                VtCacheEntry::Found(verdict) => VtLookupState::Found(verdict),
                VtCacheEntry::NotFound => VtLookupState::NotFound,
            };
            initial_results.insert(k, state);
        }

        let results = Arc::new(Mutex::new(initial_results));
        let api_key = Arc::new(Mutex::new(initial_api_key));
        let (tx, rx) = unbounded::<VtRequest>();

        let results_bg = Arc::clone(&results);
        let api_key_bg = Arc::clone(&api_key);

        std::thread::Builder::new()
            .name("netwatch-vt-worker".to_string())
            .spawn(move || {
                let mut priority_q: VecDeque<VtRequest> = VecDeque::new();
                let mut auto_q: VecDeque<VtRequest> = VecDeque::new();
                let mut last_auto_req: Option<Instant> = None;

                loop {
                    // Wait for incoming requests if queues are empty.
                    if priority_q.is_empty() && auto_q.is_empty() {
                        match rx.recv() {
                            Ok(req) => enqueue_req(&mut priority_q, &mut auto_q, req),
                            Err(_) => break,
                        }
                    }

                    // Drain all queued messages non-blockingly so priority requests jump ahead.
                    while let Ok(req) = rx.try_recv() {
                        enqueue_req(&mut priority_q, &mut auto_q, req);
                    }

                    let next_req = if let Some(req) = priority_q.pop_front() {
                        Some(req)
                    } else if let Some(req) = auto_q.front() {
                        let wait_needed = last_auto_req
                            .and_then(|prev| AUTO_RATE_LIMIT.checked_sub(prev.elapsed()));
                        if let Some(wait) = wait_needed {
                            // Sleep briefly so new priority requests are still responsive.
                            let slice = wait.min(Duration::from_millis(250));
                            std::thread::sleep(slice);
                            None
                        } else {
                            let req = req.clone();
                            auto_q.pop_front();
                            last_auto_req = Some(Instant::now());
                            Some(req)
                        }
                    } else {
                        None
                    };

                    let Some(req) = next_req else {
                        continue;
                    };

                    let key_str = api_key_bg
                        .lock()
                        .map(|g| g.trim().to_string())
                        .unwrap_or_default();

                    if key_str.is_empty() {
                        set_state(
                            &results_bg,
                            &req.key,
                            VtLookupState::Error("Не задан API-ключ VirusTotal".to_string()),
                        );
                        ctx.request_repaint();
                        continue;
                    }

                    let api_path = match &req.target {
                        VtTarget::File(sha256) => format!("/api/v3/files/{sha256}"),
                        VtTarget::Ip(ip) => format!("/api/v3/ip_addresses/{ip}"),
                    };

                    let outcome = query_vt_api(&api_path, &key_str);
                    if let VtLookupState::Found(v) = &outcome {
                        if v.malicious > 0 {
                            let label_suffix = v
                                .label
                                .as_deref()
                                .map(|l| format!(" — {l}"))
                                .unwrap_or_default();
                            let msg = format!(
                                "{}/{} детектов{}",
                                v.malicious,
                                v.total(),
                                label_suffix
                            );
                            let n_on = notify_enabled.load(Ordering::Relaxed);
                            let s_on = sound_enabled.load(Ordering::Relaxed);
                            if n_on {
                                tray.notify("VirusTotal: обнаружена угроза", &msg, true, s_on);
                            } else if s_on {
                                tray.play_sound(true);
                            }
                        }
                    }
                    if let Some(cache_entry) = match &outcome {
                        VtLookupState::Found(v) => Some(VtCacheEntry::Found(v.clone())),
                        VtLookupState::NotFound => Some(VtCacheEntry::NotFound),
                        _ => None,
                    } {
                        persist_cache_entry(&req.key, cache_entry);
                    }

                    set_state(&results_bg, &req.key, outcome);
                    ctx.request_repaint();
                }
            })
            .expect("Failed to spawn VT worker thread");

        Self {
            results,
            api_key,
            tx,
        }
    }

    pub fn set_api_key(&self, key: String) {
        if let Ok(mut guard) = self.api_key.lock() {
            *guard = key.trim().to_string();
        }
    }

    pub fn has_api_key(&self) -> bool {
        self.api_key
            .lock()
            .map(|g| !g.trim().is_empty())
            .unwrap_or(false)
    }

    pub fn get_file_state(&self, sha256: &str) -> Option<VtLookupState> {
        let key = format!("file:{}", sha256.to_uppercase());
        self.results.lock().ok()?.get(&key).cloned()
    }

    pub fn get_ip_state(&self, ip: &str) -> Option<VtLookupState> {
        let key = format!("ip:{ip}");
        self.results.lock().ok()?.get(&key).cloned()
    }

    pub fn cached_count(&self) -> usize {
        self.results
            .lock()
            .map(|m| {
                m.values()
                    .filter(|v| matches!(v, VtLookupState::Found(_) | VtLookupState::NotFound))
                    .count()
            })
            .unwrap_or(0)
    }

    pub fn clear_cache(&self) {
        if let Ok(mut guard) = self.results.lock() {
            guard.clear();
        }
        let _ = save_cache(&HashMap::new());
    }

    pub fn request_file(&self, sha256: String, priority: bool) {
        let normalized = sha256.trim().to_uppercase();
        if normalized.is_empty() {
            return;
        }
        let key = format!("file:{normalized}");
        self.enqueue(key, VtTarget::File(normalized), priority);
    }

    pub fn request_ip(&self, ip: String, priority: bool) {
        let normalized = ip.trim().to_string();
        if normalized.is_empty() {
            return;
        }
        let key = format!("ip:{normalized}");
        self.enqueue(key, VtTarget::Ip(normalized), priority);
    }

    fn enqueue(&self, key: String, target: VtTarget, priority: bool) {
        let Ok(mut guard) = self.results.lock() else {
            return;
        };
        if let Some(existing) = guard.get(&key) {
            match existing {
                VtLookupState::Pending | VtLookupState::Found(_) | VtLookupState::NotFound => return,
                VtLookupState::Error(_) if !priority => return,
                VtLookupState::Error(_) => {}
            }
        }
        guard.insert(key.clone(), VtLookupState::Pending);
        drop(guard);

        let _ = self.tx.send(VtRequest {
            key,
            target,
            priority,
        });
    }
}

fn enqueue_req(
    priority_q: &mut VecDeque<VtRequest>,
    auto_q: &mut VecDeque<VtRequest>,
    req: VtRequest,
) {
    if req.priority {
        priority_q.push_back(req);
    } else {
        auto_q.push_back(req);
    }
}

fn set_state(
    results: &Arc<Mutex<HashMap<String, VtLookupState>>>,
    key: &str,
    state: VtLookupState,
) {
    if let Ok(mut guard) = results.lock() {
        guard.insert(key.to_string(), state);
    }
}

fn app_data_dir() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("NetWatch"))
}

pub fn load_config() -> VtConfig {
    let mut cfg = app_data_dir()
        .map(|d| d.join("config.json"))
        .and_then(|path| fs::read_to_string(path).ok())
        .and_then(|txt| serde_json::from_str::<VtConfig>(&txt).ok())
        .unwrap_or_default();

    if cfg.api_key.trim().is_empty() {
        if let Ok(env_key) = std::env::var("VT_API_KEY") {
            cfg.api_key = env_key.trim().to_string();
        }
    }
    cfg
}

pub fn save_config(cfg: &VtConfig) -> Result<(), String> {
    let dir = app_data_dir().ok_or_else(|| "Не найдена переменная APPDATA".to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку настроек: {e}"))?;
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Ошибка сериализации настроек: {e}"))?;
    fs::write(dir.join("config.json"), json)
        .map_err(|e| format!("Не удалось сохранить config.json: {e}"))
}

pub fn load_cache() -> HashMap<String, VtCacheEntry> {
    app_data_dir()
        .map(|d| d.join("vt_cache.json"))
        .and_then(|path| fs::read_to_string(path).ok())
        .and_then(|txt| serde_json::from_str::<HashMap<String, VtCacheEntry>>(&txt).ok())
        .unwrap_or_default()
}

pub fn save_cache(cache: &HashMap<String, VtCacheEntry>) -> Result<(), String> {
    let dir = app_data_dir().ok_or_else(|| "Не найдена переменная APPDATA".to_string())?;
    fs::create_dir_all(&dir).map_err(|e| format!("Не удалось создать папку кэша: {e}"))?;
    let json =
        serde_json::to_string(cache).map_err(|e| format!("Ошибка сериализации кэша: {e}"))?;
    fs::write(dir.join("vt_cache.json"), json)
        .map_err(|e| format!("Не удалось сохранить vt_cache.json: {e}"))
}

fn persist_cache_entry(key: &str, entry: VtCacheEntry) {
    let mut disk = load_cache();
    disk.insert(key.to_string(), entry);
    // Keep cache bounded so disk JSON stays compact.
    if disk.len() > 2000 {
        let keys_to_drop: Vec<String> = disk.keys().take(disk.len() - 1800).cloned().collect();
        for k in keys_to_drop {
            disk.remove(&k);
        }
    }
    let _ = save_cache(&disk);
}

fn query_vt_api(api_path: &str, api_key: &str) -> VtLookupState {
    match winhttp_get_json("www.virustotal.com", api_path, api_key) {
        Ok((200, body)) => match parse_vt_response(&body) {
            Ok(verdict) => VtLookupState::Found(verdict),
            Err(e) => VtLookupState::Error(e),
        },
        Ok((404, _)) => VtLookupState::NotFound,
        Ok((401, _)) | Ok((403, _)) => {
            VtLookupState::Error("Неверный API-ключ VT".to_string())
        }
        Ok((429, _)) => {
            VtLookupState::Error("Превышен лимит запросов VT (4/мин)".to_string())
        }
        Ok((code, _)) => VtLookupState::Error(format!("HTTP {code}")),
        Err(e) => VtLookupState::Error(e),
    }
}

fn to_wide_z(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn winhttp_get_json(host: &str, path: &str, api_key: &str) -> Result<(u32, String), String> {
    let agent_w = to_wide_z("NetWatch/0.1");
    let host_w = to_wide_z(host);
    let verb_w = to_wide_z("GET");
    let path_w = to_wide_z(path);
    let headers_str = format!("x-apikey: {api_key}\r\nAccept: application/json\r\n");
    let headers_w: Vec<u16> = std::ffi::OsStr::new(&headers_str).encode_wide().collect();

    unsafe {
        let session = WinHttpOpen(
            PCWSTR(agent_w.as_ptr()),
            WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
            PCWSTR::null(),
            PCWSTR::null(),
            0,
        );
        if session.is_null() {
            return Err("WinHttpOpen не удался".to_string());
        }

        let connect = WinHttpConnect(session, PCWSTR(host_w.as_ptr()), 443, 0);
        if connect.is_null() {
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpConnect не удался".to_string());
        }

        let request = WinHttpOpenRequest(
            connect,
            PCWSTR(verb_w.as_ptr()),
            PCWSTR(path_w.as_ptr()),
            PCWSTR::null(),
            PCWSTR::null(),
            std::ptr::null(),
            WINHTTP_FLAG_SECURE,
        );
        if request.is_null() {
            let _ = WinHttpCloseHandle(connect);
            let _ = WinHttpCloseHandle(session);
            return Err("WinHttpOpenRequest не удался".to_string());
        }

        let result = (|| -> Result<(u32, String), String> {
            WinHttpSendRequest(request, Some(&headers_w), None, 0, 0, 0)
                .map_err(|e| format!("Ошибка отправки запроса: {e}"))?;

            WinHttpReceiveResponse(request, std::ptr::null_mut())
                .map_err(|e| format!("Ошибка ответа сервера: {e}"))?;

            let mut status_code: u32 = 0;
            let mut status_size = std::mem::size_of::<u32>() as u32;
            let mut index: u32 = 0;
            WinHttpQueryHeaders(
                request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                PCWSTR::null(),
                Some(&mut status_code as *mut _ as *mut c_void),
                &mut status_size,
                &mut index,
            )
            .map_err(|e| format!("Ошибка чтения HTTP-статуса: {e}"))?;

            let mut body_bytes = Vec::new();
            loop {
                let mut avail: u32 = 0;
                WinHttpQueryDataAvailable(request, &mut avail)
                    .map_err(|e| format!("Ошибка чтения размера ответа: {e}"))?;
                if avail == 0 {
                    break;
                }
                let mut chunk = vec![0u8; avail as usize];
                let mut read: u32 = 0;
                WinHttpReadData(
                    request,
                    chunk.as_mut_ptr() as *mut c_void,
                    avail,
                    &mut read,
                )
                .map_err(|e| format!("Ошибка чтения тела ответа: {e}"))?;
                if read == 0 {
                    break;
                }
                body_bytes.extend_from_slice(&chunk[..read as usize]);
                if body_bytes.len() > 2 * 1024 * 1024 {
                    break;
                }
            }

            let body = String::from_utf8_lossy(&body_bytes).into_owned();
            Ok((status_code, body))
        })();

        let _ = WinHttpCloseHandle(request);
        let _ = WinHttpCloseHandle(connect);
        let _ = WinHttpCloseHandle(session);
        result
    }
}

pub fn parse_vt_response(body: &str) -> Result<VtVerdict, String> {
    let v: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("Некорректный JSON VT: {e}"))?;

    let attrs = v
        .get("data")
        .and_then(|d| d.get("attributes"))
        .ok_or_else(|| "В ответе VT отсутствует data.attributes".to_string())?;

    let stats = attrs
        .get("last_analysis_stats")
        .ok_or_else(|| "В ответе VT отсутствует last_analysis_stats".to_string())?;

    let malicious = stats.get("malicious").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let suspicious = stats
        .get("suspicious")
        .and_then(|x| x.as_u64())
        .unwrap_or(0) as u32;
    let harmless = stats.get("harmless").and_then(|x| x.as_u64()).unwrap_or(0) as u32;
    let undetected = stats
        .get("undetected")
        .and_then(|x| x.as_u64())
        .unwrap_or(0) as u32;

    let label = attrs
        .get("popular_threat_classification")
        .and_then(|c| c.get("suggested_threat_label"))
        .and_then(|s| s.as_str())
        .map(str::to_string)
        .or_else(|| {
            attrs
                .get("as_owner")
                .and_then(|s| s.as_str())
                .map(str::to_string)
        });

    Ok(VtVerdict {
        malicious,
        suspicious,
        harmless,
        undetected,
        label,
        checked_at: Local::now().format("%Y-%m-%d %H:%M").to_string(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_malicious_file_json() {
        let json = r#"{
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 14,
                        "suspicious": 2,
                        "harmless": 0,
                        "undetected": 56
                    },
                    "popular_threat_classification": {
                        "suggested_threat_label": "trojan.stealer/redline"
                    }
                }
            }
        }"#;

        let verdict = parse_vt_response(json).expect("should parse malicious file JSON");
        assert_eq!(verdict.malicious, 14);
        assert_eq!(verdict.suspicious, 2);
        assert_eq!(verdict.harmless, 0);
        assert_eq!(verdict.undetected, 56);
        assert_eq!(verdict.total(), 72);
        assert_eq!(
            verdict.label.as_deref(),
            Some("trojan.stealer/redline")
        );
    }

    #[test]
    fn parse_clean_ip_json() {
        let json = r#"{
            "data": {
                "attributes": {
                    "last_analysis_stats": {
                        "malicious": 0,
                        "suspicious": 0,
                        "harmless": 65,
                        "undetected": 28
                    },
                    "as_owner": "GOOGLE"
                }
            }
        }"#;

        let verdict = parse_vt_response(json).expect("should parse clean IP JSON");
        assert_eq!(verdict.malicious, 0);
        assert_eq!(verdict.harmless, 65);
        assert_eq!(verdict.undetected, 28);
        assert_eq!(verdict.total(), 93);
        assert_eq!(verdict.label.as_deref(), Some("GOOGLE"));
    }

    #[test]
    fn parse_invalid_json_returns_error() {
        assert!(parse_vt_response("not json").is_err());
        assert!(parse_vt_response(r#"{"data":{}}"#).is_err());
    }
}
