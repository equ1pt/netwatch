use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct WhitelistConfig {
    #[serde(default)]
    pub trusted_processes: Vec<String>,
    #[serde(default)]
    pub trusted_paths: Vec<String>,
}

impl WhitelistConfig {
    pub fn is_process_trusted(&self, name: &str, exe_path: &str) -> bool {
        let name_l = name.trim().to_lowercase();
        let path_l = exe_path.trim().to_lowercase();
        self.trusted_processes.iter().any(|entry| {
            let e = entry.trim().to_lowercase();
            if e.is_empty() {
                return false;
            }
            (!name_l.is_empty() && name_l == e)
                || (!path_l.is_empty() && (path_l == e || path_l.starts_with(&e)))
        })
    }

    pub fn is_path_trusted(&self, path: &str) -> bool {
        let path_l = path.trim().to_lowercase();
        if path_l.is_empty() {
            return false;
        }
        self.trusted_paths.iter().any(|entry| {
            let e = entry.trim().to_lowercase();
            !e.is_empty() && (path_l == e || path_l.starts_with(&e))
        })
    }

    pub fn add_trusted_process(&mut self, entry: String) -> bool {
        let trimmed = entry.trim().to_string();
        if trimmed.is_empty()
            || self
                .trusted_processes
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&trimmed))
        {
            return false;
        }
        self.trusted_processes.push(trimmed);
        true
    }

    pub fn add_trusted_path(&mut self, entry: String) -> bool {
        let trimmed = entry.trim().to_string();
        if trimmed.is_empty()
            || self
                .trusted_paths
                .iter()
                .any(|x| x.eq_ignore_ascii_case(&trimmed))
        {
            return false;
        }
        self.trusted_paths.push(trimmed);
        true
    }

    pub fn remove_trusted_process(&mut self, idx: usize) {
        if idx < self.trusted_processes.len() {
            self.trusted_processes.remove(idx);
        }
    }

    pub fn remove_trusted_path(&mut self, idx: usize) {
        if idx < self.trusted_paths.len() {
            self.trusted_paths.remove(idx);
        }
    }
}

pub fn folder_prefix_for_path(path: &str) -> String {
    let trimmed = path.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.ends_with('\\') || trimmed.ends_with('/') {
        return trimmed.to_string();
    }
    if let Some(pos) = trimmed.rfind(['\\', '/']) {
        format!("{}\\", &trimmed[..pos])
    } else {
        trimmed.to_string()
    }
}

fn whitelist_file_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("NetWatch").join("whitelist.json"))
}

pub fn load_whitelist() -> WhitelistConfig {
    whitelist_file_path()
        .and_then(|p| fs::read_to_string(p).ok())
        .and_then(|txt| serde_json::from_str::<WhitelistConfig>(&txt).ok())
        .unwrap_or_default()
}

pub fn save_whitelist(cfg: &WhitelistConfig) -> Result<(), String> {
    let path = whitelist_file_path()
        .ok_or_else(|| "Не найдена переменная APPDATA".to_string())?;
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir)
            .map_err(|e| format!("Не удалось создать папку настроек: {e}"))?;
    }
    let json = serde_json::to_string_pretty(cfg)
        .map_err(|e| format!("Ошибка сериализации белого списка: {e}"))?;
    fs::write(path, json).map_err(|e| format!("Не удалось сохранить whitelist.json: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_trusted_process_by_name_or_path() {
        let mut wl = WhitelistConfig::default();
        assert!(wl.add_trusted_process("javaw.exe".to_string()));
        assert!(!wl.add_trusted_process("JAVAW.EXE".to_string())); // deduplicated
        assert!(wl.add_trusted_process(r"C:\Apps\MyTool\tool.exe".to_string()));

        assert!(wl.is_process_trusted("JavaW.exe", ""));
        assert!(wl.is_process_trusted("tool.exe", r"c:\apps\mytool\tool.exe"));
        assert!(!wl.is_process_trusted("evil.exe", r"C:\Temp\evil.exe"));
    }

    #[test]
    fn matches_trusted_path_prefix_case_insensitive() {
        let mut wl = WhitelistConfig::default();
        wl.add_trusted_path(r"C:\Users\Alice\Scripts\".to_string());

        assert!(wl.is_path_trusted(r"c:\users\alice\scripts\helper.cmd"));
        assert!(!wl.is_path_trusted(r"C:\Users\Alice\Downloads\dropper.cmd"));
    }

    #[test]
    fn extracts_folder_prefix_cleanly() {
        assert_eq!(
            folder_prefix_for_path(r"C:\Users\Alice\Scripts\helper.cmd"),
            r"C:\Users\Alice\Scripts\"
        );
        assert_eq!(
            folder_prefix_for_path(r"C:\Program Files\KeePassXC\"),
            r"C:\Program Files\KeePassXC\"
        );
    }
}
