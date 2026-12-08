use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};

use crate::models::LaunchHistoryEntry;

pub const MAX_HISTORY_ENTRIES: usize = 2000;
const COMPACT_THRESHOLD: usize = 2500;

pub fn history_file_path() -> Option<PathBuf> {
    std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("NetWatch").join("launch_history.jsonl"))
}

pub fn load_launch_history() -> Vec<LaunchHistoryEntry> {
    let Some(path) = history_file_path() else {
        return Vec::new();
    };
    load_from_path(&path, MAX_HISTORY_ENTRIES)
}

pub fn append_launch_entry(entry: &LaunchHistoryEntry) {
    let Some(path) = history_file_path() else {
        return;
    };
    let _ = append_to_path(&path, entry);
}

pub fn clear_launch_history() -> Result<(), String> {
    let Some(path) = history_file_path() else {
        return Ok(());
    };
    if path.exists() {
        fs::write(&path, "").map_err(|e| format!("Не удалось очистить историю запусков: {e}"))?;
    }
    Ok(())
}

pub fn load_from_path(path: &Path, max_keep: usize) -> Vec<LaunchHistoryEntry> {
    let Ok(file) = fs::File::open(path) else {
        return Vec::new();
    };
    let reader = BufReader::new(file);
    let mut all = Vec::new();
    for line in reader.lines().map_while(Result::ok) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(entry) = serde_json::from_str::<LaunchHistoryEntry>(trimmed) {
            all.push(entry);
        }
    }

    if all.len() > COMPACT_THRESHOLD && max_keep > 0 {
        let start = all.len().saturating_sub(max_keep);
        let kept = &all[start..];
        let mut rewritten = String::new();
        for item in kept {
            if let Ok(line) = serde_json::to_string(item) {
                rewritten.push_str(&line);
                rewritten.push('\n');
            }
        }
        let _ = fs::write(path, rewritten);
        all = kept.to_vec();
    } else if max_keep > 0 && all.len() > max_keep {
        let start = all.len() - max_keep;
        all = all.split_off(start);
    }

    // Newest entries first for display.
    all.reverse();
    all
}

pub fn append_to_path(path: &Path, entry: &LaunchHistoryEntry) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("Не удалось создать папку истории: {e}"))?;
    }
    let json = serde_json::to_string(entry)
        .map_err(|e| format!("Ошибка сериализации записи истории: {e}"))?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("Не удалось открыть файл истории: {e}"))?;
    writeln!(file, "{json}").map_err(|e| format!("Ошибка записи истории: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_entry(idx: u32) -> LaunchHistoryEntry {
        LaunchHistoryEntry {
            timestamp: format!("2026-12-07 01:00:{:02}", idx % 60),
            parent_pid: 100 + idx,
            parent_name: "explorer.exe".to_string(),
            parent_path: r"C:\Windows\explorer.exe".to_string(),
            child_pid: 1000 + idx,
            child_name: format!("app_{idx}.exe"),
            child_path: format!(r"C:\Apps\app_{idx}.exe"),
            is_sensitive: idx.is_multiple_of(2),
        }
    }

    #[test]
    fn roundtrip_and_reverse_order() {
        let dir = std::env::temp_dir().join(format!("netwatch_hist_test1_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("launch_history.jsonl");

        append_to_path(&path, &sample_entry(1)).unwrap();
        append_to_path(&path, &sample_entry(2)).unwrap();
        append_to_path(&path, &sample_entry(3)).unwrap();

        let loaded = load_from_path(&path, 100);
        assert_eq!(loaded.len(), 3);
        assert_eq!(loaded[0].child_name, "app_3.exe");
        assert_eq!(loaded[1].child_name, "app_2.exe");
        assert_eq!(loaded[2].child_name, "app_1.exe");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn compacts_when_over_limit() {
        let dir = std::env::temp_dir().join(format!("netwatch_hist_test2_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("launch_history.jsonl");

        for i in 0..2550u32 {
            append_to_path(&path, &sample_entry(i)).unwrap();
        }

        let loaded = load_from_path(&path, 50);
        assert_eq!(loaded.len(), 50);
        assert_eq!(loaded[0].child_name, "app_2549.exe");
        assert_eq!(loaded[49].child_name, "app_2500.exe");

        // Verify disk file itself was compacted down to 50 lines.
        let line_count = fs::read_to_string(&path).unwrap().lines().count();
        assert_eq!(line_count, 50);

        let _ = fs::remove_dir_all(&dir);
    }
}
