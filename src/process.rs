use std::collections::HashMap;
use std::ffi::c_void;
use std::fs::File;
use std::io::Read;
use std::os::windows::ffi::OsStrExt;

use sha2::{Digest, Sha256};
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, GetLastError, HANDLE, HWND, INVALID_HANDLE_VALUE, MAX_PATH, TRUST_E_EXPLICIT_DISTRUST,
    TRUST_E_NOSIGNATURE, TRUST_E_SUBJECT_NOT_TRUSTED,
};
use windows::Win32::Security::WinTrust::{
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0,
    WINTRUST_DATA_PROVIDER_FLAGS, WINTRUST_DATA_UICONTEXT, WINTRUST_FILE_INFO, WTD_CHOICE_FILE,
    WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows::Win32::Security::{GetTokenInformation, TokenElevation, TOKEN_ELEVATION, TOKEN_QUERY};
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Threading::{
    GetCurrentProcess, OpenProcess, OpenProcessToken, QueryFullProcessImageNameW, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION,
};

use crate::models::SignatureStatus;

#[derive(Debug, Clone)]
pub struct RawProcessInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub exe_path: String,
    pub access_denied: bool,
}

/// Returns true if the current process runs with elevated administrator privileges.
pub fn is_elevated() -> bool {
    unsafe {
        let mut token = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token).is_err() {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION::default();
        let mut return_len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            Some(&mut elevation as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut return_len,
        )
        .is_ok();
        let _ = CloseHandle(token);
        ok && elevation.TokenIsElevated != 0
    }
}

/// Enumerates all running processes via ToolHelp32 and resolves executable paths.
pub fn enumerate_processes() -> HashMap<u32, RawProcessInfo> {
    let mut map = HashMap::new();
    unsafe {
        let Ok(snapshot) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return map;
        };

        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };

        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                let pid = entry.th32ProcessID;
                let ppid = entry.th32ParentProcessID;
                let name = utf16_null_to_string(&entry.szExeFile);
                let (exe_path, access_denied) = if pid == 0 || pid == 4 {
                    (String::new(), false)
                } else {
                    query_process_path(pid)
                };

                map.insert(
                    pid,
                    RawProcessInfo {
                        pid,
                        ppid,
                        name,
                        exe_path,
                        access_denied,
                    },
                );

                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }

        let _ = CloseHandle(snapshot);
    }
    map
}

fn query_process_path(pid: u32) -> (String, bool) {
    unsafe {
        let handle = match OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid) {
            Ok(h) => h,
            Err(_) => return (String::new(), true),
        };

        let mut buf = vec![0u16; MAX_PATH as usize * 2];
        let mut size = buf.len() as u32;
        let res = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut size,
        );
        let _ = CloseHandle(handle);

        if res.is_ok() && size > 0 {
            let path = String::from_utf16_lossy(&buf[..size as usize]);
            (path, false)
        } else {
            let err = GetLastError();
            (String::new(), err.0 == 5)
        }
    }
}

/// Verifies Authenticode signature of an executable file using WinVerifyTrust.
pub fn verify_signature(path: &str) -> SignatureStatus {
    if path.is_empty() || !std::path::Path::new(path).exists() {
        return SignatureStatus::Unknown;
    }

    let wide_path: Vec<u16> = std::ffi::OsStr::new(path)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let mut file_info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: PCWSTR(wide_path.as_ptr()),
        hFile: HANDLE::default(),
        pgKnownSubject: std::ptr::null_mut(),
    };

    let mut action_guid: GUID = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let mut trust_data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        pPolicyCallbackData: std::ptr::null_mut(),
        pSIPClientData: std::ptr::null_mut(),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 {
            pFile: &mut file_info,
        },
        dwStateAction: WTD_STATEACTION_VERIFY,
        hWVTStateData: HANDLE::default(),
        pwszURLReference: PWSTR::null(),
        dwProvFlags: WINTRUST_DATA_PROVIDER_FLAGS(0),
        dwUIContext: WINTRUST_DATA_UICONTEXT(0),
        pSignatureSettings: std::ptr::null_mut(),
    };

    let status = unsafe {
        WinVerifyTrust(
            HWND(INVALID_HANDLE_VALUE.0),
            &mut action_guid,
            &mut trust_data as *mut _ as *mut c_void,
        )
    };

    // Always close the WinVerifyTrust state handle to prevent leaks.
    trust_data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe {
        let _ = WinVerifyTrust(
            HWND(INVALID_HANDLE_VALUE.0),
            &mut action_guid,
            &mut trust_data as *mut _ as *mut c_void,
        );
    }

    if status == 0 {
        SignatureStatus::Valid
    } else if status == TRUST_E_NOSIGNATURE.0 {
        SignatureStatus::Unsigned
    } else if status == TRUST_E_EXPLICIT_DISTRUST.0 || status == TRUST_E_SUBJECT_NOT_TRUSTED.0 {
        SignatureStatus::Invalid
    } else {
        // Other codes (e.g. CERT_E_EXPIRED or CRYPT_E_SECURITY_SETTINGS)
        let unsigned_fallback = status as u32 == 0x800B0100;
        if unsigned_fallback {
            SignatureStatus::Unsigned
        } else {
            SignatureStatus::Invalid
        }
    }
}

/// Computes uppercase SHA-256 hex digest for a given file path.
pub fn compute_sha256(path: &str) -> Result<String, String> {
    let mut file = File::open(path).map_err(|e| format!("Не удалось открыть файл: {e}"))?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let read_bytes = file
            .read(&mut buffer)
            .map_err(|e| format!("Ошибка чтения файла: {e}"))?;
        if read_bytes == 0 {
            break;
        }
        hasher.update(&buffer[..read_bytes]);
    }
    Ok(hex::encode_upper(hasher.finalize()))
}

fn utf16_null_to_string(slice: &[u16]) -> String {
    let len = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..len])
}

/// Maps NT device prefixes (e.g. `\Device\HarddiskVolume3`) to DOS drive letters (`C:`).
pub fn build_dos_device_map() -> Vec<(String, String)> {
    let mut map = Vec::new();
    let mut buf = vec![0u16; 1024];
    for letter in b'A'..=b'Z' {
        let drive = format!("{}:", letter as char);
        let drive_w: Vec<u16> = std::ffi::OsStr::new(&drive)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect();
        let len = unsafe { QueryDosDeviceW(PCWSTR(drive_w.as_ptr()), Some(&mut buf)) };
        if len > 0 {
            let target = utf16_null_to_string(&buf[..(len as usize).min(buf.len())]);
            if !target.is_empty() {
                map.push((target.to_lowercase(), drive));
            }
        }
    }
    // Match longer device prefixes first so e.g. HarddiskVolume10 doesn't match HarddiskVolume1.
    map.sort_by_key(|a| std::cmp::Reverse(a.0.len()));
    map
}

/// Translates an NT kernel path (`\Device\HarddiskVolume3\...`) to a DOS path (`C:\...`).
pub fn nt_path_to_dos_path(nt_path: &str, map: &[(String, String)]) -> String {
    if let Some(rest) = nt_path.strip_prefix(r"\??\") {
        return rest.to_string();
    }
    let lower = nt_path.to_lowercase();
    for (dev_prefix, drive) in map {
        if lower.starts_with(dev_prefix) {
            let suffix = &nt_path[dev_prefix.len()..];
            if suffix.is_empty() || suffix.starts_with('\\') {
                return format!("{drive}{suffix}");
            }
        }
    }
    nt_path.to_string()
}
