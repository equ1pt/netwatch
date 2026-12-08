use std::net::{IpAddr, Ipv4Addr};
use std::os::windows::ffi::OsStrExt;
use std::sync::{Mutex, OnceLock};

use crossbeam_channel::Sender;
use windows::core::{GUID, PCWSTR, PWSTR};
use windows::Win32::Foundation::{ERROR_SUCCESS, INVALID_HANDLE_VALUE};
use windows::Win32::System::Diagnostics::Etw::{
    CloseTrace, ControlTraceW, EnableTraceEx2, OpenTraceW, ProcessTrace, StartTraceW,
    CONTROLTRACE_HANDLE, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_RECORD,
    EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_LOGFILEW_0,
    EVENT_TRACE_LOGFILEW_1, EVENT_TRACE_PROPERTIES, EVENT_TRACE_REAL_TIME_MODE,
    PROCESSTRACE_HANDLE, PROCESS_TRACE_MODE_EVENT_RECORD, PROCESS_TRACE_MODE_REAL_TIME,
    WNODE_FLAG_TRACED_GUID,
};

use crate::models::EtwStatus;
use crate::process::is_elevated;

const SESSION_NAME: &str = "NetWatchEtwSession";

// Microsoft-Windows-DNS-Client: {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D}
const DNS_CLIENT_GUID: GUID = GUID::from_u128(0x1C95126E_7EEA_49A9_A3FE_A378B03DDB4D);
// Microsoft-Windows-Kernel-Network: {7DD42A49-5329-4832-8DFD-43D979153A88}
const KERNEL_NETWORK_GUID: GUID = GUID::from_u128(0x7DD42A49_5329_4832_8DFD_43D979153A88);
// Microsoft-Windows-Kernel-Process: {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716}
const KERNEL_PROCESS_GUID: GUID = GUID::from_u128(0x22FB2CD6_0E7B_422B_A0C7_2FAD1FD0E716);
// Microsoft-Windows-Kernel-File: {EDD08927-9CC4-4E65-B970-C2560FB5C289}
const KERNEL_FILE_GUID: GUID = GUID::from_u128(0xEDD08927_9CC4_4E65_B970_C2560FB5C289);

const TRACE_LEVEL_INFORMATION: u8 = 4;
const PROCESS_KEYWORD: u64 = 0x10;
// Create (0x80) | Delete (0x200) | Rename (0x400) | CreateNewFile (0x800)
const FILE_KEYWORD: u64 = 0x0000_0000_0000_0E80;

#[derive(Debug, Clone)]
pub enum EtwEvent {
    DnsQuery {
        pid: u32,
        domain: String,
    },
    TcpConnect {
        pid: u32,
        remote_ip: IpAddr,
        remote_port: u16,
    },
    ProcessStart {
        pid: u32,
        ppid: u32,
    },
    FileActivity {
        pid: u32,
        action: &'static str,
        nt_path: String,
    },
}

static ETW_SENDER: OnceLock<Mutex<Option<Sender<EtwEvent>>>> = OnceLock::new();

pub struct EtwHandle {
    session_handle: CONTROLTRACE_HANDLE,
    trace_handle: PROCESSTRACE_HANDLE,
}

impl Drop for EtwHandle {
    fn drop(&mut self) {
        stop_session_by_name();
        unsafe {
            if self.trace_handle.Value != u64::MAX && self.trace_handle.Value != 0 {
                let _ = CloseTrace(self.trace_handle);
            }
        }
        let _ = self.session_handle;
        if let Some(lock) = ETW_SENDER.get() {
            if let Ok(mut guard) = lock.lock() {
                *guard = None;
            }
        }
    }
}

/// Starts a real-time ETW consumer if elevated; otherwise returns NeedsAdmin.
pub fn start_etw(sender: Sender<EtwEvent>) -> (EtwStatus, Option<EtwHandle>) {
    if !is_elevated() {
        return (EtwStatus::NeedsAdmin, None);
    }

    let lock = ETW_SENDER.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = lock.lock() {
        *guard = Some(sender);
    }

    // Ensure no stale session with the same name remains from an unclean exit.
    stop_session_by_name();

    let mut session_wide: Vec<u16> = std::ffi::OsStr::new(SESSION_NAME)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();

    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = props_size + session_wide.len() * 2 + 4;
    let mut prop_buf = vec![0u8; total_size];

    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total_size as u32;
    props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props.Wnode.ClientContext = 1; // QPC clock
    props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    props.LoggerNameOffset = props_size as u32;

    let mut session_handle = CONTROLTRACE_HANDLE::default();
    let start_err = unsafe {
        StartTraceW(
            &mut session_handle,
            PCWSTR(session_wide.as_ptr()),
            props as *mut EVENT_TRACE_PROPERTIES,
        )
    };
    if start_err != ERROR_SUCCESS {
        return (
            EtwStatus::Error(format!("StartTraceW: код {}", start_err.0)),
            None,
        );
    }

    let dns_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &DNS_CLIENT_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION,
            u64::MAX,
            0,
            0,
            None,
        )
    };
    if dns_err != ERROR_SUCCESS {
        stop_session_by_name();
        return (
            EtwStatus::Error(format!("EnableTraceEx2 (DNS): код {}", dns_err.0)),
            None,
        );
    }

    let net_err = unsafe {
        EnableTraceEx2(
            session_handle,
            &KERNEL_NETWORK_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION,
            u64::MAX,
            0,
            0,
            None,
        )
    };
    if net_err != ERROR_SUCCESS {
        stop_session_by_name();
        return (
            EtwStatus::Error(format!("EnableTraceEx2 (Network): код {}", net_err.0)),
            None,
        );
    }

    // Best-effort enable for process launch & file activity providers.
    unsafe {
        let _ = EnableTraceEx2(
            session_handle,
            &KERNEL_PROCESS_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION,
            PROCESS_KEYWORD,
            0,
            0,
            None,
        );
        let _ = EnableTraceEx2(
            session_handle,
            &KERNEL_FILE_GUID,
            EVENT_CONTROL_CODE_ENABLE_PROVIDER.0,
            TRACE_LEVEL_INFORMATION,
            FILE_KEYWORD,
            0,
            0,
            None,
        );
    }

    let mut logfile = EVENT_TRACE_LOGFILEW {
        LoggerName: PWSTR(session_wide.as_mut_ptr()),
        Anonymous1: EVENT_TRACE_LOGFILEW_0 {
            ProcessTraceMode: PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD,
        },
        Anonymous2: EVENT_TRACE_LOGFILEW_1 {
            EventRecordCallback: Some(event_record_callback),
        },
        ..Default::default()
    };

    let trace_handle = unsafe { OpenTraceW(&mut logfile) };
    if trace_handle.Value == u64::MAX || trace_handle.Value == 0 {
        stop_session_by_name();
        return (
            EtwStatus::Error("OpenTraceW вернул INVALID_PROCESSTRACE_HANDLE".to_string()),
            None,
        );
    }

    let handles = [trace_handle];
    std::thread::Builder::new()
        .name("etw-consumer".to_string())
        .spawn(move || unsafe {
            let _ = ProcessTrace(&handles, None, None);
        })
        .ok();

    let _ = INVALID_HANDLE_VALUE;
    (
        EtwStatus::Active,
        Some(EtwHandle {
            session_handle,
            trace_handle,
        }),
    )
}

pub fn stop_etw_session() {
    stop_session_by_name();
}

fn stop_session_by_name() {
    let session_wide: Vec<u16> = std::ffi::OsStr::new(SESSION_NAME)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let props_size = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
    let total_size = props_size + session_wide.len() * 2 + 4;
    let mut prop_buf = vec![0u8; total_size];

    let props = unsafe { &mut *(prop_buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) };
    props.Wnode.BufferSize = total_size as u32;
    props.LoggerNameOffset = props_size as u32;

    unsafe {
        let _ = ControlTraceW(
            CONTROLTRACE_HANDLE::default(),
            PCWSTR(session_wide.as_ptr()),
            props as *mut EVENT_TRACE_PROPERTIES,
            EVENT_TRACE_CONTROL_STOP,
        );
    }
}

unsafe extern "system" fn event_record_callback(record: *mut EVENT_RECORD) {
    if record.is_null() {
        return;
    }
    let rec = &*record;
    let header = &rec.EventHeader;
    let provider = header.ProviderId;
    let event_id = header.EventDescriptor.Id;
    let data_len = rec.UserDataLength as usize;
    if rec.UserData.is_null() || data_len == 0 {
        return;
    }
    let user_data = std::slice::from_raw_parts(rec.UserData as *const u8, data_len);

    let event = if provider == DNS_CLIENT_GUID {
        parse_dns_event(header.ProcessId, event_id, user_data)
    } else if provider == KERNEL_NETWORK_GUID {
        parse_network_event(header.ProcessId, event_id, user_data)
    } else if provider == KERNEL_PROCESS_GUID {
        parse_process_event(header.ProcessId, event_id, user_data)
    } else if provider == KERNEL_FILE_GUID {
        parse_file_event(header.ProcessId, event_id, user_data)
    } else {
        None
    };

    if let Some(ev) = event {
        if let Some(lock) = ETW_SENDER.get() {
            if let Ok(guard) = lock.try_lock() {
                if let Some(tx) = guard.as_ref() {
                    let _ = tx.try_send(ev);
                }
            }
        }
    }
}

fn parse_dns_event(header_pid: u32, event_id: u16, data: &[u8]) -> Option<EtwEvent> {
    if event_id != 3006 && event_id != 3008 {
        return None;
    }
    let domain = read_utf16_z(data)?;
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    Some(EtwEvent::DnsQuery {
        pid: header_pid,
        domain: trimmed.to_string(),
    })
}

fn parse_network_event(header_pid: u32, event_id: u16, data: &[u8]) -> Option<EtwEvent> {
    // 12 = TcpConnect (IPv4), 10 = TcpSend (IPv4)
    if (event_id != 12 && event_id != 10) || data.len() < 20 {
        return None;
    }
    let ev_pid = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let pid = if ev_pid != 0 { ev_pid } else { header_pid };
    let ip = Ipv4Addr::new(data[8], data[9], data[10], data[11]);
    let port = u16::from_be_bytes([data[16], data[17]]);
    if ip.is_unspecified() || port == 0 {
        return None;
    }
    Some(EtwEvent::TcpConnect {
        pid,
        remote_ip: IpAddr::V4(ip),
        remote_port: port,
    })
}

pub fn parse_process_event(header_pid: u32, event_id: u16, data: &[u8]) -> Option<EtwEvent> {
    // Event ID 1 = ProcessStart: ProcessID (u32 @ 0..4), ParentProcessID (u32 @ 12..16)
    if event_id != 1 || data.len() < 16 {
        return None;
    }
    let pid = u32::from_le_bytes(data[0..4].try_into().ok()?);
    let ppid = u32::from_le_bytes(data[12..16].try_into().ok()?);
    if pid == 0 {
        return None;
    }
    let parent = if ppid != 0 { ppid } else { header_pid };
    Some(EtwEvent::ProcessStart { pid, ppid: parent })
}

pub fn parse_file_event(header_pid: u32, event_id: u16, data: &[u8]) -> Option<EtwEvent> {
    let action = match event_id {
        12 => "Открытие/создание",
        26 => "Удаление",
        27 => "Переименование",
        30 => "Создание файла",
        _ => return None,
    };

    if header_pid == 0 || data.len() < 24 {
        return None;
    }

    // Scan aligned UTF-16LE payload from offset 16 for "\Device\" or "\??\".
    let device_marker: [u8; 16] = [
        b'\\', 0, b'D', 0, b'e', 0, b'v', 0, b'i', 0, b'c', 0, b'e', 0, b'\\', 0,
    ];
    let dos_marker: [u8; 8] = [b'\\', 0, b'?', 0, b'?', 0, b'\\', 0];

    let start = find_utf16_marker(data, 16, &device_marker)
        .or_else(|| find_utf16_marker(data, 16, &dos_marker))?;

    let nt_path = read_utf16_z(&data[start..])?;
    if nt_path.len() < 4 {
        return None;
    }

    Some(EtwEvent::FileActivity {
        pid: header_pid,
        action,
        nt_path,
    })
}

fn find_utf16_marker(data: &[u8], start_offset: usize, marker: &[u8]) -> Option<usize> {
    if data.len() < start_offset + marker.len() {
        return None;
    }
    let mut i = start_offset;
    while i + marker.len() <= data.len() {
        if &data[i..i + marker.len()] == marker {
            return Some(i);
        }
        i += 2;
    }
    None
}

fn read_utf16_z(bytes: &[u8]) -> Option<String> {
    if bytes.len() < 2 {
        return None;
    }
    let mut u16s = Vec::with_capacity(64);
    for chunk in bytes.as_chunks::<2>().0 {
        let code = u16::from_le_bytes([chunk[0], chunk[1]]);
        if code == 0 {
            break;
        }
        u16s.push(code);
        if u16s.len() >= 256 {
            break;
        }
    }
    if u16s.is_empty() {
        None
    } else {
        Some(String::from_utf16_lossy(&u16s))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_process_start_extracts_pid_and_ppid() {
        let mut data = vec![0u8; 24];
        data[0..4].copy_from_slice(&4321u32.to_le_bytes());
        data[12..16].copy_from_slice(&1234u32.to_le_bytes());

        let ev = parse_process_event(999, 1, &data).expect("should parse ProcessStart");
        match ev {
            EtwEvent::ProcessStart { pid, ppid } => {
                assert_eq!(pid, 4321);
                assert_eq!(ppid, 1234);
            }
            _ => panic!("unexpected event variant"),
        }
    }

    #[test]
    fn parse_file_event_extracts_utf16_device_path() {
        let mut data = vec![0u8; 32];
        let path_w: Vec<u16> = r"\Device\HarddiskVolume3\Users\user\Desktop\secret.txt"
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        for w in path_w {
            data.extend_from_slice(&w.to_le_bytes());
        }

        let ev = parse_file_event(777, 12, &data).expect("should parse FileActivity");
        match ev {
            EtwEvent::FileActivity {
                pid,
                action,
                nt_path,
            } => {
                assert_eq!(pid, 777);
                assert_eq!(action, "Открытие/создание");
                assert_eq!(
                    nt_path,
                    r"\Device\HarddiskVolume3\Users\user\Desktop\secret.txt"
                );
            }
            _ => panic!("unexpected event variant"),
        }
    }
}
