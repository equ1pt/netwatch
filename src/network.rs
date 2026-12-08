use std::ffi::c_void;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use windows::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCP6TABLE_OWNER_PID,
    MIB_TCPROW_OWNER_PID, MIB_TCPTABLE_OWNER_PID, MIB_UDP6ROW_OWNER_PID, MIB_UDP6TABLE_OWNER_PID,
    MIB_UDPROW_OWNER_PID, MIB_UDPTABLE_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};

use crate::models::Protocol;

#[derive(Debug, Clone)]
pub struct RawConnection {
    pub proto: Protocol,
    pub local_ip: IpAddr,
    pub local_port: u16,
    pub remote_ip: IpAddr,
    pub remote_port: u16,
    pub state: &'static str,
    pub pid: u32,
}

/// Queries active IPv4/IPv6 TCP and UDP socket tables with owning PIDs.
pub fn get_connections() -> Vec<RawConnection> {
    let mut result = Vec::new();
    collect_tcp4(&mut result);
    collect_tcp6(&mut result);
    collect_udp4(&mut result);
    collect_udp6(&mut result);
    result
}

fn collect_tcp4(out: &mut Vec<RawConnection>) {
    let mut size = 0u32;
    let af = AF_INET.0 as u32;
    unsafe {
        let rc = GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if rc != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != NO_ERROR.0 {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCPTABLE_OWNER_PID);
        let rows_ptr = table.table.as_ptr();
        let count = table.dwNumEntries as usize;
        for i in 0..count {
            let row: &MIB_TCPROW_OWNER_PID = &*rows_ptr.add(i);
            out.push(RawConnection {
                proto: Protocol::Tcp4,
                local_ip: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                remote_ip: IpAddr::V4(Ipv4Addr::from(row.dwRemoteAddr.to_ne_bytes())),
                remote_port: u16::from_be((row.dwRemotePort & 0xFFFF) as u16),
                state: tcp_state_str(row.dwState),
                pid: row.dwOwningPid,
            });
        }
    }
}

fn collect_tcp6(out: &mut Vec<RawConnection>) {
    let mut size = 0u32;
    let af = AF_INET6.0 as u32;
    unsafe {
        let rc = GetExtendedTcpTable(None, &mut size, false, af, TCP_TABLE_OWNER_PID_ALL, 0);
        if rc != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = GetExtendedTcpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            af,
            TCP_TABLE_OWNER_PID_ALL,
            0,
        );
        if rc != NO_ERROR.0 {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_TCP6TABLE_OWNER_PID);
        let rows_ptr = table.table.as_ptr();
        let count = table.dwNumEntries as usize;
        for i in 0..count {
            let row: &MIB_TCP6ROW_OWNER_PID = &*rows_ptr.add(i);
            out.push(RawConnection {
                proto: Protocol::Tcp6,
                local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                remote_ip: IpAddr::V6(Ipv6Addr::from(row.ucRemoteAddr)),
                remote_port: u16::from_be((row.dwRemotePort & 0xFFFF) as u16),
                state: tcp_state_str(row.dwState),
                pid: row.dwOwningPid,
            });
        }
    }
}

fn collect_udp4(out: &mut Vec<RawConnection>) {
    let mut size = 0u32;
    let af = AF_INET.0 as u32;
    unsafe {
        let rc = GetExtendedUdpTable(None, &mut size, false, af, UDP_TABLE_OWNER_PID, 0);
        if rc != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if rc != NO_ERROR.0 {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDPTABLE_OWNER_PID);
        let rows_ptr = table.table.as_ptr();
        let count = table.dwNumEntries as usize;
        for i in 0..count {
            let row: &MIB_UDPROW_OWNER_PID = &*rows_ptr.add(i);
            out.push(RawConnection {
                proto: Protocol::Udp4,
                local_ip: IpAddr::V4(Ipv4Addr::from(row.dwLocalAddr.to_ne_bytes())),
                local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                remote_ip: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                remote_port: 0,
                state: "UDP",
                pid: row.dwOwningPid,
            });
        }
    }
}

fn collect_udp6(out: &mut Vec<RawConnection>) {
    let mut size = 0u32;
    let af = AF_INET6.0 as u32;
    unsafe {
        let rc = GetExtendedUdpTable(None, &mut size, false, af, UDP_TABLE_OWNER_PID, 0);
        if rc != ERROR_INSUFFICIENT_BUFFER.0 || size == 0 {
            return;
        }
        let mut buf = vec![0u8; size as usize];
        let rc = GetExtendedUdpTable(
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut size,
            false,
            af,
            UDP_TABLE_OWNER_PID,
            0,
        );
        if rc != NO_ERROR.0 {
            return;
        }
        let table = &*(buf.as_ptr() as *const MIB_UDP6TABLE_OWNER_PID);
        let rows_ptr = table.table.as_ptr();
        let count = table.dwNumEntries as usize;
        for i in 0..count {
            let row: &MIB_UDP6ROW_OWNER_PID = &*rows_ptr.add(i);
            out.push(RawConnection {
                proto: Protocol::Udp6,
                local_ip: IpAddr::V6(Ipv6Addr::from(row.ucLocalAddr)),
                local_port: u16::from_be((row.dwLocalPort & 0xFFFF) as u16),
                remote_ip: IpAddr::V6(Ipv6Addr::UNSPECIFIED),
                remote_port: 0,
                state: "UDP",
                pid: row.dwOwningPid,
            });
        }
    }
}

/// Returns true if the remote IP is non-local (includes 198.18.0.0/15 VPN fake-IP ranges).
pub fn is_external_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_multicast()
                || v4.is_broadcast())
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let seg0 = v6.segments()[0];
            // Unique local (fc00::/7) and link-local (fe80::/10)
            let is_ula = (seg0 & 0xfe00) == 0xfc00;
            let is_ll = (seg0 & 0xffc0) == 0xfe80;
            !(is_ula || is_ll)
        }
    }
}

pub fn tcp_state_str(state: u32) -> &'static str {
    match state {
        1 => "CLOSED",
        2 => "LISTEN",
        3 => "SYN_SENT",
        4 => "SYN_RCVD",
        5 => "ESTABLISHED",
        6 => "FIN_WAIT1",
        7 => "FIN_WAIT2",
        8 => "CLOSE_WAIT",
        9 => "CLOSING",
        10 => "LAST_ACK",
        11 => "TIME_WAIT",
        12 => "DELETE_TCB",
        _ => "UNKNOWN",
    }
}
