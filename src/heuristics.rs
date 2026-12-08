use crate::models::SignatureStatus;

const LOLBINS: &[&str] = &[
    "powershell.exe",
    "pwsh.exe",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "msiexec.exe",
];

const STANDARD_PORTS: &[u16] = &[80, 443, 53, 123, 5228, 8080, 8443];

pub fn is_non_standard_port(port: u16) -> bool {
    port != 0 && !STANDARD_PORTS.contains(&port)
}

/// Evaluates heuristic suspicion score (0..=100) and human-readable Russian reasons.
pub fn evaluate_risk(
    name: &str,
    exe_path: &str,
    signature: SignatureStatus,
    external_conns: usize,
    non_std_port: bool,
) -> (u8, Vec<String>) {
    let mut score: u16 = 0;
    let mut reasons = Vec::new();

    let path_lower = exe_path.to_lowercase();
    let name_lower = name.to_lowercase();

    let in_high_risk_dir = path_lower.contains("\\temp\\")
        || path_lower.contains("\\users\\public\\")
        || path_lower.contains("\\downloads\\")
        || path_lower.contains("\\programdata\\");

    if in_high_risk_dir {
        score += 35;
        reasons.push("Запуск из временной/публичной папки".to_string());
    } else if path_lower.contains("\\appdata\\") {
        score += 15;
        reasons.push("Запуск из AppData".to_string());
    }

    match signature {
        SignatureStatus::Unsigned => {
            score += 30;
            reasons.push("Нет цифровой подписи".to_string());
        }
        SignatureStatus::Invalid => {
            score += 30;
            reasons.push("Невалидная цифровая подпись".to_string());
        }
        _ => {}
    }

    if LOLBINS.contains(&name_lower.as_str()) && external_conns > 0 {
        score += 25;
        reasons.push("Системная утилита (LOLBin) с внешней сетью".to_string());
    }

    if non_std_port && matches!(signature, SignatureStatus::Unsigned | SignatureStatus::Invalid) {
        score += 15;
        reasons.push("Неподписанный процесс на нестандартном порту".to_string());
    }

    (score.min(100) as u8, reasons)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn signed_system_process_is_safe() {
        let (score, reasons) = evaluate_risk(
            "svchost.exe",
            r"C:\Windows\System32\svchost.exe",
            SignatureStatus::Valid,
            2,
            false,
        );
        assert_eq!(score, 0);
        assert!(reasons.is_empty());
    }

    #[test]
    fn unsigned_temp_binary_on_non_standard_port_is_high_risk() {
        let (score, reasons) = evaluate_risk(
            "payload.exe",
            r"C:\Users\user\AppData\Local\Temp\payload.exe",
            SignatureStatus::Unsigned,
            1,
            true,
        );
        // 35 (Temp) + 30 (Unsigned) + 15 (Non-std port) = 80
        assert_eq!(score, 80);
        assert_eq!(reasons.len(), 3);
    }

    #[test]
    fn lolbin_with_external_network_is_flagged() {
        let (score, reasons) = evaluate_risk(
            "powershell.exe",
            r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            SignatureStatus::Valid,
            1,
            false,
        );
        assert_eq!(score, 25);
        assert!(reasons.iter().any(|r| r.contains("LOLBin")));
    }

    #[test]
    fn signed_appdata_app_has_low_score() {
        let (score, reasons) = evaluate_risk(
            "Discord.exe",
            r"C:\Users\user\AppData\Local\Discord\app-1.0.9271\Discord.exe",
            SignatureStatus::Valid,
            3,
            true,
        );
        assert_eq!(score, 15);
        assert_eq!(reasons, vec!["Запуск из AppData"]);
    }
}
