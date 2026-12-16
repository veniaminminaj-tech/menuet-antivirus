use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

const EICAR: &[u8] = br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[derive(Serialize)]
pub struct Finding {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub status: &'static str,
    pub score: u8,
    pub reasons: Vec<String>,
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w|
        w.iter().zip(needle).all(|(a,b)| a.to_ascii_lowercase() == b.to_ascii_lowercase()))
}

pub fn inspect(path: &Path) -> Result<Finding, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut reasons = Vec::new();
    let mut score: u8 = 0;
    let eicar = bytes.windows(EICAR.len()).any(|w| w == EICAR);

    if eicar {
        reasons.push("EICAR antivirus test signature detected (harmless test)".to_string());
        score = 100;
    }

    let indicators: &[(&[u8], &str, u8)] = &[
        (b"-enc", "PowerShell encoded-command indicator", 25),
        (b"downloadstring", "Script contains DownloadString indicator", 30),
        (b"frombase64string", "Script contains Base64-decoding indicator", 15),
        (b"invoke-expression", "Script contains dynamic execution indicator", 20),
        (b"start-bitstransfer", "Script contains background-transfer indicator", 15),
        (b"wscript.shell", "Script references Windows Script Host automation", 15),
        (b"mshta.exe", "Script references mshta execution host", 20),
        (b"rundll32.exe", "File references rundll32 execution utility", 10),
    ];
    let mut matched = 0;
    for (needle, description, weight) in indicators {
        if contains_ascii_ci(&bytes, needle) {
            matched += 1;
            score = score.saturating_add(*weight);
            reasons.push((*description).to_string());
        }
    }
    if matched >= 2 {
        score = score.saturating_add(15);
        reasons.push("Multiple script-behavior indicators found".to_string());
    }

    let executable_ext = ["exe", "dll", "scr", "com", "msi"];
    let script_ext = ["bat", "cmd", "ps1", "vbs", "js", "jse", "wsf"];
    if executable_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str()) {
        reasons.push(format!("Executable or script file type (.{ext}); review recommended"));
        score = score.saturating_add(5);
    }

    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() >= 3 {
        let penultimate = parts[parts.len() - 2];
        if ["pdf", "jpg", "jpeg", "png", "txt", "doc", "docx"].contains(&penultimate)
            && (executable_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str())) {
            reasons.push("Double extension may disguise an executable or script".to_string());
            score = score.saturating_add(25);
        }
    }

    let is_pe = bytes.starts_with(b"MZ");
    if is_pe && !executable_ext.contains(&ext.as_str()) {
        reasons.push("Windows PE executable content has a non-executable extension".to_string());
        score = score.saturating_add(25);
    }

    let status = if eicar { "THREAT_TEST" }
        else if score >= 40 { "SUSPICIOUS" }
        else if !reasons.is_empty() { "REVIEW" }
        else { "CLEAN" };

    Ok(Finding {
        path: path.display().to_string(),
        sha256: digest,
        size: bytes.len() as u64,
        status,
        score: score.min(100),
        reasons,
    })
}
