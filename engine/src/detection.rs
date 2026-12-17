use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{fs, path::Path};

const EICAR: &[u8] = br"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[derive(Serialize)]
pub struct Finding {
    pub path: String,
    pub sha256: String,
    pub size: u64,
    pub status: &'static str,
    pub category: &'static str,
    pub score: u8,
    pub reasons: Vec<String>,
}

fn contains_ascii_ci(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w|
        w.iter().zip(needle).all(|(a, b)| a.to_ascii_lowercase() == b.to_ascii_lowercase()))
}

pub fn inspect(path: &Path) -> Result<Finding, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    let ext = path.extension().and_then(|s| s.to_str()).unwrap_or("").to_ascii_lowercase();
    let mut reasons = Vec::new();
    let mut score: u8 = 0;
    let eicar = bytes.windows(EICAR.len()).any(|w| w == EICAR);
    let mut category = "NONE";
    let mut category_weight = 0u8;

    if eicar {
        reasons.push("EICAR antivirus test signature detected (harmless test file)".to_string());
        score = 100;
        category = "TEST_SIGNATURE";
    }

    let indicators: &[(&[u8], &str, u8, &str)] = &[
        (b"xmrig", "Known XMRig cryptocurrency-miner name or marker", 45, "CRYPTO_MINER"),
        (b"cryptonight", "CryptoNight mining algorithm indicator", 30, "CRYPTO_MINER"),
        (b"stratum+tcp", "Stratum mining-pool protocol indicator", 35, "CRYPTO_MINER"),
        (b"stratum+ssl", "Encrypted Stratum mining-pool protocol indicator", 35, "CRYPTO_MINER"),
        (b"pool.minexmr", "Cryptocurrency mining-pool reference", 40, "CRYPTO_MINER"),
        (b"minergate", "Mining software or pool reference", 35, "CRYPTO_MINER"),
        (b"nicehash", "Mining service reference", 20, "CRYPTO_MINER"),
        (b"wallet.dat", "Cryptocurrency wallet filename reference", 5, "CRYPTO_MINER"),
        (b"mimikatz", "Credential-dumping tool indicator", 55, "INFO_STEALER"),
        (b"logins.json", "Browser credential-store reference", 20, "INFO_STEALER"),
        (b"login data", "Browser credential-store reference", 15, "INFO_STEALER"),
        (b"web data", "Browser data-store reference", 10, "INFO_STEALER"),
        (b"cryptunprotectdata", "Windows credential-decryption API reference", 25, "INFO_STEALER"),
        (b"vssadmin delete shadows", "Shadow-copy deletion command indicator", 45, "RANSOMWARE"),
        (b"wbadmin delete catalog", "Backup-catalog deletion command indicator", 40, "RANSOMWARE"),
        (b"bcdedit /set", "Boot recovery configuration modification indicator", 25, "RANSOMWARE"),
        (b"your files have been encrypted", "Ransom note wording indicator", 45, "RANSOMWARE"),
        (b"readme_decrypt", "Common ransom-note naming indicator", 30, "RANSOMWARE"),
        (b"-enc", "PowerShell encoded-command indicator", 20, "SCRIPT"),
        (b"downloadstring", "Script contains DownloadString indicator", 25, "TROJAN_INDICATORS"),
        (b"frombase64string", "Script contains Base64-decoding indicator", 15, "SCRIPT"),
        (b"invoke-expression", "Script contains dynamic-execution indicator", 20, "TROJAN_INDICATORS"),
        (b"start-bitstransfer", "Script contains background-transfer indicator", 15, "TROJAN_INDICATORS"),
        (b"wscript.shell", "Script references Windows Script Host automation", 15, "SCRIPT"),
        (b"mshta.exe", "Script references a Windows execution host", 20, "TROJAN_INDICATORS"),
        (b"rundll32.exe", "File references a Windows execution utility", 10, "TROJAN_INDICATORS"),
        (b"regsvr32.exe", "File references a Windows registration utility", 15, "TROJAN_INDICATORS"),
        (b"powershell.exe", "File references PowerShell execution", 10, "SCRIPT"),
    ];

    for (needle, description, weight, kind) in indicators {
        if contains_ascii_ci(&bytes, needle) {
            reasons.push((*description).to_string());
            score = score.saturating_add(*weight);
            if *weight > category_weight {
                category = kind;
                category_weight = *weight;
            }
        }
    }

    let executable_ext = ["exe", "dll", "scr", "com", "msi"];
    let script_ext = ["bat", "cmd", "ps1", "vbs", "js", "jse", "wsf"];
    if executable_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str()) {
        reasons.push(format!("Executable or script file type (.{ext}); review recommended"));
        score = score.saturating_add(5);
        if category == "NONE" { category = "EXECUTABLE_REVIEW"; }
    }

    let parts: Vec<&str> = name.split('.').collect();
    if parts.len() >= 3 {
        let penultimate = parts[parts.len() - 2];
        if ["pdf", "jpg", "jpeg", "png", "txt", "doc", "docx"].contains(&penultimate)
            && (executable_ext.contains(&ext.as_str()) || script_ext.contains(&ext.as_str())) {
            reasons.push("Double extension may disguise an executable or script".to_string());
            score = score.saturating_add(25);
            category = "DISGUISED_EXECUTABLE";
        }
    }

    if bytes.starts_with(b"MZ") && !executable_ext.contains(&ext.as_str()) {
        reasons.push("Windows PE executable content has a non-executable extension".to_string());
        score = score.saturating_add(25);
        category = "DISGUISED_EXECUTABLE";
    }

    let status = if eicar { "THREAT_TEST" }
        else if score >= 70 { "DANGEROUS" }
        else if score >= 40 { "SUSPICIOUS" }
        else if !reasons.is_empty() { "REVIEW" }
        else { "CLEAN" };

    Ok(Finding {
        path: path.display().to_string(),
        sha256: digest,
        size: bytes.len() as u64,
        status,
        category,
        score: score.min(100),
        reasons,
    })
}
