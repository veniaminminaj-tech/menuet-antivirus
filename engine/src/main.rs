mod detection;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use detection::{inspect, Finding};
use serde::Serialize;
use std::{env, io::{self, Write}, path::{Path, PathBuf}, process::Command, time::{Duration, Instant}};
use walkdir::WalkDir;

#[derive(Serialize)]
struct Progress {
    #[serde(rename = "type")]
    kind: &'static str,
    phase: &'static str,
    scanned: usize,
    total: usize,
    skipped: usize,
}

#[derive(Serialize)]
struct Report {
    #[serde(rename = "type")]
    kind: &'static str,
    scope: &'static str,
    scanned: usize,
    flagged: usize,
    skipped: usize,
    findings: Vec<Finding>,
}

fn emit<T: Serialize>(value: &T) {
    if let Ok(line) = serde_json::to_string(value) {
        println!("{line}");
        let _ = io::stdout().flush();
    }
}

fn add_file(report: &mut Report, path: &Path, display: Option<String>) {
    match inspect(path) {
        Ok(mut finding) => {
            if let Some(label) = display { finding.path = label; }
            report.scanned += 1;
            if finding.status != "CLEAN" { report.flagged += 1; }
            report.findings.push(finding);
        }
        Err(_) => report.skipped += 1,
    }
}

fn emit_progress(report: &Report, total: usize, last: &mut Instant) {
    if report.scanned % 16 == 0 || last.elapsed() >= Duration::from_millis(400) {
        emit(&Progress {
            kind: "progress",
            phase: report.scope,
            scanned: report.scanned,
            total,
            skipped: report.skipped,
        });
        *last = Instant::now();
    }
}

fn scan_path(target: PathBuf) {
    let scope = if target.is_file() { "file" } else { "folder" };
    if !target.exists() {
        eprintln!("The selected path does not exist.");
        std::process::exit(2);
    }
    if !target.is_file() && !target.is_dir() {
        eprintln!("The selected path is not a regular file or directory.");
        std::process::exit(2);
    }

    let total = if target.is_file() {
        1
    } else {
        WalkDir::new(&target).follow_links(false).into_iter()
            .filter_map(Result::ok)
            .filter(|e| e.file_type().is_file())
            .count()
    };
    let mut report = Report {
        kind: "report", scope, scanned: 0, flagged: 0, skipped: 0, findings: Vec::new(),
    };
    let mut last = Instant::now();
    if target.is_file() {
        add_file(&mut report, &target, None);
        emit_progress(&report, total, &mut last);
    } else {
        for entry in WalkDir::new(&target).follow_links(false).into_iter() {
            match entry {
                Ok(entry) if entry.file_type().is_file() => add_file(&mut report, entry.path(), None),
                Ok(_) => continue,
                Err(_) => report.skipped += 1,
            }
            emit_progress(&report, total, &mut last);
        }
    }
    emit(&report);
}

#[cfg(windows)]
fn scan_processes() {
    let script = "[Console]::OutputEncoding=[System.Text.UTF8Encoding]::new(); $ErrorActionPreference='Stop'; Get-CimInstance Win32_Process | Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress";
    let output = Command::new("powershell.exe")
        .args(["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .unwrap_or_else(|e| {
            eprintln!("Could not query running processes: {e}");
            std::process::exit(2);
        });
    if !output.status.success() {
        eprintln!("Windows did not allow process enumeration: {}", String::from_utf8_lossy(&output.stderr));
        std::process::exit(2);
    }
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| {
            eprintln!("Could not parse the Windows process list: {e}");
            std::process::exit(2);
        });
    let processes: Vec<serde_json::Value> = match &value {
        serde_json::Value::Array(items) => items.clone(),
        serde_json::Value::Object(_) => vec![value.clone()],
        serde_json::Value::Null => Vec::new(),
        _ => Vec::new(),
    };
    let total = processes.len();
    let mut report = Report {
        kind: "report", scope: "processes", scanned: 0, flagged: 0,
        skipped: 0, findings: Vec::new(),
    };
    let mut last = Instant::now();
    for process in processes {
        let pid = process.get("ProcessId").and_then(|v| v.as_u64()).unwrap_or(0);
        let name = process.get("Name").and_then(|v| v.as_str()).unwrap_or("unknown");
        let Some(path) = process.get("ExecutablePath").and_then(|v| v.as_str()) else {
            report.skipped += 1;
            emit_progress(&report, total, &mut last);
            continue;
        };
        let executable = PathBuf::from(path);
        let label = format!("PID {pid} | {name} | {path}");
        add_file(&mut report, &executable, Some(label));
        emit_progress(&report, total, &mut last);
    }
    emit(&report);
}

#[cfg(not(windows))]
fn scan_processes() {
    eprintln!("Running-process scanning is supported on Windows only.");
    std::process::exit(2);
}

fn verify_license_key(key: &str) -> Result<String, String> {
    const PUBLIC_KEY: [u8; 32] = [
        0x0e, 0x10, 0xd1, 0x52, 0x40, 0xdc, 0xa8, 0x3c,
        0xc1, 0xe4, 0x64, 0x28, 0x96, 0xb4, 0xec, 0xf6,
        0x50, 0x70, 0xd4, 0x7b, 0xa3, 0x1a, 0xc7, 0x5d,
        0xa2, 0x4c, 0x1a, 0x28, 0x1f, 0xc0, 0xc6, 0x3a,
    ];
    let mut parts = key.trim().split('.');
    if parts.next() != Some("KLEWI-PRO1") {
        return Err("Unsupported license format".into());
    }
    let payload = URL_SAFE_NO_PAD.decode(parts.next().ok_or("Missing payload")?)
        .map_err(|_| "Invalid payload encoding")?;
    let signature_bytes = URL_SAFE_NO_PAD.decode(parts.next().ok_or("Missing signature")?)
        .map_err(|_| "Invalid signature encoding")?;
    if parts.next().is_some() || signature_bytes.len() != 64 {
        return Err("Malformed license key".into());
    }
    let verifying_key = VerifyingKey::from_bytes(&PUBLIC_KEY)
        .map_err(|_| "Invalid embedded verification key")?;
    let signature = Signature::from_slice(&signature_bytes)
        .map_err(|_| "Invalid signature size")?;
    verifying_key.verify(&payload, &signature)
        .map_err(|_| "License signature is invalid")?;
    let data: serde_json::Value = serde_json::from_slice(&payload)
        .map_err(|_| "Invalid license payload")?;
    if data.get("v").and_then(|v| v.as_u64()) != Some(1)
        || data.get("edition").and_then(|v| v.as_str()) != Some("pro")
        || data.get("exp").map(|v| !v.is_null()).unwrap_or(true) {
        return Err("License is not a perpetual Klewi Pro license".into());
    }
    let id = data.get("id").and_then(|v| v.as_str())
        .filter(|v| !v.is_empty()).ok_or("Missing license ID")?;
    Ok(id.to_string())
}

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(first) = args.next() else {
        eprintln!("Usage: klewi-engine <file-or-folder> | --processes");
        std::process::exit(2);
    };
    if first == "--verify-license" {
        let Some(key) = args.next() else {
            eprintln!("A license key is required.");
            std::process::exit(2);
        };
        if args.next().is_some() {
            eprintln!("Only one license key may be supplied.");
            std::process::exit(2);
        }
        match verify_license_key(&key.to_string_lossy()) {
            Ok(id) => {
                println!("VALID:{id}");
                return;
            }
            Err(error) => {
                eprintln!("{error}");
                std::process::exit(3);
            }
        }
    }
    if first == "--processes" {
        if args.next().is_some() {
            eprintln!("--processes does not accept a path.");
            std::process::exit(2);
        }
        scan_processes();
        return;
    }
    if args.next().is_some() {
        eprintln!("Please provide exactly one file or folder.");
        std::process::exit(2);
    }
    scan_path(PathBuf::from(first));
}
