mod detection;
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

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(first) = args.next() else {
        eprintln!("Usage: klewi-engine <file-or-folder> | --processes");
        std::process::exit(2);
    };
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
