#[path = "../detection.rs"]
mod detection;
use detection::{inspect, Finding};
use serde::Serialize;
use std::{env, fs::File, io::Write, path::PathBuf, process::Command};

#[derive(Serialize)]
struct Report {
    target: String,
    scanned: usize,
    flagged: usize,
    skipped: usize,
    findings: Vec<Finding>,
}

fn print_help() {
    println!("Klewi Recovery Scanner (offline mode)");
    println!("Usage: klewi-recovery.exe <volume-or-folder> [--report <file.json>]");
    println!("       klewi-recovery.exe --processes");
    println!("Example: klewi-recovery.exe D:\\ --report E:\\klewi-report.json");
    println!("Scans and reports only; it never deletes or modifies scanned files.");
}

#[cfg(windows)]
fn show_processes() {
    println!("Klewi Recovery - Running processes");
    println!("Read-only process list from Windows Recovery Environment.");
    let output = Command::new("tasklist.exe")
        .args(["/FO", "TABLE", "/NH"])
        .output()
        .or_else(|_| Command::new("tasklist").args(["/FO", "TABLE", "/NH"]).output());
    match output {
        Ok(result) if result.status.success() => {
            print!("{}", String::from_utf8_lossy(&result.stdout));
            if !result.stderr.is_empty() {
                eprintln!("{}", String::from_utf8_lossy(&result.stderr));
            }
        }
        Ok(result) => {
            eprintln!("WinRE tasklist utility failed: {}", String::from_utf8_lossy(&result.stderr));
            eprintln!("This WinRE image may not include tasklist.exe.");
            std::process::exit(2);
        }
        Err(error) => {
            eprintln!("Could not start tasklist: {error}");
            eprintln!("This WinRE image may not include tasklist.exe.");
            std::process::exit(2);
        }
    }
}

#[cfg(not(windows))]
fn show_processes() {
    eprintln!("Process listing is supported on Windows only.");
    std::process::exit(2);
}

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(first) = args.next() else { print_help(); std::process::exit(2); };
    if first == "--processes" {
        if args.next().is_some() {
            eprintln!("--processes does not accept additional arguments.");
            std::process::exit(2);
        }
        show_processes();
        return;
    }
    let target = PathBuf::from(first);
    let mut report_path: Option<PathBuf> = None;
    while let Some(arg) = args.next() {
        if arg == "--report" {
            report_path = args.next().map(PathBuf::from);
            if report_path.is_none() { eprintln!("Missing path after --report"); std::process::exit(2); }
        } else if arg == "--help" || arg == "-h" { print_help(); return; }
        else { eprintln!("Unknown argument: {:?}", arg); print_help(); std::process::exit(2); }
    }
    if !target.is_dir() {
        eprintln!("Target is not accessible: {}", target.display());
        eprintln!("In WinRE, drive letters may differ. Use diskpart, then list volume.");
        std::process::exit(2);
    }

    println!("Klewi Recovery Scanner\nTarget: {}\nOffline scan started; files will not be changed.", target.display());
    let mut report = Report { target: target.display().to_string(), scanned: 0, flagged: 0, skipped: 0, findings: Vec::new() };
    for entry in walkdir::WalkDir::new(&target).follow_links(false).into_iter() {
        let entry = match entry { Ok(e) => e, Err(_) => { report.skipped += 1; continue; } };
        if !entry.file_type().is_file() { continue; }
        match inspect(entry.path()) {
            Ok(finding) => {
                report.scanned += 1;
                if finding.status != "CLEAN" {
                    report.flagged += 1;
                    println!("[{} | score {}] {}", finding.status, finding.score, finding.path);
                }
                report.findings.push(finding);
            }
            Err(_) => report.skipped += 1,
        }
    }
    println!("Scan complete: {} scanned, {} flagged, {} skipped.", report.scanned, report.flagged, report.skipped);
    if let Some(path) = report_path {
        match File::create(&path).and_then(|mut f| {
            let json = serde_json::to_vec_pretty(&report).map_err(std::io::Error::other)?;
            f.write_all(&json)
        }) {
            Ok(()) => println!("JSON report saved: {}", path.display()),
            Err(e) => eprintln!("Could not save report: {e}"),
        }
    }
}
