mod detection;
use detection::{inspect, Finding};
use serde::Serialize;
use std::{env, io::{self, Write}, path::PathBuf, time::{Duration, Instant}};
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

fn main() {
    let mut args = env::args_os();
    let _program = args.next();
    let Some(target) = args.next() else {
        eprintln!("Usage: klewi-engine <folder>");
        std::process::exit(2);
    };
    if args.next().is_some() {
        eprintln!("Please provide exactly one folder.");
        std::process::exit(2);
    }

    let root = PathBuf::from(target);
    if !root.is_dir() {
        eprintln!("The selected path is not a directory.");
        std::process::exit(2);
    }

    let mut total = 0usize;
    for entry in WalkDir::new(&root).follow_links(false).into_iter() {
        if let Ok(entry) = entry {
            if entry.file_type().is_file() { total += 1; }
        }
    }

    let mut report = Report {
        kind: "report",
        scanned: 0,
        flagged: 0,
        skipped: 0,
        findings: Vec::new(),
    };
    let mut last_update = Instant::now();
    for entry in WalkDir::new(&root).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => {
                report.skipped += 1;
                continue;
            }
        };
        if !entry.file_type().is_file() { continue; }
        match inspect(entry.path()) {
            Ok(finding) => {
                report.scanned += 1;
                if finding.status != "CLEAN" { report.flagged += 1; }
                report.findings.push(finding);
            }
            Err(_) => report.skipped += 1,
        }
        if report.scanned % 16 == 0 || last_update.elapsed() >= Duration::from_millis(400) {
            emit(&Progress {
                kind: "progress",
                phase: "scanning",
                scanned: report.scanned,
                total,
                skipped: report.skipped,
            });
            last_update = Instant::now();
        }
    }
    emit(&report);
}
