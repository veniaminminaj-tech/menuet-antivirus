mod detection;
use detection::{inspect, Finding};
use serde::Serialize;
use std::{env, path::PathBuf};
use walkdir::WalkDir;

#[derive(Serialize)]
struct Report {
    scanned: usize,
    flagged: usize,
    skipped: usize,
    findings: Vec<Finding>,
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

    let mut report = Report { scanned: 0, flagged: 0, skipped: 0, findings: Vec::new() };
    for entry in WalkDir::new(&root).follow_links(false).into_iter() {
        let entry = match entry { Ok(e) => e, Err(_) => { report.skipped += 1; continue; } };
        if !entry.file_type().is_file() { continue; }
        match inspect(entry.path()) {
            Ok(finding) => {
                report.scanned += 1;
                if finding.status != "CLEAN" { report.flagged += 1; }
                report.findings.push(finding);
            }
            Err(_) => report.skipped += 1,
        }
    }
    println!("{}", serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string()));
}
