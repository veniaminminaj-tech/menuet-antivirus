use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::Write,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

// Harmless EICAR test signature; this scanner does not execute inspected files.
const EICAR: &[u8] =
    br"X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

#[derive(Serialize)]
struct Finding {
    path: String,
    sha256: String,
    size: u64,
    status: &'static str,
    reasons: Vec<String>,
}

#[derive(Serialize)]
struct Report {
    target: String,
    scanned: usize,
    flagged: usize,
    skipped: usize,
    findings: Vec<Finding>,
}

fn inspect(path: &Path) -> Result<Finding, String> {
    let bytes = fs::read(path).map_err(|error| error.to_string())?;
    let mut reasons = Vec::new();

    if bytes.windows(EICAR.len()).any(|window| window == EICAR) {
        reasons.push("EICAR antivirus test string detected".to_string());
    }

    let ext = path.extension().and_then(|value| value.to_str())
        .unwrap_or("").to_ascii_lowercase();
    if ["exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "msi"]
        .contains(&ext.as_str())
    {
        reasons.push(format!("Executable/script file type (.{ext}); review recommended"));
    }

    let status = if reasons.iter().any(|reason| reason.starts_with("EICAR")) {
        "THREAT_TEST"
    } else if reasons.is_empty() {
        "CLEAN"
    } else {
        "REVIEW"
    };

    Ok(Finding {
        path: path.display().to_string(),
        sha256: format!("{:x}", Sha256::digest(&bytes)),
        size: bytes.len() as u64,
        status,
        reasons,
    })
}

fn print_help() {
    println!("Klewi Recovery Scanner (offline mode)");
    println!("Usage: klewi-recovery.exe <volume-or-folder> [--report <file.json>]");
    println!("Example: klewi-recovery.exe D:\\ --report E:\\klewi-report.json");
    println!("This tool only scans and reports. It never deletes or modifies scanned files.");
}

fn main() {
    let mut args = env::args_os().skip(1);
    let Some(target_arg) = args.next() else {
        print_help();
        std::process::exit(2);
    };
    let target = PathBuf::from(target_arg);
    let mut report_path: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        if arg == "--report" {
            report_path = args.next().map(PathBuf::from);
            if report_path.is_none() {
                eprintln!("Missing path after --report");
                std::process::exit(2);
            }
        } else if arg == "--help" || arg == "-h" {
            print_help();
            return;
        } else {
            eprintln!("Unknown argument: {:?}", arg);
            print_help();
            std::process::exit(2);
        }
    }

    if !target.is_dir() {
        eprintln!("Target is not accessible as a directory: {}", target.display());
        eprintln!("In WinRE, drive letters can differ from normal Windows. Use diskpart, then list volume.");
        std::process::exit(2);
    }

    println!("Klewi Recovery Scanner");
    println!("Target: {}", target.display());
    println!("Offline scan started. Files will not be changed.");

    let mut report = Report {
        target: target.display().to_string(),
        scanned: 0,
        flagged: 0,
        skipped: 0,
        findings: Vec::new(),
    };

    for entry in WalkDir::new(&target).follow_links(false).into_iter() {
        let entry = match entry {
            Ok(entry) => entry,
            Err(_) => { report.skipped += 1; continue; }
        };
        if !entry.file_type().is_file() { continue; }

        match inspect(entry.path()) {
            Ok(finding) => {
                report.scanned += 1;
                if finding.status != "CLEAN" {
                    report.flagged += 1;
                    println!("[{}] {}", finding.status, finding.path);
                }
                report.findings.push(finding);
            }
            Err(_) => report.skipped += 1,
        }
    }

    println!("Scan complete: {} scanned, {} flagged for review, {} skipped.",
        report.scanned, report.flagged, report.skipped);

    if let Some(path) = report_path {
        match File::create(&path).and_then(|mut file| {
            let json = serde_json::to_vec_pretty(&report)
                .map_err(|error| std::io::Error::new(std::io::ErrorKind::Other, error))?;
            file.write_all(&json)
        }) {
            Ok(()) => println!("JSON report saved to: {}", path.display()),
            Err(error) => eprintln!("Could not save report: {error}"),
        }
    }
}
