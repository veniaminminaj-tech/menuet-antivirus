use serde::Serialize;
use sha2::{Digest, Sha256};
use std::{
    env,
    fs,
    path::{Path, PathBuf},
};
use walkdir::WalkDir;

const EICAR: &[u8] =
    br"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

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
    scanned: usize,
    flagged: usize,
    skipped: usize,
    findings: Vec<Finding>,
}

fn inspect(path: &Path) -> Result<Finding, String> {
    let bytes = fs::read(path).map_err(|e| e.to_string())?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    let mut reasons = Vec::new();

    if bytes.windows(EICAR.len()).any(|window| window == EICAR) {
        reasons.push("EICAR antivirus test string detected".to_string());
    }

    let extension = path
        .extension()
        .and_then(|value| value.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();

    if [
        "exe", "dll", "scr", "bat", "cmd", "ps1", "vbs", "js", "msi",
    ]
    .contains(&extension.as_str())
    {
        reasons.push(format!("Executable or script type (.{extension}); review recommended"));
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
        sha256: digest,
        size: bytes.len() as u64,
        status,
        reasons,
    })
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

    let mut report = Report {
        scanned: 0,
        flagged: 0,
        skipped: 0,
        findings: Vec::new(),
    };

    for entry in WalkDir::new(&root)
        .follow_links(false)
        .into_iter()
        .filter_map(Result::ok)
    {
        if !entry.file_type().is_file() {
            continue;
        }
        match inspect(entry.path()) {
            Ok(finding) => {
                report.scanned += 1;
                if finding.status != "CLEAN" {
                    report.flagged += 1;
                }
                report.findings.push(finding);
            }
            Err(_) => report.skipped += 1,
        }
    }

    println!(
        "{}",
        serde_json::to_string(&report).unwrap_or_else(|_| "{}".to_string())
    );
}
