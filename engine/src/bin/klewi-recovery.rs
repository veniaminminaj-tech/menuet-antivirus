#[path = "../detection.rs"]
mod detection;
use detection::{inspect, Finding};
use serde::Serialize;
use std::{env, fs::File, io::Write, path::PathBuf};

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
    use std::{ffi::c_void, mem, slice};
    type Handle = *mut c_void;
    #[repr(C)]
    struct ProcessEntry32W {
        size: u32,
        usage: u32,
        process_id: u32,
        default_heap_id: usize,
        module_id: u32,
        threads: u32,
        parent_process_id: u32,
        base_priority: i32,
        flags: u32,
        exe_file: [u16; 260],
    }
    #[link(name = "kernel32")]
    extern "system" {
        fn CreateToolhelp32Snapshot(flags: u32, process_id: u32) -> Handle;
        fn Process32FirstW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn Process32NextW(snapshot: Handle, entry: *mut ProcessEntry32W) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
    }
    const TH32CS_SNAPPROCESS: u32 = 0x00000002;
    println!("Klewi Recovery - Running processes");
    println!("{:<34} {:>10} {:>10}", "IMAGE NAME", "PID", "PARENT PID");
    println!("{}", "-".repeat(58));
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot as isize == -1 {
            eprintln!("Windows could not create a process snapshot.");
            std::process::exit(2);
        }
        let mut entry: ProcessEntry32W = mem::zeroed();
        entry.size = mem::size_of::<ProcessEntry32W>() as u32;
        let mut found = 0usize;
        if Process32FirstW(snapshot, &mut entry) != 0 {
            loop {
                let length = entry.exe_file.iter().position(|&ch| ch == 0).unwrap_or(entry.exe_file.len());
                let name = String::from_utf16_lossy(slice::from_raw_parts(entry.exe_file.as_ptr(), length));
                println!("{:<34} {:>10} {:>10}", name, entry.process_id, entry.parent_process_id);
                found += 1;
                entry.size = mem::size_of::<ProcessEntry32W>() as u32;
                if Process32NextW(snapshot, &mut entry) == 0 { break; }
            }
        }
        CloseHandle(snapshot);
        println!("\n{} process entries. Read-only view; no process was changed.", found);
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
