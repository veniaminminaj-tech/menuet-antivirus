use std::{
    env, fs::{self, OpenOptions}, io::Write, path::Path,
    thread, time::{Duration, SystemTime, UNIX_EPOCH},
};
const MARKER: &str = "KLEWI_CANARY_TEST_ONLY_DO_NOT_USE_AS_A_WALLET";
fn log_event(log: &Path, event: &str, target: &Path) -> std::io::Result<()> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
    let path = target.to_string_lossy().replace('\\', "\\\\").replace('"', "\\\"");
    let mut file = OpenOptions::new().create(true).append(true).open(log)?;
    writeln!(file, "{{\"event\":\"{}\",\"unix_time\":{},\"path\":\"{}\"}}", event, now, path)
}
fn create_canary(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    let target = dir.join("wallet.dat");
    if target.exists() {
        return Err(std::io::Error::new(std::io::ErrorKind::AlreadyExists,
            "wallet.dat already exists; refusing to overwrite it"));
    }
    let id = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let data = format!("{MARKER}\nFORMAT=KLEWI_FAKE_WALLET_V1\nCANARY_ID={id}\nNOTICE=Harmless test decoy; no keys, seed phrase, funds, or wallet database.\n");
    fs::write(&target, data.as_bytes())?;
    log_event(&dir.join("klewi-canary-events.jsonl"), "CANARY_CREATED", &target)?;
    println!("CREATED\t{}", target.display());
    Ok(())
}
fn watch_canary(target: &Path) -> std::io::Result<()> {
    let meta = fs::metadata(target)?;
    let mut len = meta.len();
    let mut modified = meta.modified().ok();
    let log = target.parent().unwrap_or_else(|| Path::new(".")).join("klewi-canary-events.jsonl");
    println!("WATCHING\t{}", target.display());
    println!("NOTE\tDetects modification and deletion, not read-only opens.");
    loop {
        thread::sleep(Duration::from_secs(1));
        match fs::metadata(target) {
            Ok(m) => {
                let current_modified = m.modified().ok();
                if m.len() != len || current_modified != modified {
                    log_event(&log, "CANARY_CHANGED", target)?;
                    println!("CANARY_TRIGGERED\tCANARY_CHANGED");
                    len = m.len();
                    modified = current_modified;
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                log_event(&log, "CANARY_MISSING", target)?;
                println!("CANARY_TRIGGERED\tCANARY_MISSING");
                return Ok(());
            }
            Err(e) => return Err(e),
        }
    }
}
fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, dir] if cmd == "create" => create_canary(Path::new(dir)),
        [cmd, file] if cmd == "watch" => watch_canary(Path::new(file)),
        _ => {
            eprintln!("Usage: klewi-canary create <directory> | watch <wallet.dat>");
            std::process::exit(2);
        }
    };
    if let Err(e) = result { eprintln!("Klewi Canary error: {e}"); std::process::exit(1); }
}
