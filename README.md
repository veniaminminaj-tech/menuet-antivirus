# Klewi Antivirus

Windows 10/11 defensive scanner with a Rust detection engine and C++ / Qt 6 interface.

## Detection
- SHA-256 hashes for inspected files.
- Harmless EICAR test signature detection (reported as THREAT_TEST).
- Heuristic indicators for suspicious script behavior, including encoded-command, dynamic-execution and download-related strings.
- Detection of common double-extension disguises and PE executable content with a misleading extension.
- Risk score (0–100) and human-readable reasons in JSON reports.
- Shared detection module for desktop and offline recovery scanners.

## Important limitations
Heuristics can produce false positives and are not proof that a file is malicious. CLEAN does not guarantee safety. This is not a replacement for Microsoft Defender or a commercial antivirus. Keep Windows Security enabled. The scanner does not execute, delete, quarantine or upload inspected files.

## Build
From engine/: cargo build --release builds the desktop engine. Use cargo build --release --bin klewi-recovery for the offline recovery scanner.
