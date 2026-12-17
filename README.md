# Klewi Antivirus

Windows 10/11 defensive scanner built with a Rust detection engine and C++ / Qt 6 interface.

## Detection
- SHA-256 hashes and file metadata.
- Harmless EICAR test signature is reported separately as `THREAT_TEST`.
- Rule-based indicators for cryptocurrency miners, credential stealers, ransomware behavior, suspicious trojan-like scripts, disguised executables and script hosts.
- Risk score from 0 to 100, category, verdict and human-readable reasons.
- Progress events are streamed from the engine so the desktop app can show files scanned, speed and an estimated remaining time.
- Heuristic indicators are not proof of infection. False positives are possible; CLEAN does not guarantee a file is safe. Keep Microsoft Defender enabled.

## Desktop behavior
- Closing the window hides Klewi in the Windows system tray.
- Use the tray menu to reopen or exit the application.
- The process remains visible and manageable in Windows Task Manager. Klewi does not block termination or hide its process.
- Scans run asynchronously and can be stopped from the interface.

## Canary Wallet
- Creates an explicitly fake `wallet.dat` decoy containing only a Klewi test marker and dummy metadata.
- Never contains private keys, seed phrases, wallet database contents or funds.
- Lightweight monitoring detects modification or deletion, not read-only opens.

## Offline recovery
The recovery scanner can inspect an accessible folder or volume from Windows Recovery Environment and write a local JSON report. Drive letters can differ in WinRE. BitLocker-protected volumes must be unlocked through the normal Windows recovery process.

## Build
The GitHub Actions workflow builds the Rust engine, recovery scanner, Canary utility and Qt desktop application for Windows x64, then uploads a `KlewiAntivirus-Windows-x64` artifact.
