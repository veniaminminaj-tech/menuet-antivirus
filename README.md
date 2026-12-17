# Klewi Antivirus

Windows 10/11 file and process scanner. Rust detection engine, C++ / Qt 6 desktop interface.

## Scan modes
- **File:** inspect one selected file.
- **Folder:** recursively inspect files in the selected folder and its subfolders.
- **Running processes:** query the Windows process list through CIM, show the PID, process name and executable path, then inspect accessible executable files. Protected processes without a readable image path are counted as skipped. This does not inspect live process memory.

## Embedded task manager
- Live Windows process list with PID, executable path, CPU usage and working-set memory.
- Automatic refresh, text search and sortable columns.
- Double-click a process row to open its executable folder.
- Ending a process requires confirmation; selected core Windows processes and Klewi itself are blocked. Windows access restrictions still apply.

The task manager reads process metadata and performance counters; it does not inspect process memory contents. Ending a process can cause unsaved work to be lost.

## Detection
- SHA-256 and file metadata.
- Harmless EICAR test signature.
- Rule-based indicators for cryptocurrency miners, credential stealers, ransomware behavior, suspicious scripts and disguised executables.
- Risk score, category, verdict and reasons.
- Live progress, elapsed time, estimated remaining time and skipped count.

Heuristic matches are indicators, not proof of infection. False positives are possible; CLEAN does not guarantee safety. Keep Microsoft Defender enabled. Klewi reports findings and does not automatically delete files or terminate processes.

## Desktop behavior
Closing the window hides Klewi in the system tray. The process remains visible in Windows Task Manager and can be ended there. Scans run separately from the interface and can be stopped.

## Canary Wallet
Creates a harmless fake `wallet.dat` with no keys, seed phrase, wallet database or funds. The lightweight watcher detects changes and deletion, not read-only opens.

## Startup mode selector
Run `START-KLEWI.cmd` from the downloaded build folder. It offers **Normal Windows** (opens the Qt desktop app) or **Recovery Environment** (opens the console recovery tools). The launcher detects WinRE; the desktop app cannot be started as normal Windows while WinRE is active, so boot back into Windows to use that mode. Choosing recovery tools while normal Windows is running does not make the scan offline; a truly offline scan requires booting into WinRE first.

## Offline recovery
The recovery utility can inspect accessible folders or volumes in Windows Recovery Environment, save a JSON report, and display a read-only list of running processes using the native Windows process snapshot API. The recovery task list does not terminate processes or inspect their memory. Drive letters may differ in WinRE; BitLocker volumes must be unlocked through normal recovery procedures.

## Build
GitHub Actions builds the Rust engine, recovery scanner, Canary utility and Qt desktop application for Windows x64. The downloadable artifact is named `KlewiAntivirus-Windows-x64`.
