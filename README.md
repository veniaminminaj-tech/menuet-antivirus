# Klewi Antivirus

A Windows 10/11 defensive antivirus starter built with a **Rust scanning engine** and a **C++ / Qt 6 desktop interface**.

## Current features
- Recursive folder scanning without following symbolic links.
- SHA-256 hash for readable files.
- EICAR test-file detection (safe industry-standard antivirus test string).
- Heuristic review warnings for executable/script file extensions.
- JSON scan report displayed in the Qt GUI.
- No automatic deletion, file execution, network upload, stealth, or kernel driver.

> This is an early development build, not a replacement for Microsoft Defender. Extension-based warnings are not proof of malware. Keep Windows Security enabled and use only harmless test files such as EICAR.

## Build on Windows 10/11

Requirements: Rust stable, CMake 3.21+, Visual Studio 2022 C++ build tools, and Qt 6 (MSVC 2022 kit).

### 1. Build the Rust engine
```powershell
cd engine
cargo build --release
```
Output: `engine/target/release/klewi-engine.exe`.

### 2. Build the Qt GUI
From the repository root, set the Qt CMake package path to your installed Qt kit:
```powershell
cmake -S gui -B gui/build -DCMAKE_PREFIX_PATH="C:/Qt/6.x.x/msvc2022_64"
cmake --build gui/build --config Release
```
Copy `engine/target/release/klewi-engine.exe` next to `KlewiAntivirus.exe` before launching.

## GitHub Actions
The Windows workflow builds the Rust engine and Qt application and uploads both executables as an artifact.

## Roadmap
1. Unit tests and signed detection definitions.
2. Quarantine with restore, explicit confirmation, and audit log.
3. Opt-in real-time monitoring.
4. Installer, signing, and Windows integration.
