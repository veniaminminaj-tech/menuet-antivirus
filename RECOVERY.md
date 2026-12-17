# Klewi Antivirus — Recovery mode

## Running from Windows Recovery Environment (WinRE)

The repository builds a separate **console-only Rust executable** named
`klewi-recovery.exe`. It does not require the Qt desktop application and is
intended for offline scanning and read-only process listing from Windows 10/11 Recovery Environment.

### Prepare a USB drive (on a working Windows PC)
1. Download the `KlewiAntivirus-Windows-x64` artifact from the latest successful GitHub Actions run.
2. Copy `klewi-recovery.exe`, `START-KLEWI-RECOVERY.cmd`, and `START-KLEWI.cmd` to the root of a FAT32 or NTFS USB drive.
3. Boot into Windows Recovery Environment and open **Troubleshoot → Advanced options → Command Prompt**.
4. Identify the Windows volume. Drive letters often change in WinRE:
   ```cmd
   diskpart
   list volume
   exit
   ```
5. Find the USB drive letter (for example `E:`) and Windows volume letter (for example `D:`).
6. Run `START-KLEWI.cmd` from the USB drive and choose **Recovery Environment**, or run the recovery-specific launcher directly:
   ```cmd
   E:
   START-KLEWI-RECOVERY.cmd
   ```
   Or run directly:
   ```cmd
   E:\klewi-recovery.exe D:\ --report E:\klewi-recovery-report.json
   ```
   Replace letters with the ones shown on your computer.

### Recovery task manager
Run the launcher and choose **View running processes**, or execute:
```cmd
E:\klewi-recovery.exe --processes
```
This uses the native Windows process snapshot API and does not depend on `tasklist.exe`. It prints image name, PID and parent PID. This mode is read-only; it does not terminate processes or inspect live process memory.

### What the offline scanner does
- Recursively reads accessible files on the selected volume.
- Computes SHA-256 hashes.
- Detects the harmless EICAR antivirus test signature.
- Marks executable/script extensions as **REVIEW**, not as confirmed malware.
- Writes a JSON report to the chosen USB location.
- Does not execute, delete, quarantine, or modify scanned files.
- Does not unlock BitLocker volumes; unlock an encrypted volume using the official Windows recovery workflow first.

### Limitations and safety
This is an early offline scanner, not a full malware-removal or boot-repair product and not a replacement for Microsoft Defender Offline. It has no full malware signature database yet. A clean result does not prove a system is malware-free. Keep the report on the USB drive and review it from normal Windows. Never delete system files based only on an extension warning.
