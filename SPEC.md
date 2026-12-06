# SPEC: FileGuardGo — Lightweight Windows File Protection Agent

## 1. Objective
A lightweight background daemon in Go for Windows that monitors specific critical files and creates a backup of the **original unedited version** immediately when any external process attempts to modify, overwrite, or delete them, while keeping CPU usage near 0% and RAM under 15 MB.

## 2. Directory Structure
FileGuardGo/
├── cmd/
│   └── fileguard/
│       └── main.go           # Entry point, config loader, graceful shutdown, System Tray
├── internal/
│   ├── config/
│   │   └── config.go         # JSON config parser & validation
│   ├── engine/
│   │   ├── watcher.go        # fsnotify directory watcher (handles atomic saves)
│   │   ├── shadow.go         # Shadow Cache manager & SHA-256 deduplication
│   │   └── rotation.go       # Backup retention & cleanup policy
│   └── tray/
│       └── tray.go           # Lightweight Windows System Tray icon & menu
├── config.json               # User configuration file
├── go.mod
└── README.md

## 3. Core Mechanics & Edge Cases
1. **Atomic Saves Handling:** Applications like MS Office, Notepad++, and VS Code save files by writing to a temp file (`file.tmp`), deleting the original, and renaming (`Rename`/`Create` event). Therefore, `watcher.go` must watch the **parent directory** of each target file and filter events strictly for the target filename.
2. **Pre-Modification Shadow Flow:**
   - **Startup:** Hash each target file (`SHA-256`) and copy it to `<backup_dir>/.shadow/<hash_of_path>.bak`.
   - **On Event (`Write`, `Create`, `Rename`, `Remove`):**
     - Trigger a 300ms **Debounce** timer per file to coalesce burst writes.
     - Immediately move/copy the existing `.shadow` file to `<backup_dir>/archive/<filename>_<YYYYMMDD_HHMMSS>.<ext>` (this preserves the exact state *before* the modification).
     - Wait until the external process releases its write lock on the target file, compute the new `SHA-256`, and if different from the previous hash, update the `.shadow` file for the next cycle.
3. **Backup Rotation:** Keep only `max_backups_per_file` (default: 10) in the archive folder; delete oldest backups automatically.
4. **Configuration (`config.json`):**
{
  "backup_dir": "C:\\FileGuardBackups",
  "max_backups_per_file": 10,
  "debounce_ms": 300,
  "watched_files": [
    "C:\\Important\\database.sqlite",
    "C:\\Important\\config.ini"
  ]
}