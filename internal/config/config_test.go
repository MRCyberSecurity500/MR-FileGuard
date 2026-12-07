package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoadValidConfigAndDefaults(t *testing.T) {
	tmp := t.TempDir()
	target1 := filepath.Join(tmp, "database.sqlite")
	target2 := filepath.Join(tmp, "config.ini")
	if err := os.WriteFile(target1, []byte("db"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target2, []byte("ini"), 0644); err != nil {
		t.Fatal(err)
	}

	backupDir := filepath.Join(tmp, "backups")
	cfgPath := filepath.Join(tmp, "config.json")
	raw := `{
  "backup_dir": ` + jsonString(backupDir) + `,
  "watched_files": [
    ` + jsonString(target1) + `,
    ` + jsonString(target2) + `,
    ` + jsonString(target1) + `
  ]
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0644); err != nil {
		t.Fatal(err)
	}

	cfg, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("expected valid config, got error: %v", err)
	}

	if cfg.MaxBackupsPerFile != DefaultMaxBackupsPerFile {
		t.Fatalf("expected default MaxBackupsPerFile %d, got %d", DefaultMaxBackupsPerFile, cfg.MaxBackupsPerFile)
	}
	if cfg.DebounceMs != DefaultDebounceMs {
		t.Fatalf("expected default DebounceMs %d, got %d", DefaultDebounceMs, cfg.DebounceMs)
	}
	if len(cfg.WatchedFiles) != 2 {
		t.Fatalf("expected 2 deduplicated watched files, got %d", len(cfg.WatchedFiles))
	}
}

func TestValidateErrors(t *testing.T) {
	tmp := t.TempDir()
	existingFile := filepath.Join(tmp, "file.txt")
	if err := os.WriteFile(existingFile, []byte("hello"), 0644); err != nil {
		t.Fatal(err)
	}
	backupDir := filepath.Join(tmp, "backups")

	tests := []struct {
		name string
		cfg  *Config
	}{
		{
			name: "nil config",
			cfg:  nil,
		},
		{
			name: "empty backup_dir",
			cfg: &Config{
				BackupDir:         "   ",
				MaxBackupsPerFile: 5,
				DebounceMs:        300,
				WatchedFiles:      []string{existingFile},
			},
		},
		{
			name: "backup_dir is an existing file",
			cfg: &Config{
				BackupDir:         existingFile,
				MaxBackupsPerFile: 5,
				DebounceMs:        300,
				WatchedFiles:      []string{existingFile},
			},
		},
		{
			name: "watched path is a directory",
			cfg: &Config{
				BackupDir:         backupDir,
				MaxBackupsPerFile: 5,
				DebounceMs:        300,
				WatchedFiles:      []string{tmp},
			},
		},
		{
			name: "negative max_backups_per_file",
			cfg: &Config{
				BackupDir:         backupDir,
				MaxBackupsPerFile: -1,
				DebounceMs:        300,
				WatchedFiles:      []string{existingFile},
			},
		},
		{
			name: "negative debounce_ms",
			cfg: &Config{
				BackupDir:         backupDir,
				MaxBackupsPerFile: 5,
				DebounceMs:        -10,
				WatchedFiles:      []string{existingFile},
			},
		},
		{
			name: "invalid windows characters",
			cfg: &Config{
				BackupDir:         filepath.Join(tmp, "bad|dir"),
				MaxBackupsPerFile: 5,
				DebounceMs:        300,
				WatchedFiles:      []string{existingFile},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.cfg.Validate(); err == nil {
				t.Fatalf("expected validation error for %s, got nil", tc.name)
			}
		})
	}
}

func TestValidateRejectsWatchedFileInsideBackupDir(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(backupDir, 0755); err != nil {
		t.Fatal(err)
	}
	insideFile := filepath.Join(backupDir, "nested.txt")
	if err := os.WriteFile(insideFile, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 5,
		DebounceMs:        300,
		WatchedFiles:      []string{insideFile},
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("expected error when watched file is inside backup_dir")
	}
}

func TestValidateAllowsEmptyWatchedFilesAndSaveReload(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	cfgPath := filepath.Join(tmp, "nested", "config.json")

	cfg := &Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 12,
		DebounceMs:        250,
		WatchedFiles:      nil,
	}

	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("Save failed: %v", err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("Load after Save failed: %v", err)
	}
	if len(loaded.WatchedFiles) != 0 {
		t.Fatalf("expected 0 watched files, got %d", len(loaded.WatchedFiles))
	}
	if loaded.MaxBackupsPerFile != 12 || loaded.DebounceMs != 250 {
		t.Fatalf("unexpected loaded values: %+v", loaded)
	}
}

func TestValidateWatchedDirs(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	watchedDir := filepath.Join(tmp, "docs")
	nestedBackup := filepath.Join(watchedDir, "nested_backups")
	singleFile := filepath.Join(tmp, "a.txt")

	if err := os.MkdirAll(watchedDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(nestedBackup, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("ok"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        300,
		WatchedDirs:       []string{watchedDir, watchedDir},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("expected valid watched_dirs, got: %v", err)
	}
	if len(cfg.WatchedDirs) != 1 {
		t.Fatalf("expected deduplicated watched_dirs=1, got %d", len(cfg.WatchedDirs))
	}

	// Reject backup_dir inside watched folder.
	badCfg := &Config{
		BackupDir:         nestedBackup,
		MaxBackupsPerFile: 10,
		DebounceMs:        300,
		WatchedDirs:       []string{watchedDir},
	}
	if err := badCfg.Validate(); err == nil {
		t.Fatal("expected error when backup_dir is inside watched folder")
	}

	// Reject regular file in watched_dirs.
	fileAsDirCfg := &Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        300,
		WatchedDirs:       []string{singleFile},
	}
	if err := fileAsDirCfg.Validate(); err == nil {
		t.Fatal("expected error when watched_dirs contains a file")
	}
}

func TestValidateAllowsMissingWatchedPathsAndRelativeBackupDir(t *testing.T) {
	tmp := t.TempDir()
	missingFile := filepath.Join(tmp, "deleted_parent", "lost.txt")
	missingDir := filepath.Join(tmp, "deleted_folder")
	cfgDir := filepath.Join(tmp, "app_root")
	if err := os.MkdirAll(cfgDir, 0755); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(cfgDir, "config.json")
	raw := `{
  "backup_dir": "local_backups",
  "max_backups_per_file": 7,
  "debounce_ms": 200,
  "watched_files": [` + jsonString(missingFile) + `],
  "watched_dirs": [` + jsonString(missingDir) + `]
}`
	if err := os.WriteFile(cfgPath, []byte(raw), 0644); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(cfgPath)
	if err != nil {
		t.Fatalf("expected Load to tolerate missing watched paths, got: %v", err)
	}
	wantBackupDir := filepath.Join(cfgDir, "local_backups")
	if filepath.Clean(loaded.BackupDir) != filepath.Clean(wantBackupDir) {
		t.Fatalf("expected relative backup_dir resolved against config dir %q, got %q", wantBackupDir, loaded.BackupDir)
	}
	if len(loaded.WatchedFiles) != 1 || filepath.Clean(loaded.WatchedFiles[0]) != filepath.Clean(missingFile) {
		t.Fatalf("expected missing watched file retained, got %+v", loaded.WatchedFiles)
	}
	if len(loaded.WatchedDirs) != 1 || filepath.Clean(loaded.WatchedDirs[0]) != filepath.Clean(missingDir) {
		t.Fatalf("expected missing watched dir retained, got %+v", loaded.WatchedDirs)
	}
}

func jsonString(s string) string {
	b, _ := filepath.Abs(s)
	out := `"`
	for _, r := range b {
		switch r {
		case '\\':
			out += `\\`
		case '"':
			out += `\"`
		default:
			out += string(r)
		}
	}
	return out + `"`
}
