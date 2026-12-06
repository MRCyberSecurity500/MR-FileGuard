package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
	"time"

	"fileguard/internal/config"
)

func TestAcquireSingleInstanceMutex(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific mutex test")
	}

	mutexName := `Local\FileGuardGo_Test_Mutex_` + filepath.Base(t.TempDir())
	h1, err := acquireSingleInstanceMutex(mutexName)
	if err != nil {
		t.Fatalf("first acquireSingleInstanceMutex failed: %v", err)
	}
	defer func() {
		_ = syscall.CloseHandle(h1)
	}()

	h2, err := acquireSingleInstanceMutex(mutexName)
	if !errors.Is(err, errAlreadyRunning) {
		if h2 != 0 {
			_ = syscall.CloseHandle(h2)
		}
		t.Fatalf("expected errAlreadyRunning on second acquire, got handle=%v err=%v", h2, err)
	}
}

func TestAppControllerPauseResumeReloadAndUIMutations(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	watched := filepath.Join(tmp, "important.txt")
	secondFile := filepath.Join(tmp, "second.ini")
	if err := os.WriteFile(watched, []byte("initial-v1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secondFile, []byte("ini-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 5,
		DebounceMs:        100,
		WatchedFiles:      []string{},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatalf("config.Save failed: %v", err)
	}

	loaded, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("config.Load failed: %v", err)
	}

	app, err := newAppController(cfgPath, loaded)
	if err != nil {
		t.Fatalf("newAppController failed: %v", err)
	}
	defer app.Shutdown()

	if err := app.startMonitoring(); err != nil {
		t.Fatalf("startMonitoring with empty watched_files failed: %v", err)
	}

	// Add two files via controller API (auto-saves config.json).
	state, err := app.AddWatchedFile(watched)
	if err != nil {
		t.Fatalf("AddWatchedFile(watched) failed: %v", err)
	}
	if len(state.WatchedFiles) != 1 || state.WatchedFiles[0].SizeBytes != int64(len("initial-v1")) {
		t.Fatalf("unexpected state after AddWatchedFile: %+v", state)
	}

	state, err = app.AddWatchedFile(secondFile)
	if err != nil || len(state.WatchedFiles) != 2 {
		t.Fatalf("AddWatchedFile(secondFile) failed: state=%+v err=%v", state, err)
	}

	// Duplicate add must fail cleanly.
	if _, err := app.AddWatchedFile(watched); err == nil {
		t.Fatal("expected error when adding duplicate file")
	}

	// Update settings and verify persistence.
	state, err = app.UpdateSettings(15, 250)
	if err != nil {
		t.Fatalf("UpdateSettings failed: %v", err)
	}
	if state.MaxBackupsPerFile != 15 || state.DebounceMs != 250 {
		t.Fatalf("unexpected updated settings: %+v", state)
	}

	// Pause, resume, reload.
	paused, err := app.TogglePause()
	if err != nil || !paused {
		t.Fatalf("expected pause to succeed (paused=true), got paused=%v err=%v", paused, err)
	}
	paused, err = app.TogglePause()
	if err != nil || paused {
		t.Fatalf("expected resume to succeed (paused=false), got paused=%v err=%v", paused, err)
	}
	if err := app.ReloadConfig(); err != nil {
		t.Fatalf("ReloadConfig failed: %v", err)
	}

	// RestoreBackup must reject non-watched target paths.
	if _, err := app.RestoreBackup(filepath.Join(backupDir, "archive", "fake.mrfg"), filepath.Join(tmp, "unwatched.txt")); err == nil {
		t.Fatal("expected RestoreBackup to reject non-watched target path")
	}

	// Remove second file and verify persisted config.json.
	state, err = app.RemoveWatchedFile(secondFile)
	if err != nil || len(state.WatchedFiles) != 1 {
		t.Fatalf("RemoveWatchedFile failed: state=%+v err=%v", state, err)
	}

	persisted, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("Load persisted config failed: %v", err)
	}
	if len(persisted.WatchedFiles) != 1 || persisted.MaxBackupsPerFile != 15 {
		t.Fatalf("unexpected persisted config: %+v", persisted)
	}

	// Add a watched folder and verify folder state + removal.
	watchFolder := filepath.Join(tmp, "project_folder")
	if err := os.MkdirAll(watchFolder, 0755); err != nil {
		t.Fatal(err)
	}
	folderFile := filepath.Join(watchFolder, "app.db")
	if err := os.WriteFile(folderFile, []byte("db-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	state, err = app.AddWatchedDir(watchFolder)
	if err != nil {
		t.Fatalf("AddWatchedDir failed: %v", err)
	}
	if len(state.WatchedDirs) != 1 || state.WatchedDirs[0].FileCount != 1 {
		t.Fatalf("expected 1 watched dir with FileCount=1, got %+v", state.WatchedDirs)
	}

	// Duplicate folder add must fail cleanly.
	if _, err := app.AddWatchedDir(watchFolder); err == nil {
		t.Fatal("expected error when adding duplicate watched folder")
	}

	state, err = app.RemoveWatchedDir(watchFolder)
	if err != nil || len(state.WatchedDirs) != 0 {
		t.Fatalf("RemoveWatchedDir failed: dirs=%+v err=%v", state.WatchedDirs, err)
	}
}

func TestFullFolderAndFileDeletionRestoreAndRewatch(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")

	// 1. Setup a watched folder with a nested file AND a separate watched file in its own folder.
	watchedFolder := filepath.Join(tmp, "watched_folder")
	nestedSub := filepath.Join(watchedFolder, "sub")
	folderFile := filepath.Join(nestedSub, "doc.txt")

	singleParent := filepath.Join(tmp, "single_parent")
	singleFile := filepath.Join(singleParent, "secret.ini")

	if err := os.MkdirAll(nestedSub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(singleParent, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(folderFile, []byte("folder-v1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("single-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        80,
		WatchedFiles:      []string{singleFile},
		WatchedDirs:       []string{watchedFolder},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	app, err := newAppController(cfgPath, cfg)
	if err != nil {
		t.Fatalf("newAppController failed: %v", err)
	}
	defer app.Shutdown()

	if err := app.startMonitoring(); err != nil {
		t.Fatalf("startMonitoring failed: %v", err)
	}

	// Wait until initial shadows for both targets are ready.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if app.shadow.HasShadow(folderFile) && app.shadow.HasShadow(singleFile) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	if !app.shadow.HasShadow(folderFile) || !app.shadow.HasShadow(singleFile) {
		t.Fatal("initial shadow copies were not created in time")
	}

	// 2. Modify both files so encrypted .mrfg backups of v1 are archived.
	if err := os.WriteFile(folderFile, []byte("folder-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("single-v2"), 0644); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(3 * time.Second)
	var folderV1Archive, singleV1Archive string
	for time.Now().Before(deadline) {
		st, stErr := app.GetDashboardState()
		if stErr == nil && len(st.Backups) >= 2 {
			for _, b := range st.Backups {
				if filepath.Clean(b.TargetPath) == filepath.Clean(folderFile) && folderV1Archive == "" {
					folderV1Archive = b.ArchivePath
				}
				if filepath.Clean(b.TargetPath) == filepath.Clean(singleFile) && singleV1Archive == "" {
					singleV1Archive = b.ArchivePath
				}
			}
			if folderV1Archive != "" && singleV1Archive != "" {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	if folderV1Archive == "" || singleV1Archive == "" {
		t.Fatalf("expected v1 backups for both targets, got folder=%q single=%q", folderV1Archive, singleV1Archive)
	}

	// 3. Delete BOTH the entire watched folder and the single file's parent directory completely!
	if err := os.RemoveAll(watchedFolder); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(singleParent); err != nil {
		t.Fatal(err)
	}
	// Let deletion events settle.
	time.Sleep(220 * time.Millisecond)

	// Verify GetDashboardState STILL marks v1 backups as CanRestore == true with exact TargetPath!
	stAfterDel, err := app.GetDashboardState()
	if err != nil {
		t.Fatal(err)
	}
	foundFolderBackup := false
	foundSingleBackup := false
	for _, b := range stAfterDel.Backups {
		if b.ArchivePath == folderV1Archive && b.CanRestore && filepath.Clean(b.TargetPath) == filepath.Clean(folderFile) {
			foundFolderBackup = true
		}
		if b.ArchivePath == singleV1Archive && b.CanRestore && filepath.Clean(b.TargetPath) == filepath.Clean(singleFile) {
			foundSingleBackup = true
		}
	}
	if !foundFolderBackup || !foundSingleBackup {
		t.Fatalf("expected deleted folder & file backups to remain restorable, got backups=%+v", stAfterDel.Backups)
	}

	// 4. Restore both deleted items -> must recreate directories, restore v1 content, and re-attach Watcher!
	stRestored1, err := app.RestoreBackup(folderV1Archive, folderFile)
	if err != nil {
		t.Fatalf("RestoreBackup(folderFile) after full deletion failed: %v", err)
	}
	stRestored2, err := app.RestoreBackup(singleV1Archive, singleFile)
	if err != nil {
		t.Fatalf("RestoreBackup(singleFile) after full deletion failed: %v", err)
	}

	gotFolder, err := os.ReadFile(folderFile)
	if err != nil || string(gotFolder) != "folder-v1" {
		t.Fatalf("expected restored folderFile %q, got %q (err=%v)", "folder-v1", string(gotFolder), err)
	}
	gotSingle, err := os.ReadFile(singleFile)
	if err != nil || string(gotSingle) != "single-v1" {
		t.Fatalf("expected restored singleFile %q, got %q (err=%v)", "single-v1", string(gotSingle), err)
	}
	if len(stRestored1.WatchedDirs) == 0 || stRestored1.WatchedDirs[0].FileCount != 1 {
		t.Fatalf("expected restored folder reflected in UI state, got %+v", stRestored1.WatchedDirs)
	}
	if len(stRestored2.WatchedFiles) == 0 || !stRestored2.WatchedFiles[0].Exists {
		t.Fatalf("expected restored single file reflected in UI state, got %+v", stRestored2.WatchedFiles)
	}

	// 5. Modify BOTH restored files again -> Watcher must still monitor them and archive v1!
	beforeCount := len(stRestored2.Backups)
	if err := os.WriteFile(folderFile, []byte("folder-v3-after-restore"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("single-v3-after-restore"), 0644); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(3 * time.Second)
	reWatchedCount := 0
	for time.Now().Before(deadline) {
		stNow, err := app.GetDashboardState()
		if err == nil && len(stNow.Backups) >= beforeCount+2 {
			reWatchedCount = len(stNow.Backups)
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	if reWatchedCount < beforeCount+2 {
		t.Fatalf("expected watcher to resume monitoring both restored files and create 2 new backups (had %d, got %d)", beforeCount, reWatchedCount)
	}
}
