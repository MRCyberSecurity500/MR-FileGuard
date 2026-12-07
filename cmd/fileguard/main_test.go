package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"sync"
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

	// Allow any active post-archive shadow read / Windows Defender scan to release handles cleanly before deleting.
	time.Sleep(120 * time.Millisecond)

	// 3. Delete BOTH the entire watched folder and the single file's parent directory completely!
	removeDirRetry := func(dir string) {
		t.Helper()
		rmDeadline := time.Now().Add(2 * time.Second)
		for {
			err := os.RemoveAll(dir)
			if err == nil {
				return
			}
			if time.Now().After(rmDeadline) {
				t.Fatal(err)
			}
			time.Sleep(25 * time.Millisecond)
		}
	}
	removeDirRetry(watchedFolder)
	removeDirRetry(singleParent)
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

type capturedUIEvent struct {
	entry  ActivityEntry
	notify bool
}

func TestAppControllerEventPushAndCleanShutdownNoLeak(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	watchedDir := filepath.Join(tmp, "folder")
	if err := os.MkdirAll(watchedDir, 0755); err != nil {
		t.Fatal(err)
	}
	fileA := filepath.Join(tmp, "a.txt")
	if err := os.WriteFile(fileA, []byte("alpha-v1"), 0644); err != nil {
		t.Fatal(err)
	}
	fileB := filepath.Join(watchedDir, "b.txt")
	if err := os.WriteFile(fileB, []byte("beta-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 5,
		DebounceMs:        60,
		WatchedFiles:      []string{},
		WatchedDirs:       []string{},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	// Warm up one controller cycle so baseline excludes one-time initialization goroutines.
	warmApp, err := newAppController(cfgPath, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := warmApp.startMonitoring(); err != nil {
		warmApp.Shutdown()
		t.Fatal(err)
	}
	warmApp.Shutdown()
	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	baseline := runtime.NumGoroutine()

	app, err := newAppController(cfgPath, cfg)
	if err != nil {
		t.Fatal(err)
	}

	events := make(chan capturedUIEvent, 16)
	var mu sync.Mutex
	var recorded []capturedUIEvent
	app.setOnChange(func(ev ActivityEntry, notify bool) {
		item := capturedUIEvent{entry: ev, notify: notify}
		mu.Lock()
		recorded = append(recorded, item)
		mu.Unlock()
		select {
		case events <- item:
		default:
		}
	})

	if err := app.startMonitoring(); err != nil {
		app.Shutdown()
		t.Fatal(err)
	}

	// 1. Add watched file & folder -> should push immediate "encrypt" events.
	if _, err := app.AddWatchedFile(fileA); err != nil {
		app.Shutdown()
		t.Fatal(err)
	}
	if _, err := app.AddWatchedDir(watchedDir); err != nil {
		app.Shutdown()
		t.Fatal(err)
	}

	// Allow watcher to initialize shadows for fileA & fileB.
	time.Sleep(150 * time.Millisecond)

	// 2. Modify watched file -> should push immediate "backup" event with notify=true.
	if err := os.WriteFile(fileA, []byte("alpha-v2"), 0644); err != nil {
		app.Shutdown()
		t.Fatal(err)
	}

	waitEventKind := func(kind string, timeout time.Duration) capturedUIEvent {
		t.Helper()
		deadline := time.Now().Add(timeout)
		for time.Now().Before(deadline) {
			mu.Lock()
			for _, item := range recorded {
				if item.entry.Kind == kind {
					mu.Unlock()
					return item
				}
			}
			mu.Unlock()
			select {
			case <-events:
			case <-time.After(25 * time.Millisecond):
			}
		}
		mu.Lock()
		defer mu.Unlock()
		t.Fatalf("timed out waiting for pushed UI event kind=%q; got=%+v", kind, recorded)
		return capturedUIEvent{}
	}

	encryptEv := waitEventKind("encrypt", 1*time.Second)
	if encryptEv.notify {
		t.Fatalf("expected UI-initiated encrypt event notify=false, got true")
	}

	backupEv := waitEventKind("backup", 3*time.Second)
	if !backupEv.notify {
		t.Fatalf("expected watcher backup push event notify=true, got false")
	}

	// 3. Toggle pause/resume cycles and verify Restore pushes "restore" event.
	for i := 0; i < 3; i++ {
		paused, err := app.TogglePause()
		if err != nil || !paused {
			app.Shutdown()
			t.Fatalf("pause cycle %d failed: paused=%v err=%v", i, paused, err)
		}
		paused, err = app.TogglePause()
		if err != nil || paused {
			app.Shutdown()
			t.Fatalf("resume cycle %d failed: paused=%v err=%v", i, paused, err)
		}
	}

	st, err := app.GetDashboardState()
	if err != nil || len(st.Backups) == 0 {
		app.Shutdown()
		t.Fatalf("expected backup before restore test, got len=%d err=%v", len(st.Backups), err)
	}
	if _, err := app.RestoreBackup(st.Backups[0].ArchivePath, fileA); err != nil {
		app.Shutdown()
		t.Fatal(err)
	}
	_ = waitEventKind("restore", 1*time.Second)

	// Simulate Minimize to Tray memory reclaim + clean shutdown.
	debug.FreeOSMemory()
	app.Shutdown()

	deadline := time.Now().Add(1 * time.Second)
	var after int
	for time.Now().Before(deadline) {
		runtime.GC()
		after = runtime.NumGoroutine()
		if after <= baseline {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if after > baseline {
		t.Fatalf("goroutine leak detected after appController restart/shutdown: baseline=%d after=%d", baseline, after)
	}
}

func TestResolveConfigPathAnchorsDefaultToExeDir(t *testing.T) {
	tmp := t.TempDir()
	exeDir := filepath.Join(tmp, "ProgramFiles", "MR FileGuard")
	cwd := filepath.Join(tmp, "Windows", "System32")
	if err := os.MkdirAll(exeDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(cwd, 0755); err != nil {
		t.Fatal(err)
	}
	// Even if CWD happens to contain a decoy config.json, default config.json must stay in exeDir.
	if err := os.WriteFile(filepath.Join(cwd, "config.json"), []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}

	got := resolveConfigPathWithDirs("config.json", exeDir, cwd)
	want := filepath.Join(exeDir, "config.json")
	if filepath.Clean(got) != filepath.Clean(want) {
		t.Fatalf("expected config path anchored to exeDir %q, got %q", want, got)
	}
}

func TestResilientStartupAfterWatchedFolderAndFileDeletion(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	watchedDir := filepath.Join(tmp, "watched_folder")
	nestedDir := filepath.Join(watchedDir, "nested")
	singleParent := filepath.Join(tmp, "single_parent")
	if err := os.MkdirAll(nestedDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(singleParent, 0755); err != nil {
		t.Fatal(err)
	}

	dirFile := filepath.Join(nestedDir, "doc.txt")
	singleFile := filepath.Join(singleParent, "cfg.ini")
	if err := os.WriteFile(dirFile, []byte("dir-v1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("ini-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	cfgPath := filepath.Join(tmp, "config.json")
	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 5,
		DebounceMs:        60,
		WatchedFiles:      []string{singleFile},
		WatchedDirs:       []string{watchedDir},
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}

	app1, err := newAppController(cfgPath, cfg)
	if err != nil {
		t.Fatalf("initial newAppController failed: %v", err)
	}
	if err := app1.startMonitoring(); err != nil {
		app1.Shutdown()
		t.Fatalf("initial startMonitoring failed: %v", err)
	}

	time.Sleep(120 * time.Millisecond)
	if err := os.WriteFile(dirFile, []byte("dir-v2"), 0644); err != nil {
		app1.Shutdown()
		t.Fatal(err)
	}
	if err := os.WriteFile(singleFile, []byte("ini-v2"), 0644); err != nil {
		app1.Shutdown()
		t.Fatal(err)
	}

	deadline := time.Now().Add(3 * time.Second)
	var dirArchive, fileArchive string
	for time.Now().Before(deadline) {
		st, stErr := app1.GetDashboardState()
		if stErr == nil {
			for _, b := range st.Backups {
				if filepath.Clean(b.TargetPath) == filepath.Clean(dirFile) {
					dirArchive = b.ArchivePath
				}
				if filepath.Clean(b.TargetPath) == filepath.Clean(singleFile) {
					fileArchive = b.ArchivePath
				}
			}
			if dirArchive != "" && fileArchive != "" {
				break
			}
		}
		time.Sleep(25 * time.Millisecond)
	}
	app1.Shutdown()
	if dirArchive == "" || fileArchive == "" {
		t.Fatalf("expected backups before reboot simulation, got dirArchive=%q fileArchive=%q", dirArchive, fileArchive)
	}

	// Simulate user deleting the watched folder & watched file completely before reboot/restart.
	if err := os.RemoveAll(watchedDir); err != nil {
		t.Fatal(err)
	}
	if err := os.RemoveAll(singleParent); err != nil {
		t.Fatal(err)
	}

	// Fresh startup from config.json must succeed without fatal errors.
	loadedPath, loadedCfg, err := loadOrCreateConfig(cfgPath)
	if err != nil {
		t.Fatalf("expected resilient loadOrCreateConfig after deletion, got error: %v", err)
	}
	app2, err := newAppController(loadedPath, loadedCfg)
	if err != nil {
		t.Fatalf("expected resilient newAppController after deletion, got error: %v", err)
	}
	defer app2.Shutdown()

	if err := app2.startMonitoring(); err != nil {
		t.Fatalf("expected resilient startMonitoring after deletion, got error: %v", err)
	}

	st2, err := app2.GetDashboardState()
	if err != nil {
		t.Fatalf("GetDashboardState failed after resilient startup: %v", err)
	}
	if len(st2.WatchedDirs) != 1 || st2.WatchedDirs[0].Exists || st2.WatchedDirs[0].Status != "missing" || st2.WatchedDirs[0].FileCount != 0 || st2.WatchedDirs[0].BackupCount < 1 {
		t.Fatalf("unexpected missing WatchedDirs state: %+v", st2.WatchedDirs)
	}
	if len(st2.WatchedFiles) != 1 || st2.WatchedFiles[0].Exists || st2.WatchedFiles[0].Status != "missing" || st2.WatchedFiles[0].SizeBytes != 0 || st2.WatchedFiles[0].BackupCount < 1 {
		t.Fatalf("unexpected missing WatchedFiles state: %+v", st2.WatchedFiles)
	}
	if len(st2.MissingPaths) != 2 {
		t.Fatalf("expected 2 missing_paths reported in DashboardState, got %+v", st2.MissingPaths)
	}

	foundDirRestorable := false
	foundFileRestorable := false
	for _, b := range st2.Backups {
		if b.ArchivePath == dirArchive && b.CanRestore {
			foundDirRestorable = true
		}
		if b.ArchivePath == fileArchive && b.CanRestore {
			foundFileRestorable = true
		}
	}
	if !foundDirRestorable || !foundFileRestorable {
		t.Fatalf("expected both backups of deleted paths to remain restorable after restart, got %+v", st2.Backups)
	}

	// Restoring deleted folder file after resilient startup recreates folders and re-attaches watcher.
	stRestored, err := app2.RestoreBackup(dirArchive, dirFile)
	if err != nil {
		t.Fatalf("RestoreBackup(dirFile) after resilient startup failed: %v", err)
	}
	gotContent, err := os.ReadFile(dirFile)
	if err != nil || string(gotContent) != "dir-v1" {
		t.Fatalf("expected restored dirFile %q, got %q (err=%v)", "dir-v1", string(gotContent), err)
	}
	if len(stRestored.WatchedDirs) != 1 || !stRestored.WatchedDirs[0].Exists || stRestored.WatchedDirs[0].Status != "active" {
		t.Fatalf("expected restored folder status active in UI state, got %+v", stRestored.WatchedDirs)
	}
}
