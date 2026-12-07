package engine

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"

	"fileguard/internal/config"
	"github.com/fsnotify/fsnotify"
)

type backupRecord struct {
	targetPath  string
	archivePath string
}

func startTestWatcher(t *testing.T, cfg *config.Config) (*ShadowManager, chan backupRecord, chan error, context.CancelFunc, <-chan error) {
	t.Helper()

	sm, err := NewShadowManager(cfg.BackupDir, cfg.MaxBackupsPerFile)
	if err != nil {
		t.Fatalf("NewShadowManager failed: %v", err)
	}

	backups := make(chan backupRecord, 16)
	errs := make(chan error, 16)

	w, err := NewWatcher(
		cfg,
		sm,
		WithOnBackup(func(targetPath, archivePath string) {
			backups <- backupRecord{targetPath: targetPath, archivePath: archivePath}
		}),
		WithOnError(func(err error) {
			errs <- err
		}),
	)
	if err != nil {
		sm.Close()
		t.Fatalf("NewWatcher failed: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- w.Start(ctx)
	}()

	// Wait until initial shadow copy exists for the first watched target so Start has finished Initialize.
	if len(cfg.WatchedFiles) > 0 {
		firstShadow, err := sm.ShadowFilePath(cfg.WatchedFiles[0])
		if err != nil {
			cancel()
			sm.Close()
			t.Fatal(err)
		}
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) {
			if _, statErr := os.Stat(firstShadow); statErr == nil {
				break
			}
			time.Sleep(10 * time.Millisecond)
		}
		if _, statErr := os.Stat(firstShadow); statErr != nil {
			cancel()
			sm.Close()
			t.Fatalf("shadow cache was not initialized in time: %v", statErr)
		}
	} else {
		time.Sleep(80 * time.Millisecond)
	}

	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("Watcher.Start returned unexpected error on shutdown: %v", err)
		}
		sm.Close()
	})

	return sm, backups, errs, cancel, done
}

func readDecryptedArchive(t *testing.T, sm *ShadowManager, archivePath string) string {
	t.Helper()
	decPath := filepath.Join(t.TempDir(), "decrypted.bin")
	if err := sm.Vault().DecryptToFile(archivePath, decPath, 0600); err != nil {
		t.Fatalf("DecryptToFile(%q) failed: %v", archivePath, err)
	}
	b, err := os.ReadFile(decPath)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func waitForBackup(t *testing.T, backups <-chan backupRecord, errs <-chan error) backupRecord {
	t.Helper()
	select {
	case rec := <-backups:
		return rec
	case err := <-errs:
		t.Fatalf("unexpected watcher error: %v", err)
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for debounced backup")
	}
	return backupRecord{}
}

func TestWatcherDebounceCoalescesBurstWrites(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "watched")
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(watchDir, 0755); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(watchDir, "config.ini")
	if err := os.WriteFile(target, []byte("original-content"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        120,
		WatchedFiles:      []string{target},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	sm, backups, errs, _, _ := startTestWatcher(t, cfg)

	// Burst of 3 rapid writes inside the 120ms debounce window should yield 1 backup of original-content.
	for _, content := range []string{"burst-1", "burst-2", "burst-final"} {
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		time.Sleep(15 * time.Millisecond)
	}

	rec := waitForBackup(t, backups, errs)
	if got := readDecryptedArchive(t, sm, rec.archivePath); got != "original-content" {
		t.Fatalf("expected archived original %q, got %q", "original-content", got)
	}

	// Ensure no duplicate second backup arrives for the same burst.
	select {
	case extra := <-backups:
		t.Fatalf("expected single coalesced backup, got extra backup: %+v", extra)
	case err := <-errs:
		t.Fatalf("unexpected watcher error: %v", err)
	case <-time.After(250 * time.Millisecond):
	}
}

func TestWatcherHandlesAtomicSavesRepeatedly(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "watched")
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(watchDir, 0755); err != nil {
		t.Fatal(err)
	}

	target := filepath.Join(watchDir, "database.sqlite")
	if err := os.WriteFile(target, []byte("v1-clean"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        100,
		WatchedFiles:      []string{target},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	sm, backups, errs, _, _ := startTestWatcher(t, cfg)

	// Simulate Atomic Save #1: write temp -> delete original -> rename temp to target.
	tmpSave1 := filepath.Join(watchDir, "database.sqlite.tmp")
	if err := os.WriteFile(tmpSave1, []byte("v2-atomic"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpSave1, target); err != nil {
		t.Fatal(err)
	}

	rec1 := waitForBackup(t, backups, errs)
	if got1 := readDecryptedArchive(t, sm, rec1.archivePath); got1 != "v1-clean" {
		t.Fatalf("atomic save #1: expected %q, got %q", "v1-clean", got1)
	}

	// Simulate Atomic Save #2 to verify parent directory watch remained intact.
	tmpSave2 := filepath.Join(watchDir, "database.sqlite.tmp2")
	if err := os.WriteFile(tmpSave2, []byte("v3-atomic"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmpSave2, target); err != nil {
		t.Fatal(err)
	}

	rec2 := waitForBackup(t, backups, errs)
	if got2 := readDecryptedArchive(t, sm, rec2.archivePath); got2 != "v2-atomic" {
		t.Fatalf("atomic save #2: expected %q, got %q", "v2-atomic", got2)
	}
}

func TestWatcherFiltersUnrelatedAndBackupDirEventsAndIndependentFiles(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "watched")
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(watchDir, 0755); err != nil {
		t.Fatal(err)
	}

	fileA := filepath.Join(watchDir, "a.txt")
	fileB := filepath.Join(watchDir, "b.txt")
	unrelated := filepath.Join(watchDir, "unrelated.txt")
	if err := os.WriteFile(fileA, []byte("A1"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(fileB, []byte("B1"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        80,
		WatchedFiles:      []string{fileA, fileB},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	sm, backups, errs, _, _ := startTestWatcher(t, cfg)

	// Unrelated file in same directory + file inside backupDir must be ignored.
	if err := os.WriteFile(unrelated, []byte("ignored"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(backupDir, "noise.txt"), []byte("ignored"), 0644); err != nil {
		t.Fatal(err)
	}
	// Identical content rewrite on fileA must deduplicate (no backup created).
	if err := os.WriteFile(fileA, []byte("A1"), 0644); err != nil {
		t.Fatal(err)
	}

	select {
	case rec := <-backups:
		t.Fatalf("expected no backups for unrelated/backupDir/identical writes, got: %+v", rec)
	case err := <-errs:
		t.Fatalf("unexpected watcher error: %v", err)
	case <-time.After(200 * time.Millisecond):
	}

	// Modify both target files concurrently; both should trigger independent backups.
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_ = os.WriteFile(fileA, []byte("A2"), 0644)
	}()
	go func() {
		defer wg.Done()
		_ = os.WriteFile(fileB, []byte("B2"), 0644)
	}()
	wg.Wait()

	got := make(map[string]string, 2)
	for i := 0; i < 2; i++ {
		rec := waitForBackup(t, backups, errs)
		got[filepath.Base(rec.targetPath)] = readDecryptedArchive(t, sm, rec.archivePath)
	}

	if got["a.txt"] != "A1" || got["b.txt"] != "B1" {
		t.Fatalf("unexpected backups for independent files: %+v", got)
	}
}

func TestWatcherIgnoresChmodAndBackupDirEventsDirectly(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "watched")
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(watchDir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(watchDir, "doc.txt")
	if err := os.WriteFile(target, []byte("doc"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 5,
		DebounceMs:        50,
		WatchedFiles:      []string{target},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	sm, err := NewShadowManager(cfg.BackupDir, cfg.MaxBackupsPerFile)
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()
	w, err := NewWatcher(cfg, sm)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()

	ctx := context.Background()
	w.handleFSEvent(ctx, fsnotify.Event{Name: target, Op: fsnotify.Chmod})
	w.handleFSEvent(ctx, fsnotify.Event{Name: filepath.Join(backupDir, "archive", "doc.txt"), Op: fsnotify.Write})

	w.mu.Lock()
	timerCount := len(w.timers)
	w.mu.Unlock()
	if timerCount != 0 {
		t.Fatalf("expected 0 scheduled timers for Chmod and backupDir events, got %d", timerCount)
	}
}

func TestWatcherMonitorsWatchedDirsRecursively(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "project")
	subDir := filepath.Join(watchDir, "sub")
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(subDir, 0755); err != nil {
		t.Fatal(err)
	}

	existingNested := filepath.Join(subDir, "secret.txt")
	if err := os.WriteFile(existingNested, []byte("nested-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	cfg := &config.Config{
		BackupDir:         backupDir,
		MaxBackupsPerFile: 10,
		DebounceMs:        80,
		WatchedDirs:       []string{watchDir},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}

	sm, backups, errs, _, _ := startTestWatcher(t, cfg)

	// Wait until initial shadow for existingNested is seeded.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !sm.HasShadow(existingNested) {
		time.Sleep(10 * time.Millisecond)
	}
	if !sm.HasShadow(existingNested) {
		t.Fatal("expected initial shadow for nested file inside watched_dirs")
	}

	// Modify existing nested file -> must archive nested-v1.
	if err := os.WriteFile(existingNested, []byte("nested-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	rec1 := waitForBackup(t, backups, errs)
	if got := readDecryptedArchive(t, sm, rec1.archivePath); got != "nested-v1" {
		t.Fatalf("expected %q, got %q", "nested-v1", got)
	}

	// Create a new subfolder and new file at runtime, wait for shadow seed, then modify it.
	newSub := filepath.Join(watchDir, "dynamic_sub")
	if err := os.MkdirAll(newSub, 0755); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)

	newFile := filepath.Join(newSub, "notes.txt")
	if err := os.WriteFile(newFile, []byte("dyn-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	deadline = time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) && !sm.HasShadow(newFile) {
		time.Sleep(15 * time.Millisecond)
	}
	if !sm.HasShadow(newFile) {
		t.Fatal("expected dynamic file in new subfolder to get shadow copy")
	}

	if err := os.WriteFile(newFile, []byte("dyn-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	rec2 := waitForBackup(t, backups, errs)
	if got := readDecryptedArchive(t, sm, rec2.archivePath); got != "dyn-v1" {
		t.Fatalf("expected %q, got %q", "dyn-v1", got)
	}
}

func TestWatcherStartCloseNoGoroutineLeak(t *testing.T) {
	tmp := t.TempDir()
	watchDir := filepath.Join(tmp, "watched")
	backupDir := filepath.Join(tmp, "backups")
	if err := os.MkdirAll(watchDir, 0755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(watchDir, "leak_check.txt")
	if err := os.WriteFile(target, []byte("seed-0"), 0644); err != nil {
		t.Fatal(err)
	}

	runCycle := func(iter int) {
		cfg := &config.Config{
			BackupDir:         backupDir,
			MaxBackupsPerFile: 5,
			DebounceMs:        40,
			WatchedFiles:      []string{target},
			WatchedDirs:       []string{watchDir},
		}
		if err := cfg.Validate(); err != nil {
			t.Fatal(err)
		}

		sm, err := NewShadowManager(cfg.BackupDir, cfg.MaxBackupsPerFile)
		if err != nil {
			t.Fatal(err)
		}

		backedUp := make(chan struct{}, 2)
		w, err := NewWatcher(cfg, sm, WithOnBackup(func(string, string) {
			select {
			case backedUp <- struct{}{}:
			default:
			}
		}))
		if err != nil {
			sm.Close()
			t.Fatal(err)
		}

		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan error, 1)
		go func() {
			done <- w.Start(ctx)
		}()

		// Wait briefly for initial shadow seed, then schedule a real write event.
		deadline := time.Now().Add(2 * time.Second)
		for time.Now().Before(deadline) && !sm.HasShadow(target) {
			time.Sleep(10 * time.Millisecond)
		}

		_ = os.WriteFile(target, []byte("cycle-"+string(rune('A'+iter))), 0644)
		select {
		case <-backedUp:
		case <-time.After(1500 * time.Millisecond):
		}

		cancel()
		_ = w.Close()
		<-done
		sm.Close()
	}

	// Warm up one full cycle before measuring baseline goroutines so one-time runtime/fsnotify init is excluded.
	runCycle(0)
	time.Sleep(50 * time.Millisecond)
	runtime.GC()
	baseline := runtime.NumGoroutine()

	for i := 1; i <= 5; i++ {
		runCycle(i)
	}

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
		t.Fatalf("goroutine leak detected after Watcher stop/restart cycles: baseline=%d after=%d", baseline, after)
	}
}
