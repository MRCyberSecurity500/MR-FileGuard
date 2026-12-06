package engine

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestShadowDirectoryIsHiddenOnWindows(t *testing.T) {
	backupDir := filepath.Join(t.TempDir(), "backups")
	sm, err := NewShadowManager(backupDir, 10)
	if err != nil {
		t.Fatalf("NewShadowManager failed: %v", err)
	}

	if runtime.GOOS == "windows" {
		ptr, err := syscall.UTF16PtrFromString(sm.ShadowDir())
		if err != nil {
			t.Fatal(err)
		}
		attrs, err := syscall.GetFileAttributes(ptr)
		if err != nil {
			t.Fatalf("GetFileAttributes failed: %v", err)
		}
		if attrs&syscall.FILE_ATTRIBUTE_HIDDEN == 0 {
			t.Fatalf("expected .shadow directory %q to have FILE_ATTRIBUTE_HIDDEN", sm.ShadowDir())
		}
	}
}

func TestShadowLifecycleDeduplicationAndRotation(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	target := filepath.Join(tmp, "database.sqlite")

	if err := os.WriteFile(target, []byte("v1-original"), 0644); err != nil {
		t.Fatal(err)
	}

	sm, err := NewShadowManager(backupDir, 2)
	if err != nil {
		t.Fatalf("NewShadowManager failed: %v", err)
	}
	defer sm.Close()

	ctx := context.Background()
	if err := sm.Initialize(ctx, []string{target}); err != nil {
		t.Fatalf("Initialize failed: %v", err)
	}

	shadowPath, err := sm.ShadowFilePath(target)
	if err != nil {
		t.Fatal(err)
	}
	shadowRaw, err := os.ReadFile(shadowPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(shadowRaw, []byte("v1-original")) {
		t.Fatal("shadow file must be encrypted, found plaintext")
	}

	// Metadata-only touch (same content): must deduplicate and create zero archive backups.
	if err := os.Chtimes(target, time.Now().Add(time.Minute), time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	archived, updated, err := sm.HandleChange(ctx, target)
	if err != nil {
		t.Fatalf("HandleChange on metadata touch failed: %v", err)
	}
	if updated || archived != "" {
		t.Fatalf("expected deduplication (no archive, no update), got archived=%q updated=%v", archived, updated)
	}

	// Modify content -> v2: v1 must be promoted to encrypted .mrfg archive, shadow updated to v2.
	if err := os.WriteFile(target, []byte("v2-edited"), 0644); err != nil {
		t.Fatal(err)
	}
	archived1, updated, err := sm.HandleChange(ctx, target)
	if err != nil {
		t.Fatalf("HandleChange v2 failed: %v", err)
	}
	if !updated || archived1 == "" {
		t.Fatalf("expected v1 archived and shadow updated, got archived=%q updated=%v", archived1, updated)
	}
	if !strings.HasSuffix(archived1, EncryptedArchiveExt) {
		t.Fatalf("expected archive extension %s, got %q", EncryptedArchiveExt, archived1)
	}
	rawArc1, err := os.ReadFile(archived1)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(rawArc1, []byte("v1-original")) {
		t.Fatal("archive file must be encrypted, found plaintext")
	}
	dec1Path := filepath.Join(tmp, "dec1.txt")
	if err := sm.Vault().DecryptToFile(archived1, dec1Path, 0600); err != nil {
		t.Fatalf("failed to decrypt archive1: %v", err)
	}
	got1, err := os.ReadFile(dec1Path)
	if err != nil {
		t.Fatal(err)
	}
	if string(got1) != "v1-original" {
		t.Fatalf("expected decrypted archived content %q, got %q", "v1-original", string(got1))
	}

	// Modify content -> v3 and v4 to trigger rotation (maxBackups = 2).
	for _, content := range []string{"v3-edited", "v4-edited"} {
		if err := os.WriteFile(target, []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
		if _, _, err := sm.HandleChange(ctx, target); err != nil {
			t.Fatalf("HandleChange %s failed: %v", content, err)
		}
	}

	entries, err := os.ReadDir(sm.ArchiveDir())
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 2 {
		t.Fatalf("expected rotation to retain 2 archive files, got %d", len(entries))
	}

	// Delete target file: v4 must be promoted to archive and shadow removed.
	if err := os.Remove(target); err != nil {
		t.Fatal(err)
	}
	archivedDel, updated, err := sm.HandleChange(ctx, target)
	if err != nil {
		t.Fatalf("HandleChange on deletion failed: %v", err)
	}
	if !updated || archivedDel == "" {
		t.Fatalf("expected pre-deletion version archived, got archived=%q updated=%v", archivedDel, updated)
	}
	decDelPath := filepath.Join(tmp, "dec_del.txt")
	if err := sm.Vault().DecryptToFile(archivedDel, decDelPath, 0600); err != nil {
		t.Fatalf("failed to decrypt deleted archive: %v", err)
	}
	gotDel, err := os.ReadFile(decDelPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(gotDel) != "v4-edited" {
		t.Fatalf("expected %q in archive after deletion, got %q", "v4-edited", string(gotDel))
	}
}

func TestRetryWithBackoffHandlesLocksAndMaxAttempts(t *testing.T) {
	ctx := context.Background()

	attempts := 0
	err := retryWithBackoff(ctx, func() error {
		attempts++
		if attempts < 3 {
			return errSharingViolation
		}
		return nil
	})
	if err != nil {
		t.Fatalf("expected retryWithBackoff to succeed on attempt 3, got %v", err)
	}
	if attempts != 3 {
		t.Fatalf("expected 3 attempts, got %d", attempts)
	}

	attempts = 0
	err = retryWithBackoff(ctx, func() error {
		attempts++
		return errLockViolation
	})
	if !errors.Is(err, errLockViolation) {
		t.Fatalf("expected errLockViolation after max attempts, got %v", err)
	}
	if attempts != maxLockRetryAttempts {
		t.Fatalf("expected %d attempts, got %d", maxLockRetryAttempts, attempts)
	}
}

func TestShadowRefreshRecoversFromWindowsExclusiveLock(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows-specific exclusive lock test")
	}

	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	target := filepath.Join(tmp, "locked.txt")

	if err := os.WriteFile(target, []byte("initial"), 0644); err != nil {
		t.Fatal(err)
	}

	sm, err := NewShadowManager(backupDir, 5)
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()
	ctx := context.Background()
	if err := sm.Initialize(ctx, []string{target}); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(target, []byte("updated-while-locked"), 0644); err != nil {
		t.Fatal(err)
	}

	ptr, err := syscall.UTF16PtrFromString(target)
	if err != nil {
		t.Fatal(err)
	}
	// Open with shareMode=0 to simulate an external process holding an exclusive lock.
	handle, err := syscall.CreateFile(
		ptr,
		syscall.GENERIC_READ|syscall.GENERIC_WRITE,
		0,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
	if err != nil {
		t.Fatalf("CreateFile exclusive lock failed: %v", err)
	}

	released := make(chan struct{})
	go func() {
		time.Sleep(120 * time.Millisecond)
		_ = syscall.CloseHandle(handle)
		close(released)
	}()

	archived, updated, err := sm.HandleChange(ctx, target)
	<-released
	if err != nil {
		t.Fatalf("expected HandleChange to succeed after lock release via backoff, got: %v", err)
	}
	if !updated || archived == "" {
		t.Fatalf("expected archive and update after lock release, got archived=%q updated=%v", archived, updated)
	}
}
