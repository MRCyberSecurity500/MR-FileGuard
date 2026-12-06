package engine

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestListCountRestoreAndDeleteArchiveBackups(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	target := filepath.Join(tmp, "notes.txt")
	if err := os.WriteFile(target, []byte("v1-content"), 0644); err != nil {
		t.Fatal(err)
	}

	sm, err := NewShadowManager(backupDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()
	ctx := context.Background()
	if err := sm.Initialize(ctx, []string{target}); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(target, []byte("v2-content"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sm.HandleChange(ctx, target); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(target, []byte("v3-content"), 0644); err != nil {
		t.Fatal(err)
	}
	if _, _, err := sm.HandleChange(ctx, target); err != nil {
		t.Fatal(err)
	}

	// Create an orphaned archive entry for a file no longer watched.
	orphanTime := time.Now().Add(-time.Hour)
	orphanName := ArchiveFilename("old.ini", orphanTime, 0)
	if err := os.WriteFile(filepath.Join(sm.ArchiveDir(), orphanName), []byte("old-ini"), 0644); err != nil {
		t.Fatal(err)
	}

	count, err := CountBackupsForFile(sm.ArchiveDir(), target)
	if err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("expected 2 backups for target, got %d", count)
	}

	records, err := ListArchiveBackups(sm.ArchiveDir(), []string{target})
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 3 {
		t.Fatalf("expected 3 archive records, got %d", len(records))
	}
	// Newest-first order: v2-content (most recent backup), then v1-content, then orphan.
	if !records[0].CanRestore || records[0].TargetPath != target {
		t.Fatalf("expected newest record to be restorable for target, got %+v", records[0])
	}
	if records[2].CanRestore {
		t.Fatalf("expected orphan record not to be restorable, got %+v", records[2])
	}

	// Restore v1-content (records[1]).
	if err := sm.RestoreBackup(ctx, records[1].ArchivePath, target); err != nil {
		t.Fatalf("RestoreBackup failed: %v", err)
	}
	restoredData, err := os.ReadFile(target)
	if err != nil {
		t.Fatal(err)
	}
	if string(restoredData) != "v1-content" {
		t.Fatalf("expected restored content %q, got %q", "v1-content", string(restoredData))
	}

	// Verify pre-restore v3-content was snapshotted into archive before overwrite.
	countAfterRestore, err := CountBackupsForFile(sm.ArchiveDir(), target)
	if err != nil {
		t.Fatal(err)
	}
	if countAfterRestore != 3 {
		t.Fatalf("expected 3 backups for target after pre-restore snapshot, got %d", countAfterRestore)
	}

	// Delete orphan archive safely; path traversal outside archiveDir must be rejected.
	if err := DeleteArchiveBackup(sm.ArchiveDir(), target); err == nil {
		t.Fatal("expected error deleting file outside archiveDir")
	}
	if err := sm.RestoreBackup(ctx, target, filepath.Join(tmp, "escape.txt")); err == nil {
		t.Fatal("expected error restoring from file outside archiveDir")
	}
	if err := sm.RestoreBackup(ctx, records[1].ArchivePath, filepath.Join(backupDir, "evil.txt")); err == nil {
		t.Fatal("expected error restoring into backupDir")
	}
	if err := DeleteArchiveBackup(sm.ArchiveDir(), filepath.Join(sm.ArchiveDir(), orphanName)); err != nil {
		t.Fatalf("DeleteArchiveBackup failed: %v", err)
	}
}

func TestRestoreWhenTargetFileOrFolderDeletedAndReadOnly(t *testing.T) {
	tmp := t.TempDir()
	backupDir := filepath.Join(tmp, "backups")
	watchedDir := filepath.Join(tmp, "project")
	nestedSub := filepath.Join(watchedDir, "nested", "deep")
	nestedFile := filepath.Join(nestedSub, "config.ini")
	if err := os.MkdirAll(nestedSub, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(nestedFile, []byte("original-ini-v1"), 0644); err != nil {
		t.Fatal(err)
	}

	sm, err := NewShadowManager(backupDir, 10)
	if err != nil {
		t.Fatal(err)
	}
	defer sm.Close()

	ctx := context.Background()
	if err := sm.Initialize(ctx, []string{nestedFile}); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(nestedFile, []byte("edited-ini-v2"), 0644); err != nil {
		t.Fatal(err)
	}
	archivePath, _, err := sm.HandleChange(ctx, nestedFile)
	if err != nil || archivePath == "" {
		t.Fatalf("HandleChange failed: archivePath=%q err=%v", archivePath, err)
	}

	// Delete the entire watched folder tree completely from disk.
	if err := os.RemoveAll(watchedDir); err != nil {
		t.Fatal(err)
	}

	// Even with empty watchedFiles passed to ListArchiveBackups, archive_targets.json must allow Restore.
	records, err := ListArchiveBackups(sm.ArchiveDir(), nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(records) != 1 || !records[0].CanRestore || records[0].TargetPath != nestedFile {
		t.Fatalf("expected restorable record with TargetPath=%q after full folder deletion, got %+v", nestedFile, records)
	}

	// Restore must recreate missing directories and restore v1.
	if err := sm.RestoreBackup(ctx, records[0].ArchivePath, records[0].TargetPath); err != nil {
		t.Fatalf("RestoreBackup after full folder deletion failed: %v", err)
	}
	got, err := os.ReadFile(nestedFile)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "original-ini-v1" {
		t.Fatalf("expected restored content %q, got %q", "original-ini-v1", string(got))
	}

	// Mark restored file Read-Only and restore edited-ini-v2 over it; clearReadOnly must allow overwrite.
	if err := os.Chmod(nestedFile, 0444); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmp, "probe.txt"), []byte("ok"), 0644); err != nil {
		t.Fatal(err)
	}
	// Trigger backup of edited-ini-v2? Wait: records had original-ini-v1; restore again over Read-Only file.
	if err := sm.RestoreBackup(ctx, records[0].ArchivePath, nestedFile); err != nil {
		t.Fatalf("RestoreBackup over Read-Only file failed: %v", err)
	}
}
