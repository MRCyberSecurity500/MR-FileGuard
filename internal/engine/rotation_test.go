package engine

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestRotateBackupsKeepsNewestAndIgnoresOtherFiles(t *testing.T) {
	archiveDir := t.TempDir()
	target := filepath.Join("C:\\Important", "database.sqlite")
	similarTarget := filepath.Join("C:\\Important", "database_extra.sqlite")

	baseTime := time.Date(2026, 12, 5, 10, 0, 0, 0, time.Local)
	expectedNames := []string{
		ArchiveFilename(target, baseTime.Add(0*time.Second), 0),
		ArchiveFilename(target, baseTime.Add(1*time.Second), 0),
		ArchiveFilename(target, baseTime.Add(1*time.Second), 1),
		ArchiveFilename(target, baseTime.Add(2*time.Second), 0),
		ArchiveFilename(target, baseTime.Add(3*time.Second), 0),
	}

	for _, name := range expectedNames {
		if err := os.WriteFile(filepath.Join(archiveDir, name), []byte(name), 0644); err != nil {
			t.Fatal(err)
		}
	}

	// File with similar prefix must never be deleted by rotation of database.sqlite.
	unrelated := ArchiveFilename(similarTarget, baseTime, 0)
	if err := os.WriteFile(filepath.Join(archiveDir, unrelated), []byte("keep"), 0644); err != nil {
		t.Fatal(err)
	}

	removed, err := RotateBackups(archiveDir, target, 2)
	if err != nil {
		t.Fatalf("RotateBackups failed: %v", err)
	}
	if len(removed) != 3 {
		t.Fatalf("expected 3 removed files, got %d: %v", len(removed), removed)
	}

	// Oldest 3 must be deleted; newest 2 must remain.
	for _, oldName := range expectedNames[:3] {
		if _, err := os.Stat(filepath.Join(archiveDir, oldName)); !os.IsNotExist(err) {
			t.Fatalf("expected %s to be deleted", oldName)
		}
	}
	for _, keepName := range expectedNames[3:] {
		if _, err := os.Stat(filepath.Join(archiveDir, keepName)); err != nil {
			t.Fatalf("expected %s to remain, got err: %v", keepName, err)
		}
	}
	if _, err := os.Stat(filepath.Join(archiveDir, unrelated)); err != nil {
		t.Fatalf("expected unrelated file %s to remain, got err: %v", unrelated, err)
	}
}

func TestRotateBackupsNoExtensionAndValidation(t *testing.T) {
	archiveDir := t.TempDir()
	target := filepath.Join("C:\\Important", "hosts")
	baseTime := time.Date(2026, 12, 5, 12, 0, 0, 0, time.Local)

	for i := 0; i < 3; i++ {
		name := ArchiveFilename(target, baseTime.Add(time.Duration(i)*time.Minute), 0)
		if err := os.WriteFile(filepath.Join(archiveDir, name), []byte("host"), 0644); err != nil {
			t.Fatal(err)
		}
	}

	removed, err := RotateBackups(archiveDir, target, 1)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(removed) != 2 {
		t.Fatalf("expected 2 removed backups, got %d", len(removed))
	}

	if _, err := RotateBackups(archiveDir, target, 0); err == nil {
		t.Fatal("expected error for maxBackups=0")
	}
}
