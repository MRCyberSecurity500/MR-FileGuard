package engine

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// BackupRecord describes a timestamped encrypted backup file stored inside the archive directory.
type BackupRecord struct {
	ArchiveName  string `json:"archive_name"`
	ArchivePath  string `json:"archive_path"`
	OriginalName string `json:"original_name"`
	TargetPath   string `json:"target_path"`
	CapturedAt   string `json:"captured_at"`
	UnixTime     int64  `json:"unix_time"`
	SizeBytes    int64  `json:"size_bytes"`
	CanRestore   bool   `json:"can_restore"`
}

type archiveSortItem struct {
	record BackupRecord
	ts     time.Time
	seq    int
}

// CountBackupsForFile returns how many archived encrypted backups exist for targetPath in archiveDir.
func CountBackupsForFile(archiveDir, targetPath string) (int, error) {
	if strings.TrimSpace(archiveDir) == "" || strings.TrimSpace(targetPath) == "" {
		return 0, nil
	}

	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, fmt.Errorf("failed to read archive directory %q: %w", archiveDir, err)
	}

	base := filepath.Base(targetPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)

	count := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		if _, _, ok := parseBackupEntry(entry.Name(), stem, ext); ok {
			count++
		}
	}
	return count, nil
}

// ListArchiveBackups returns all archived .mrfg backup files in archiveDir ordered newest-first.
func ListArchiveBackups(archiveDir string, watchedFiles []string) ([]BackupRecord, error) {
	if strings.TrimSpace(archiveDir) == "" {
		return []BackupRecord{}, errors.New("archiveDir cannot be empty")
	}

	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		if os.IsNotExist(err) {
			return []BackupRecord{}, nil
		}
		return nil, fmt.Errorf("failed to read archive directory %q: %w", archiveDir, err)
	}

	targetIndex := loadArchiveTargets(filepath.Join(filepath.Dir(archiveDir), shadowDirName, archiveTargetsFile))

	items := make([]archiveSortItem, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}

		name := entry.Name()
		if !strings.HasSuffix(strings.ToLower(name), EncryptedArchiveExt) {
			continue
		}

		fullPath := filepath.Join(archiveDir, name)
		info, infoErr := entry.Info()
		var sizeBytes int64
		var modTime time.Time
		if infoErr == nil {
			sizeBytes = info.Size()
			modTime = info.ModTime()
		}

		rec := BackupRecord{
			ArchiveName: name,
			ArchivePath: fullPath,
			SizeBytes:   sizeBytes,
		}

		var ts time.Time
		var seq int
		matched := false

		if indexedTarget, hasIndex := targetIndex[name]; hasIndex && strings.TrimSpace(indexedTarget) != "" {
			if origName, parsedTS, parsedSeq, ok := parseGenericBackupEntry(name); ok {
				rec.TargetPath = indexedTarget
				rec.OriginalName = origName
				rec.CanRestore = true
				ts = parsedTS
				seq = parsedSeq
				matched = true
			}
		}

		if !matched {
			for _, target := range watchedFiles {
				base := filepath.Base(target)
				ext := filepath.Ext(base)
				stem := strings.TrimSuffix(base, ext)
				parsedTS, parsedSeq, ok := parseBackupEntry(name, stem, ext)
				if ok {
					rec.TargetPath = target
					rec.OriginalName = base
					rec.CanRestore = true
					ts = parsedTS
					seq = parsedSeq
					matched = true
					break
				}
			}
		}

		if !matched {
			if origName, parsedTS, parsedSeq, ok := parseGenericBackupEntry(name); ok {
				rec.OriginalName = origName
				ts = parsedTS
				seq = parsedSeq
			} else {
				rec.OriginalName = strings.TrimSuffix(name, EncryptedArchiveExt)
				ts = modTime
			}
		}

		if !ts.IsZero() {
			rec.CapturedAt = ts.Format("2006-01-02 15:04:05")
			rec.UnixTime = ts.Unix()
		}

		items = append(items, archiveSortItem{
			record: rec,
			ts:     ts,
			seq:    seq,
		})
	}

	sort.Slice(items, func(i, j int) bool {
		if !items[i].ts.Equal(items[j].ts) {
			return items[i].ts.After(items[j].ts)
		}
		if items[i].seq != items[j].seq {
			return items[i].seq > items[j].seq
		}
		return items[i].record.ArchiveName > items[j].record.ArchiveName
	})

	out := make([]BackupRecord, len(items))
	for i, item := range items {
		out[i] = item.record
	}
	return out, nil
}

// DeleteArchiveBackup removes a single backup file strictly inside archiveDir.
func DeleteArchiveBackup(archiveDir, archivePath string) error {
	if strings.TrimSpace(archiveDir) == "" || strings.TrimSpace(archivePath) == "" {
		return errors.New("archive directory and file path are required")
	}

	absDir, err := filepath.Abs(archiveDir)
	if err != nil {
		return fmt.Errorf("failed to resolve archive directory %q: %w", archiveDir, err)
	}
	absFile, err := filepath.Abs(archivePath)
	if err != nil {
		return fmt.Errorf("failed to resolve backup file %q: %w", archivePath, err)
	}

	if !isInsideDir(absDir, absFile) || strings.EqualFold(filepath.Clean(absDir), filepath.Clean(absFile)) {
		return fmt.Errorf("refusing to delete file outside archive directory: %q", archivePath)
	}

	info, err := os.Stat(absFile)
	if err != nil {
		return fmt.Errorf("failed to inspect backup file %q: %w", absFile, err)
	}
	if info.IsDir() {
		return fmt.Errorf("expected backup file, got directory %q", absFile)
	}

	if err := os.Remove(absFile); err != nil {
		return fmt.Errorf("failed to delete backup %q: %w", absFile, err)
	}

	indexPath := filepath.Join(filepath.Dir(absDir), shadowDirName, archiveTargetsFile)
	if idx := loadArchiveTargets(indexPath); len(idx) > 0 {
		base := filepath.Base(absFile)
		if _, exists := idx[base]; exists {
			delete(idx, base)
			_ = saveArchiveTargets(indexPath, idx)
		}
	}
	return nil
}

// RestoreBackup decrypts an archived .mrfg backup file back to targetPath while
// preserving any unarchived pre-restore changes and keeping the shadow cache synchronized.
func (sm *ShadowManager) RestoreBackup(ctx context.Context, archivePath, targetPath string) error {
	if sm == nil || sm.vault == nil {
		return errors.New("shadow manager is not initialized")
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if strings.TrimSpace(archivePath) == "" || strings.TrimSpace(targetPath) == "" {
		return errors.New("archivePath and targetPath are required")
	}

	absArchiveDir, err := filepath.Abs(sm.archiveDir)
	if err != nil {
		return err
	}
	absArchiveFile, err := filepath.Abs(archivePath)
	if err != nil {
		return err
	}
	if !isInsideDir(absArchiveDir, absArchiveFile) || strings.EqualFold(filepath.Clean(absArchiveDir), filepath.Clean(absArchiveFile)) {
		return fmt.Errorf("backup file %q is not inside archive directory %q", archivePath, sm.archiveDir)
	}

	info, err := os.Stat(absArchiveFile)
	if err != nil {
		return fmt.Errorf("backup file %q is unavailable: %w", absArchiveFile, err)
	}
	if info.IsDir() {
		return fmt.Errorf("backup path %q is a directory", absArchiveFile)
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("invalid target path %q: %w", targetPath, err)
	}
	if isInsideDir(absArchiveDir, absTarget) || isInsideDir(sm.backupDir, absTarget) {
		return fmt.Errorf("refusing to restore into backup directory: %q", absTarget)
	}

	archivePlainHash, err := sm.vault.DecryptFileSHA256(absArchiveFile)
	if err != nil {
		return fmt.Errorf("failed to verify and decrypt backup file %q: %w", absArchiveFile, err)
	}

	// Only snapshot the existing file and clear Read-Only if it currently exists on disk.
	// If the target file or its parent directory was deleted (os.ErrNotExist), skip this step cleanly.
	restorePerm := os.FileMode(0644)
	if st, statErr := os.Stat(absTarget); statErr == nil {
		if st.IsDir() {
			return fmt.Errorf("cannot restore file over existing directory %q", absTarget)
		}
		restorePerm = st.Mode().Perm()
		if currentHash, hashErr := sm.computeFileSHA256WithRetry(ctx, absTarget); hashErr == nil && currentHash != archivePlainHash {
			if _, seedErr := sm.SeedShadow(ctx, absTarget); seedErr != nil {
				return fmt.Errorf("failed to snapshot current file before restore: %w", seedErr)
			}
			if _, promErr := sm.PromoteToArchive(absTarget); promErr != nil {
				return fmt.Errorf("failed to archive current file before restore: %w", promErr)
			}
		}
		clearReadOnly(absTarget)
	} else if !errors.Is(statErr, os.ErrNotExist) {
		return fmt.Errorf("failed to inspect target path %q: %w", absTarget, statErr)
	}

	targetDir := filepath.Dir(absTarget)
	if err := os.MkdirAll(targetDir, 0755); err != nil {
		return fmt.Errorf("failed to ensure target directory %q: %w", targetDir, err)
	}

	if err := retryWithBackoff(ctx, func() error {
		return sm.vault.DecryptToFile(absArchiveFile, absTarget, restorePerm)
	}); err != nil {
		return fmt.Errorf("failed to restore backup %q to %q: %w", absArchiveFile, absTarget, err)
	}

	if _, err := sm.SeedShadow(ctx, absTarget); err != nil {
		return fmt.Errorf("restored %q, but failed to update shadow cache: %w", absTarget, err)
	}
	return nil
}

func clearReadOnly(path string) {
	if runtime.GOOS != "windows" {
		_ = os.Chmod(path, 0644)
		return
	}
	ptr, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return
	}
	attrs, err := syscall.GetFileAttributes(ptr)
	if err != nil {
		return
	}
	const fileAttributeReadOnly = 0x1
	if attrs&fileAttributeReadOnly != 0 {
		_ = syscall.SetFileAttributes(ptr, attrs & ^uint32(fileAttributeReadOnly))
	}
}

func parseGenericBackupEntry(name string) (origName string, ts time.Time, seq int, ok bool) {
	if len(name) <= len(EncryptedArchiveExt) || !strings.EqualFold(name[len(name)-len(EncryptedArchiveExt):], EncryptedArchiveExt) {
		return "", time.Time{}, 0, false
	}
	plainName := name[:len(name)-len(EncryptedArchiveExt)]
	ext := filepath.Ext(plainName)
	withoutExt := strings.TrimSuffix(plainName, ext)
	const stampLen = len(archiveTimestampLayout)

	// Try <stem>_<YYYYMMDD_HHMMSS>
	if len(withoutExt) > stampLen+1 {
		idx := len(withoutExt) - stampLen
		if withoutExt[idx-1] == '_' {
			if parsed, err := time.ParseInLocation(archiveTimestampLayout, withoutExt[idx:], time.Local); err == nil {
				return withoutExt[:idx-1] + ext, parsed, 0, true
			}
		}
	}

	// Try <stem>_<YYYYMMDD_HHMMSS>_<seq>
	lastUnderscore := strings.LastIndexByte(withoutExt, '_')
	if lastUnderscore > stampLen+1 {
		seqStr := withoutExt[lastUnderscore+1:]
		if parsedSeq, err := strconv.Atoi(seqStr); err == nil && parsedSeq >= 1 {
			prefix := withoutExt[:lastUnderscore]
			if len(prefix) > stampLen+1 {
				idx := len(prefix) - stampLen
				if prefix[idx-1] == '_' {
					if parsed, err := time.ParseInLocation(archiveTimestampLayout, prefix[idx:], time.Local); err == nil {
						return prefix[:idx-1] + ext, parsed, parsedSeq, true
					}
				}
			}
		}
	}

	return "", time.Time{}, 0, false
}
