package engine

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	archiveTimestampLayout = "20060102_150405"
	// EncryptedArchiveExt is the extension appended to all AES-256-GCM encrypted archives.
	EncryptedArchiveExt = ".mrfg"
)

type backupEntry struct {
	name string
	ts   time.Time
	seq  int
}

// ArchiveFilename formats an encrypted timestamped archive filename matching
// <filename>_<YYYYMMDD_HHMMSS>.<ext>.mrfg (or _<seq> on same-second collisions).
func ArchiveFilename(targetPath string, ts time.Time, seq int) string {
	base := filepath.Base(targetPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)
	stamp := ts.Format(archiveTimestampLayout)

	if seq > 0 {
		return fmt.Sprintf("%s_%s_%03d%s%s", stem, stamp, seq, ext, EncryptedArchiveExt)
	}
	return fmt.Sprintf("%s_%s%s%s", stem, stamp, ext, EncryptedArchiveExt)
}

func nextArchiveSequence(archiveDir, targetPath string, ts time.Time) (int, error) {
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
	targetStamp := ts.Format(archiveTimestampLayout)

	foundSameSecond := false
	maxSeq := 0
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		parsedTime, seq, ok := parseBackupEntry(entry.Name(), stem, ext)
		if !ok || parsedTime.Format(archiveTimestampLayout) != targetStamp {
			continue
		}
		foundSameSecond = true
		if seq > maxSeq {
			maxSeq = seq
		}
	}

	if !foundSameSecond {
		return 0, nil
	}
	return maxSeq + 1, nil
}

// RotateBackups enforces maxBackups for targetPath inside archiveDir by deleting the oldest backups.
// It returns the full paths of removed backup files.
func RotateBackups(archiveDir, targetPath string, maxBackups int) ([]string, error) {
	if strings.TrimSpace(archiveDir) == "" {
		return nil, errors.New("archiveDir cannot be empty")
	}
	if strings.TrimSpace(targetPath) == "" {
		return nil, errors.New("targetPath cannot be empty")
	}
	if maxBackups <= 0 {
		return nil, fmt.Errorf("maxBackups must be greater than 0, got %d", maxBackups)
	}

	entries, err := os.ReadDir(archiveDir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to read archive directory %q: %w", archiveDir, err)
	}

	base := filepath.Base(targetPath)
	ext := filepath.Ext(base)
	stem := strings.TrimSuffix(base, ext)

	var matches []backupEntry
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ts, seq, ok := parseBackupEntry(name, stem, ext)
		if !ok {
			continue
		}
		matches = append(matches, backupEntry{
			name: name,
			ts:   ts,
			seq:  seq,
		})
	}

	if len(matches) <= maxBackups {
		return nil, nil
	}

	sort.Slice(matches, func(i, j int) bool {
		if !matches[i].ts.Equal(matches[j].ts) {
			return matches[i].ts.Before(matches[j].ts)
		}
		if matches[i].seq != matches[j].seq {
			return matches[i].seq < matches[j].seq
		}
		return matches[i].name < matches[j].name
	})

	excess := len(matches) - maxBackups
	removed := make([]string, 0, excess)
	var errs []error

	for _, item := range matches[:excess] {
		fullPath := filepath.Join(archiveDir, item.name)
		if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("failed to remove old backup %q: %w", fullPath, err))
			continue
		}
		removed = append(removed, fullPath)
	}

	if len(errs) > 0 {
		return removed, errors.Join(errs...)
	}
	return removed, nil
}

func parseBackupEntry(name, stem, ext string) (time.Time, int, bool) {
	if len(name) <= len(EncryptedArchiveExt) || !strings.EqualFold(name[len(name)-len(EncryptedArchiveExt):], EncryptedArchiveExt) {
		return time.Time{}, 0, false
	}
	plainName := name[:len(name)-len(EncryptedArchiveExt)]

	withoutExt := plainName
	if ext != "" {
		if len(plainName) <= len(ext) || !strings.EqualFold(plainName[len(plainName)-len(ext):], ext) {
			return time.Time{}, 0, false
		}
		withoutExt = plainName[:len(plainName)-len(ext)]
	}

	prefixLen := len(stem) + 1
	if len(withoutExt) <= prefixLen {
		return time.Time{}, 0, false
	}
	if !strings.EqualFold(withoutExt[:len(stem)], stem) || withoutExt[len(stem)] != '_' {
		return time.Time{}, 0, false
	}

	suffix := withoutExt[prefixLen:]
	const stampLen = len(archiveTimestampLayout)
	if len(suffix) < stampLen {
		return time.Time{}, 0, false
	}

	ts, err := time.ParseInLocation(archiveTimestampLayout, suffix[:stampLen], time.Local)
	if err != nil {
		return time.Time{}, 0, false
	}

	seq := 0
	if len(suffix) > stampLen {
		if suffix[stampLen] != '_' {
			return time.Time{}, 0, false
		}
		seqPart := suffix[stampLen+1:]
		if seqPart == "" {
			return time.Time{}, 0, false
		}
		parsedSeq, err := strconv.Atoi(seqPart)
		if err != nil || parsedSeq < 1 {
			return time.Time{}, 0, false
		}
		seq = parsedSeq
	}

	return ts, seq, true
}
