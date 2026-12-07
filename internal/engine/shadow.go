package engine

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"syscall"
	"time"

	"fileguard/internal/security"
)

const (
	shadowDirName      = ".shadow"
	archiveDirName     = "archive"
	masterKeyName      = "master.key"
	archiveTargetsFile = "archive_targets.json"

	defaultCopyBufferSize = 32 * 1024
	maxLockRetryAttempts  = 5
	initialLockBackoff    = 50 * time.Millisecond

	errSharingViolation syscall.Errno = 32
	errLockViolation    syscall.Errno = 33
)

var (
	// ErrShadowNotFound indicates that no shadow copy exists yet for a target file.
	ErrShadowNotFound = errors.New("shadow copy does not exist")
)

// ShadowManager maintains the hidden, encrypted .shadow cache, computes SHA-256 digests,
// promotes pre-modification shadow copies to the AES-256-GCM encrypted .mrfg archive,
// and retries reads with exponential backoff when files are locked by other processes.
type ShadowManager struct {
	backupDir  string
	shadowDir  string
	archiveDir string
	maxBackups int
	vault      *security.Vault

	mu     sync.RWMutex
	hashes map[string]string
}

// NewShadowManager initializes the backup, hidden .shadow, and archive directories (0700)
// along with the DPAPI-protected AES-256-GCM key vault.
func NewShadowManager(backupDir string, maxBackups int) (*ShadowManager, error) {
	if strings.TrimSpace(backupDir) == "" {
		return nil, errors.New("backupDir cannot be empty")
	}
	if maxBackups <= 0 {
		return nil, fmt.Errorf("maxBackups must be greater than 0, got %d", maxBackups)
	}

	absBackupDir, err := filepath.Abs(backupDir)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve backupDir %q: %w", backupDir, err)
	}

	shadowDir := filepath.Join(absBackupDir, shadowDirName)
	archiveDir := filepath.Join(absBackupDir, archiveDirName)

	if err := os.MkdirAll(absBackupDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create backup directory %q: %w", absBackupDir, err)
	}
	if err := os.MkdirAll(shadowDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create shadow directory %q: %w", shadowDir, err)
	}
	if err := os.MkdirAll(archiveDir, 0700); err != nil {
		return nil, fmt.Errorf("failed to create archive directory %q: %w", archiveDir, err)
	}
	if err := hideDirectory(shadowDir); err != nil {
		return nil, fmt.Errorf("failed to mark shadow directory %q as hidden: %w", shadowDir, err)
	}

	vault, err := security.NewVault(filepath.Join(shadowDir, masterKeyName))
	if err != nil {
		return nil, fmt.Errorf("failed to initialize encryption vault: %w", err)
	}

	return &ShadowManager{
		backupDir:  absBackupDir,
		shadowDir:  shadowDir,
		archiveDir: archiveDir,
		maxBackups: maxBackups,
		vault:      vault,
		hashes:     make(map[string]string),
	}, nil
}

// Close zeroes encryption keys held in memory by the underlying vault.
func (sm *ShadowManager) Close() {
	if sm != nil && sm.vault != nil {
		sm.vault.Close()
	}
}

// Vault returns the underlying security vault used to encrypt and decrypt backups.
func (sm *ShadowManager) Vault() *security.Vault {
	return sm.vault
}

// ShadowDir returns the path to the hidden .shadow directory.
func (sm *ShadowManager) ShadowDir() string {
	return sm.shadowDir
}

// ArchiveDir returns the path to the timestamped encrypted archive directory.
func (sm *ShadowManager) ArchiveDir() string {
	return sm.archiveDir
}

// Initialize seeds the encrypted shadow cache for all watched files on startup.
func (sm *ShadowManager) Initialize(ctx context.Context, watchedFiles []string) error {
	for _, targetPath := range watchedFiles {
		if err := ctx.Err(); err != nil {
			return err
		}
		if _, err := sm.SeedShadow(ctx, targetPath); err != nil {
			if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
				continue
			}
			return fmt.Errorf("failed to initialize shadow copy for %q: %w", targetPath, err)
		}
	}
	return nil
}

// SeedShadow ensures an initial clean encrypted shadow copy exists for targetPath and records its SHA-256 hash.
func (sm *ShadowManager) SeedShadow(ctx context.Context, targetPath string) (string, error) {
	key, err := normalizePathKey(targetPath)
	if err != nil {
		return "", err
	}

	hash, err := sm.computeFileSHA256WithRetry(ctx, targetPath)
	if err != nil {
		return "", err
	}

	shadowPath := sm.shadowFilePath(key)
	if existingHash, err := sm.vault.DecryptFileSHA256(shadowPath); err == nil && existingHash == hash {
		sm.setHash(key, hash)
		return hash, nil
	}

	if err := sm.copyTargetToShadowWithRetry(ctx, targetPath, shadowPath); err != nil {
		return "", err
	}

	sm.setHash(key, hash)
	return hash, nil
}

// PromoteToArchive promotes the existing encrypted shadow copy of targetPath into the
// timestamped .mrfg archive directory with a fresh random nonce and applies backup rotation.
func (sm *ShadowManager) PromoteToArchive(targetPath string) (string, error) {
	key, err := normalizePathKey(targetPath)
	if err != nil {
		return "", err
	}

	shadowPath := sm.shadowFilePath(key)
	if _, err := os.Stat(shadowPath); err != nil {
		if os.IsNotExist(err) {
			return "", fmt.Errorf("%w for %q", ErrShadowNotFound, targetPath)
		}
		return "", fmt.Errorf("failed to inspect shadow file %q: %w", shadowPath, err)
	}

	archivePath, err := sm.promoteShadowToUniqueEncryptedArchive(shadowPath, targetPath, time.Now())
	if err != nil {
		return "", fmt.Errorf("failed to promote shadow copy for %q: %w", targetPath, err)
	}

	absTarget, absErr := filepath.Abs(targetPath)
	if absErr == nil {
		_ = sm.recordArchiveTarget(filepath.Base(archivePath), absTarget)
	}

	if removed, err := RotateBackups(sm.archiveDir, targetPath, sm.maxBackups); err != nil {
		return archivePath, fmt.Errorf("promoted %q to %q, but backup rotation failed: %w", targetPath, archivePath, err)
	} else if len(removed) > 0 {
		_ = sm.removeArchiveTargets(removed)
	}

	return archivePath, nil
}

// RefreshShadow compares the current target file's SHA-256 against the cached shadow hash.
// If the content changed (or no shadow exists yet), it encrypts and updates the shadow copy.
func (sm *ShadowManager) RefreshShadow(ctx context.Context, targetPath string) (bool, error) {
	key, err := normalizePathKey(targetPath)
	if err != nil {
		return false, err
	}

	newHash, err := sm.computeFileSHA256WithRetry(ctx, targetPath)
	if err != nil {
		return false, err
	}

	prevHash, hasPrev := sm.getOrLoadShadowHash(key)
	if hasPrev && prevHash == newHash {
		return false, nil
	}

	shadowPath := sm.shadowFilePath(key)
	if err := sm.copyTargetToShadowWithRetry(ctx, targetPath, shadowPath); err != nil {
		return false, err
	}

	sm.setHash(key, newHash)
	return true, nil
}

// HandleChange processes a modification or deletion event for targetPath:
//   - If targetPath was deleted, it promotes the pre-modification shadow copy to archive and clears the shadow entry.
//   - If targetPath still exists and its SHA-256 matches the shadow copy, it deduplicates (no archive created).
//   - If targetPath still exists and its SHA-256 changed, it promotes the pre-modification shadow copy
//     to archive first, rotates old backups, and then refreshes the encrypted shadow copy.
func (sm *ShadowManager) HandleChange(ctx context.Context, targetPath string) (archivedPath string, updated bool, err error) {
	key, err := normalizePathKey(targetPath)
	if err != nil {
		return "", false, err
	}

	newHash, err := sm.computeFileSHA256WithRetry(ctx, targetPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return sm.handleDeletion(key, targetPath)
		}
		return "", false, err
	}

	prevHash, hasPrev := sm.getOrLoadShadowHash(key)
	if hasPrev && prevHash == newHash {
		return "", false, nil
	}

	shadowPath := sm.shadowFilePath(key)
	if hasPrev {
		archivedPath, err = sm.PromoteToArchive(targetPath)
		if err != nil {
			return "", false, err
		}
	}

	if err := sm.copyTargetToShadowWithRetry(ctx, targetPath, shadowPath); err != nil {
		return archivedPath, false, err
	}

	sm.setHash(key, newHash)
	return archivedPath, true, nil
}

// ShadowFilePath returns the deterministic shadow cache file path for targetPath.
func (sm *ShadowManager) ShadowFilePath(targetPath string) (string, error) {
	key, err := normalizePathKey(targetPath)
	if err != nil {
		return "", err
	}
	return sm.shadowFilePath(key), nil
}

// HasShadow reports whether a shadow entry currently exists in memory or on disk for targetPath.
func (sm *ShadowManager) HasShadow(targetPath string) bool {
	key, err := normalizePathKey(targetPath)
	if err != nil {
		return false
	}
	_, ok := sm.getOrLoadShadowHash(key)
	return ok
}

// LookupArchiveTarget returns the original targetPath recorded for an archive file, if any.
func (sm *ShadowManager) LookupArchiveTarget(archivePath string) (string, bool) {
	if sm == nil {
		return "", false
	}
	sm.mu.RLock()
	defer sm.mu.RUnlock()
	idx := loadArchiveTargets(filepath.Join(sm.shadowDir, archiveTargetsFile))
	target, ok := idx[filepath.Base(archivePath)]
	return target, ok
}

func (sm *ShadowManager) recordArchiveTarget(archiveName, targetPath string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	indexPath := filepath.Join(sm.shadowDir, archiveTargetsFile)
	idx := loadArchiveTargets(indexPath)
	idx[archiveName] = targetPath
	return saveArchiveTargets(indexPath, idx)
}

func (sm *ShadowManager) removeArchiveTargets(removedPaths []string) error {
	sm.mu.Lock()
	defer sm.mu.Unlock()

	indexPath := filepath.Join(sm.shadowDir, archiveTargetsFile)
	idx := loadArchiveTargets(indexPath)
	changed := false
	for _, p := range removedPaths {
		base := filepath.Base(p)
		if _, exists := idx[base]; exists {
			delete(idx, base)
			changed = true
		}
	}
	if !changed {
		return nil
	}
	return saveArchiveTargets(indexPath, idx)
}

func loadArchiveTargets(indexPath string) map[string]string {
	data, err := os.ReadFile(indexPath)
	if err != nil {
		return make(map[string]string)
	}
	var idx map[string]string
	if err := json.Unmarshal(data, &idx); err != nil || idx == nil {
		return make(map[string]string)
	}
	return idx
}

func saveArchiveTargets(indexPath string, idx map[string]string) error {
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(indexPath), "idx-*.tmp")
	if err != nil {
		return err
	}
	tmpPath := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	_ = tmp.Chmod(0600)
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpPath, indexPath); err != nil {
		return err
	}
	_ = os.Chmod(indexPath, 0600)
	cleanup = false
	return nil
}

// ComputeFileSHA256 computes the hex-encoded SHA-256 digest of path using streaming I/O.
func ComputeFileSHA256(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()

	hasher := sha256.New()
	buf := make([]byte, defaultCopyBufferSize)
	if _, err := io.CopyBuffer(hasher, f, buf); err != nil {
		return "", fmt.Errorf("failed to hash %q: %w", path, err)
	}

	return hex.EncodeToString(hasher.Sum(nil)), nil
}

func (sm *ShadowManager) handleDeletion(key, targetPath string) (string, bool, error) {
	shadowPath := sm.shadowFilePath(key)
	_, hasShadow := sm.getOrLoadShadowHash(key)
	if !hasShadow {
		return "", false, nil
	}

	archivedPath, err := sm.PromoteToArchive(targetPath)
	if err != nil {
		return "", false, err
	}

	if removeErr := os.Remove(shadowPath); removeErr != nil && !os.IsNotExist(removeErr) {
		return archivedPath, false, fmt.Errorf("archived %q, but failed to clear shadow file %q: %w", archivedPath, shadowPath, removeErr)
	}

	sm.deleteHash(key)
	return archivedPath, true, nil
}

func (sm *ShadowManager) shadowFilePath(normalizedKey string) string {
	sum := sha256.Sum256([]byte(normalizedKey))
	return filepath.Join(sm.shadowDir, hex.EncodeToString(sum[:])+".bak")
}

func (sm *ShadowManager) getOrLoadShadowHash(key string) (string, bool) {
	sm.mu.RLock()
	h, ok := sm.hashes[key]
	sm.mu.RUnlock()
	if ok {
		return h, true
	}

	shadowPath := sm.shadowFilePath(key)
	h, err := sm.vault.DecryptFileSHA256(shadowPath)
	if err != nil {
		return "", false
	}

	sm.setHash(key, h)
	return h, true
}

func (sm *ShadowManager) setHash(key, hash string) {
	sm.mu.Lock()
	sm.hashes[key] = hash
	sm.mu.Unlock()
}

func (sm *ShadowManager) deleteHash(key string) {
	sm.mu.Lock()
	delete(sm.hashes, key)
	sm.mu.Unlock()
}

func (sm *ShadowManager) computeFileSHA256WithRetry(ctx context.Context, path string) (string, error) {
	var digest string
	err := retryWithBackoff(ctx, func() error {
		h, err := ComputeFileSHA256(path)
		if err != nil {
			return err
		}
		digest = h
		return nil
	})
	if err != nil {
		return "", err
	}
	return digest, nil
}

func (sm *ShadowManager) copyTargetToShadowWithRetry(ctx context.Context, srcPath, shadowPath string) error {
	return retryWithBackoff(ctx, func() error {
		return sm.vault.EncryptFile(srcPath, shadowPath)
	})
}

func (sm *ShadowManager) promoteShadowToUniqueEncryptedArchive(shadowPath, targetPath string, ts time.Time) (string, error) {
	src, err := os.Open(shadowPath)
	if err != nil {
		return "", fmt.Errorf("failed to open shadow file %q: %w", shadowPath, err)
	}
	defer src.Close()

	dst, candidate, err := sm.openUniqueArchiveFile(targetPath, ts)
	if err != nil {
		return "", err
	}

	// Stream decrypt from shadow -> re-encrypt to archive in memory so plaintext never touches disk
	// and every .mrfg archive receives its own unique random AES-256-GCM nonce.
	pr, pw := io.Pipe()
	decErrCh := make(chan error, 1)
	go func() {
		decErr := sm.vault.DecryptStream(src, pw)
		_ = pw.CloseWithError(decErr)
		decErrCh <- decErr
	}()

	encErr := sm.vault.EncryptStream(pr, dst)
	_ = pr.Close()
	decErr := <-decErrCh
	syncErr := dst.Sync()
	closeErr := dst.Close()

	if decErr != nil || encErr != nil || syncErr != nil || closeErr != nil {
		_ = os.Remove(candidate)
		return "", errors.Join(decErr, encErr, syncErr, closeErr)
	}

	return candidate, nil
}

func (sm *ShadowManager) openUniqueArchiveFile(targetPath string, ts time.Time) (*os.File, string, error) {
	startSeq, err := nextArchiveSequence(sm.archiveDir, targetPath, ts)
	if err != nil {
		return nil, "", err
	}

	const maxCollisionAttempts = 1000
	for seq := startSeq; seq < startSeq+maxCollisionAttempts; seq++ {
		candidate := filepath.Join(sm.archiveDir, ArchiveFilename(targetPath, ts, seq))
		dst, err := os.OpenFile(candidate, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			if os.IsExist(err) {
				continue
			}
			return nil, "", fmt.Errorf("failed to create archive file %q: %w", candidate, err)
		}
		return dst, candidate, nil
	}

	return nil, "", fmt.Errorf("exceeded %d archive filename collision attempts for %q", maxCollisionAttempts, targetPath)
}

// retryWithBackoff runs op up to maxLockRetryAttempts (5) times using exponential backoff
// starting at 50ms (50ms, 100ms, 200ms, 400ms) when Windows reports a file lock error.
func retryWithBackoff(ctx context.Context, op func() error) error {
	if ctx == nil {
		ctx = context.Background()
	}

	delay := initialLockBackoff
	var lastErr error

	for attempt := 1; attempt <= maxLockRetryAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return err
		}

		lastErr = op()
		if lastErr == nil {
			return nil
		}
		if !isRetryableLockError(lastErr) || attempt == maxLockRetryAttempts {
			return lastErr
		}

		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		delay *= 2
	}

	return lastErr
}

func isRetryableLockError(err error) bool {
	if err == nil {
		return false
	}
	var errno syscall.Errno
	if errors.As(err, &errno) {
		switch errno {
		case errSharingViolation, errLockViolation, syscall.ERROR_ACCESS_DENIED:
			return true
		}
	}
	return false
}

func hideDirectory(dirPath string) error {
	if runtime.GOOS != "windows" {
		return nil
	}

	ptr, err := syscall.UTF16PtrFromString(dirPath)
	if err != nil {
		return fmt.Errorf("failed to encode path %q as UTF-16: %w", dirPath, err)
	}

	attrs, err := syscall.GetFileAttributes(ptr)
	if err != nil {
		return fmt.Errorf("failed to read file attributes for %q: %w", dirPath, err)
	}

	if attrs&syscall.FILE_ATTRIBUTE_HIDDEN != 0 {
		return nil
	}

	if err := syscall.SetFileAttributes(ptr, attrs|syscall.FILE_ATTRIBUTE_HIDDEN); err != nil {
		return fmt.Errorf("SetFileAttributes failed for %q: %w", dirPath, err)
	}
	return nil
}

func normalizePathKey(p string) (string, error) {
	if strings.TrimSpace(p) == "" {
		return "", errors.New("target path cannot be empty")
	}
	abs, err := filepath.Abs(p)
	if err != nil {
		return "", fmt.Errorf("failed to normalize path %q: %w", p, err)
	}
	cleaned := filepath.Clean(abs)
	if runtime.GOOS == "windows" {
		return strings.ToLower(cleaned), nil
	}
	return cleaned, nil
}
