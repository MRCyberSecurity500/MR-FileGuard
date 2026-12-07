package engine

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"fileguard/internal/config"
	"github.com/fsnotify/fsnotify"
)

// Watcher monitors the parent directories of configured files and recursively monitors
// configured watched directories using fsnotify, filtering out events inside backup_dir,
// debouncing rapid write bursts per file, and delegating pre-modification archiving and
// shadow updates to ShadowManager.
type Watcher struct {
	cfg     *config.Config
	shadow  *ShadowManager
	fsWatch *fsnotify.Watcher

	targetByKey    map[string]string
	watchedDirKeys []string
	backupDirKey   string
	debounce       time.Duration

	mu           sync.Mutex
	closed       bool
	watchedDirs  map[string]struct{}
	missingPaths map[string]string
	fileLocks    map[string]*sync.Mutex
	timers       map[string]*time.Timer
	generations  map[string]uint64
	wg           sync.WaitGroup

	onBackup func(targetPath, archivePath string)
	onError  func(err error)
}

// WatcherOption configures optional callbacks on Watcher.
type WatcherOption func(*Watcher)

// WithOnBackup registers a callback invoked whenever a shadow copy is archived.
func WithOnBackup(fn func(targetPath, archivePath string)) WatcherOption {
	return func(w *Watcher) {
		w.onBackup = fn
	}
}

// WithOnError registers a callback invoked when a non-fatal watch or backup error occurs.
func WithOnError(fn func(err error)) WatcherOption {
	return func(w *Watcher) {
		w.onError = fn
	}
}

// NewWatcher creates a directory watcher for all parent directories of cfg.WatchedFiles
// and all directory trees in cfg.WatchedDirs.
func NewWatcher(cfg *config.Config, shadow *ShadowManager, opts ...WatcherOption) (*Watcher, error) {
	if cfg == nil {
		return nil, errors.New("config cannot be nil")
	}
	if shadow == nil {
		return nil, errors.New("shadow manager cannot be nil")
	}

	backupDirKey, err := normalizePathKey(cfg.BackupDir)
	if err != nil {
		return nil, fmt.Errorf("invalid backup_dir %q: %w", cfg.BackupDir, err)
	}

	fsWatch, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("failed to create fsnotify watcher: %w", err)
	}

	w := &Watcher{
		cfg:            cfg,
		shadow:         shadow,
		fsWatch:        fsWatch,
		targetByKey:    make(map[string]string, len(cfg.WatchedFiles)),
		watchedDirKeys: make([]string, 0, len(cfg.WatchedDirs)),
		backupDirKey:   backupDirKey,
		debounce:       cfg.DebounceDuration(),
		watchedDirs:    make(map[string]struct{}),
		missingPaths:   make(map[string]string),
		fileLocks:      make(map[string]*sync.Mutex, len(cfg.WatchedFiles)),
		timers:         make(map[string]*time.Timer, len(cfg.WatchedFiles)),
		generations:    make(map[string]uint64, len(cfg.WatchedFiles)),
	}

	for _, opt := range opts {
		if opt != nil {
			opt(w)
		}
	}

	for _, rawTarget := range cfg.WatchedFiles {
		key, err := normalizePathKey(rawTarget)
		if err != nil {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("invalid watched file %q: %w", rawTarget, err)
		}
		if isInsideDir(backupDirKey, key) {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("watched file %q cannot be inside backup_dir %q", rawTarget, cfg.BackupDir)
		}

		absTarget, err := filepath.Abs(rawTarget)
		if err != nil {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("failed to resolve watched file %q: %w", rawTarget, err)
		}

		w.targetByKey[key] = absTarget
		w.fileLocks[key] = &sync.Mutex{}

		parentDir := filepath.Dir(absTarget)
		if err := w.addWatchDir(parentDir, false); err != nil {
			if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
				w.recordMissingPath(absTarget)
			} else {
				_ = fsWatch.Close()
				return nil, err
			}
		} else if _, statErr := os.Stat(absTarget); errors.Is(statErr, os.ErrNotExist) || os.IsNotExist(statErr) {
			w.recordMissingPath(absTarget)
		}
	}

	for _, rawDir := range cfg.WatchedDirs {
		dirKey, dirErr := normalizePathKey(rawDir)
		if dirErr != nil {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("invalid watched folder %q: %w", rawDir, dirErr)
		}
		if isInsideDir(backupDirKey, dirKey) {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("watched folder %q cannot be inside backup_dir %q", rawDir, cfg.BackupDir)
		}
		if isInsideDir(dirKey, backupDirKey) {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("backup_dir %q cannot be inside watched folder %q", cfg.BackupDir, rawDir)
		}

		absDir, absErr := filepath.Abs(rawDir)
		if absErr != nil {
			_ = fsWatch.Close()
			return nil, fmt.Errorf("failed to resolve watched folder %q: %w", rawDir, absErr)
		}

		w.watchedDirKeys = append(w.watchedDirKeys, dirKey)
		if err := w.addWatchSubtree(absDir, false); err != nil {
			if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
				w.recordMissingPath(absDir)
			} else {
				_ = fsWatch.Close()
				return nil, err
			}
		}
	}

	return w, nil
}

// Start seeds the initial shadow cache for all watched files and directory contents,
// then processes fsnotify events until ctx is canceled or Close is called.
func (w *Watcher) Start(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	initialFiles, err := w.collectInitialTargets(ctx)
	if err != nil {
		_ = w.Close()
		return fmt.Errorf("failed to enumerate watched files: %w", err)
	}

	if err := w.shadow.Initialize(ctx, initialFiles); err != nil {
		_ = w.Close()
		return fmt.Errorf("failed to initialize shadow cache: %w", err)
	}

	defer func() {
		_ = w.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return nil

		case event, ok := <-w.fsWatch.Events:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("fsnotify events channel closed unexpectedly")
			}
			w.handleFSEvent(ctx, event)

		case err, ok := <-w.fsWatch.Errors:
			if !ok {
				if ctx.Err() != nil {
					return nil
				}
				return errors.New("fsnotify errors channel closed unexpectedly")
			}
			if err != nil {
				w.reportError(fmt.Errorf("fsnotify watcher error: %w", err))
			}
		}
	}
}

// Close stops all pending debounce timers, closes the underlying fsnotify watcher,
// and waits for any active backup handlers to finish.
func (w *Watcher) Close() error {
	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return nil
	}
	w.closed = true
	for key, timer := range w.timers {
		timer.Stop()
		delete(w.timers, key)
	}
	w.mu.Unlock()

	closeErr := w.fsWatch.Close()
	w.wg.Wait()
	return closeErr
}

// EnsureTargetWatched re-registers targetPath and its recreated parent/folder tree
// with fsnotify and ensures its shadow copy is initialized after a restore.
func (w *Watcher) EnsureTargetWatched(ctx context.Context, targetPath string) error {
	if w == nil {
		return errors.New("watcher is nil")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return fmt.Errorf("invalid target path %q: %w", targetPath, err)
	}
	key, err := normalizePathKey(absTarget)
	if err != nil {
		return err
	}
	if isInsideDir(w.backupDirKey, key) {
		return fmt.Errorf("target %q cannot be inside backup_dir %q", absTarget, w.cfg.BackupDir)
	}

	w.mu.Lock()
	if w.closed {
		w.mu.Unlock()
		return errors.New("watcher is closed")
	}
	if !w.isInsideWatchedDirLocked(key) {
		w.targetByKey[key] = absTarget
	}
	if _, ok := w.fileLocks[key]; !ok {
		w.fileLocks[key] = &sync.Mutex{}
	}
	w.mu.Unlock()

	// Force re-watching the parent directory (and any matching watched_dirs subtree)
	// because Windows invalidates directory handles when folders are deleted.
	parentDir := filepath.Dir(absTarget)
	if err := w.addWatchDir(parentDir, true); err != nil {
		return err
	}

	for _, rawDir := range w.cfg.WatchedDirs {
		dirKey, dirErr := normalizePathKey(rawDir)
		if dirErr != nil {
			continue
		}
		if isInsideDir(dirKey, key) {
			if absDir, absErr := filepath.Abs(rawDir); absErr == nil {
				if subErr := w.addWatchSubtree(absDir, true); subErr != nil && !errors.Is(subErr, os.ErrNotExist) {
					return subErr
				}
			}
		}
	}

	if _, err := w.shadow.SeedShadow(ctx, absTarget); err != nil {
		return err
	}
	w.clearMissingPath(absTarget)
	return nil
}

// MissingPaths returns a sorted snapshot of watched files or folders that were absent on disk.
func (w *Watcher) MissingPaths() []string {
	if w == nil {
		return nil
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	out := make([]string, 0, len(w.missingPaths))
	for _, p := range w.missingPaths {
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}

func (w *Watcher) recordMissingPath(absPath string) {
	key, err := normalizePathKey(absPath)
	if err != nil {
		return
	}
	w.mu.Lock()
	if w.missingPaths != nil {
		w.missingPaths[key] = absPath
	}
	w.mu.Unlock()
}

func (w *Watcher) clearMissingPath(absPath string) {
	key, err := normalizePathKey(absPath)
	if err != nil {
		return
	}
	w.mu.Lock()
	if w.missingPaths != nil {
		delete(w.missingPaths, key)
		for dirKey, dirPath := range w.missingPaths {
			if isInsideDir(dirKey, key) {
				if st, statErr := os.Stat(dirPath); statErr == nil && st.IsDir() {
					delete(w.missingPaths, dirKey)
				}
			}
		}
	}
	w.mu.Unlock()
}

func (w *Watcher) addWatchDir(dirPath string, forceReadd bool) error {
	dirKey, err := normalizePathKey(dirPath)
	if err != nil {
		return fmt.Errorf("failed to normalize directory %q: %w", dirPath, err)
	}
	if isInsideDir(w.backupDirKey, dirKey) {
		return fmt.Errorf("directory %q cannot be inside backup_dir %q", dirPath, w.cfg.BackupDir)
	}

	if _, statErr := os.Stat(dirPath); statErr != nil {
		if errors.Is(statErr, os.ErrNotExist) || os.IsNotExist(statErr) {
			return fmt.Errorf("directory %q does not exist: %w", dirPath, os.ErrNotExist)
		}
		return fmt.Errorf("failed to inspect directory %q: %w", dirPath, statErr)
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	if _, exists := w.watchedDirs[dirKey]; exists {
		if !forceReadd {
			return nil
		}
		_ = w.fsWatch.Remove(dirPath)
		delete(w.watchedDirs, dirKey)
	}
	if err := w.fsWatch.Add(dirPath); err != nil {
		return fmt.Errorf("failed to watch directory %q: %w", dirPath, err)
	}
	w.watchedDirs[dirKey] = struct{}{}
	return nil
}

func (w *Watcher) addWatchSubtree(rootDir string, forceReadd bool) error {
	return filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if !d.IsDir() {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return filepath.SkipDir
		}
		key, err := normalizePathKey(path)
		if err != nil {
			return err
		}
		if isInsideDir(w.backupDirKey, key) {
			return filepath.SkipDir
		}
		return w.addWatchDir(path, forceReadd)
	})
}

func (w *Watcher) collectInitialTargets(ctx context.Context) ([]string, error) {
	targets := make([]string, 0, len(w.cfg.WatchedFiles))
	seen := make(map[string]struct{}, len(w.cfg.WatchedFiles))

	for _, f := range w.cfg.WatchedFiles {
		key, err := normalizePathKey(f)
		if err != nil {
			continue
		}
		if _, statErr := os.Stat(f); errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		seen[key] = struct{}{}
		targets = append(targets, f)
	}

	for _, dir := range w.cfg.WatchedDirs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, statErr := os.Stat(dir); errors.Is(statErr, os.ErrNotExist) {
			continue
		}
		err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
			if err := ctx.Err(); err != nil {
				return err
			}
			if walkErr != nil {
				w.reportError(fmt.Errorf("failed to inspect %q: %w", path, walkErr))
				return nil
			}
			key, keyErr := normalizePathKey(path)
			if keyErr != nil {
				return nil
			}
			if isInsideDir(w.backupDirKey, key) {
				if d.IsDir() {
					return filepath.SkipDir
				}
				return nil
			}
			if d.IsDir() {
				if d.Type()&os.ModeSymlink != 0 {
					return filepath.SkipDir
				}
				return nil
			}
			if !d.Type().IsRegular() {
				return nil
			}
			if _, exists := seen[key]; exists {
				return nil
			}
			seen[key] = struct{}{}
			targets = append(targets, path)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	return targets, nil
}

func (w *Watcher) watchSubtreeAndSeed(ctx context.Context, rootDir string) {
	err := filepath.WalkDir(rootDir, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return nil
		}
		key, err := normalizePathKey(path)
		if err != nil {
			return nil
		}
		if isInsideDir(w.backupDirKey, key) {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		if d.IsDir() {
			if d.Type()&os.ModeSymlink != 0 {
				return filepath.SkipDir
			}
			if addErr := w.addWatchDir(path, false); addErr != nil {
				w.reportError(addErr)
			}
			return nil
		}
		if d.Type().IsRegular() {
			w.scheduleDebounce(ctx, key, path)
		}
		return nil
	})
	if err != nil && !errors.Is(err, context.Canceled) {
		w.reportError(fmt.Errorf("failed to scan new subfolder %q: %w", rootDir, err))
	}
}

func (w *Watcher) handleFSEvent(ctx context.Context, event fsnotify.Event) {
	if !isWatchedEventOp(event.Op) {
		return
	}
	if strings.TrimSpace(event.Name) == "" {
		return
	}

	key, err := normalizePathKey(event.Name)
	if err != nil {
		w.reportError(fmt.Errorf("failed to normalize event path %q: %w", event.Name, err))
		return
	}

	if isInsideDir(w.backupDirKey, key) {
		return
	}

	w.mu.Lock()
	targetPath, isExplicitTarget := w.targetByKey[key]
	_, isTrackedDir := w.watchedDirs[key]
	w.mu.Unlock()

	if isTrackedDir && (event.Has(fsnotify.Remove) || event.Has(fsnotify.Rename)) {
		w.mu.Lock()
		delete(w.watchedDirs, key)
		w.mu.Unlock()
		_ = w.fsWatch.Remove(event.Name)
	}

	if isExplicitTarget {
		w.scheduleDebounce(ctx, key, targetPath)
		return
	}

	if !w.isInsideWatchedDir(key) {
		return
	}

	absPath, err := filepath.Abs(event.Name)
	if err != nil {
		return
	}

	info, statErr := os.Stat(absPath)
	if statErr == nil {
		if info.IsDir() {
			if event.Has(fsnotify.Create) || event.Has(fsnotify.Rename) {
				w.watchSubtreeAndSeed(ctx, absPath)
			}
			return
		}
		if !info.Mode().IsRegular() {
			return
		}
		w.scheduleDebounce(ctx, key, absPath)
		return
	}

	if errors.Is(statErr, os.ErrNotExist) && w.shadow.HasShadow(absPath) {
		w.scheduleDebounce(ctx, key, absPath)
	}
}

func (w *Watcher) isInsideWatchedDir(pathKey string) bool {
	return w.isInsideWatchedDirLocked(pathKey)
}

func (w *Watcher) isInsideWatchedDirLocked(pathKey string) bool {
	for _, dirKey := range w.watchedDirKeys {
		if isInsideDir(dirKey, pathKey) && !strings.EqualFold(dirKey, pathKey) {
			return true
		}
	}
	return false
}

func (w *Watcher) getOrCreateFileLock(key string) *sync.Mutex {
	w.mu.Lock()
	defer w.mu.Unlock()
	if m, ok := w.fileLocks[key]; ok {
		return m
	}
	m := &sync.Mutex{}
	w.fileLocks[key] = m
	return m
}

func (w *Watcher) scheduleDebounce(ctx context.Context, key, targetPath string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.closed {
		return
	}

	w.generations[key]++
	gen := w.generations[key]

	if existing, ok := w.timers[key]; ok {
		existing.Stop()
	}

	w.timers[key] = time.AfterFunc(w.debounce, func() {
		w.onDebouncedEvent(ctx, key, targetPath, gen)
	})
}

func (w *Watcher) onDebouncedEvent(ctx context.Context, key, targetPath string, gen uint64) {
	w.mu.Lock()
	if w.closed || w.generations[key] != gen {
		w.mu.Unlock()
		return
	}
	delete(w.timers, key)
	w.wg.Add(1)
	w.mu.Unlock()
	defer w.wg.Done()

	fileMu := w.getOrCreateFileLock(key)
	fileMu.Lock()
	defer fileMu.Unlock()

	if err := ctx.Err(); err != nil {
		return
	}

	archivedPath, _, err := w.shadow.HandleChange(ctx, targetPath)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			w.reportError(fmt.Errorf("failed to process change for %q: %w", targetPath, err))
		}
		return
	}

	if archivedPath != "" && w.onBackup != nil {
		w.onBackup(targetPath, archivedPath)
	}
}

func (w *Watcher) reportError(err error) {
	if err != nil && w.onError != nil {
		w.onError(err)
	}
}

func isWatchedEventOp(op fsnotify.Op) bool {
	return op.Has(fsnotify.Write) ||
		op.Has(fsnotify.Create) ||
		op.Has(fsnotify.Rename) ||
		op.Has(fsnotify.Remove)
}

func isInsideDir(dirKey, pathKey string) bool {
	if runtime.GOOS == "windows" {
		dirKey = strings.ToLower(dirKey)
		pathKey = strings.ToLower(pathKey)
	}
	rel, err := filepath.Rel(dirKey, pathKey)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}
