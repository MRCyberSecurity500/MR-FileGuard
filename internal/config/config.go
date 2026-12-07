package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	// DefaultMaxBackupsPerFile is the default number of archived backups retained per watched file.
	DefaultMaxBackupsPerFile = 10
	// DefaultDebounceMs is the default debounce window in milliseconds for coalescing write bursts.
	DefaultDebounceMs = 300
)

// Config holds the FileGuardGo daemon configuration loaded from JSON.
type Config struct {
	BackupDir         string   `json:"backup_dir"`
	MaxBackupsPerFile int      `json:"max_backups_per_file"`
	DebounceMs        int      `json:"debounce_ms"`
	WatchedFiles      []string `json:"watched_files"`
	WatchedDirs       []string `json:"watched_dirs"`
}

// Load reads, parses, applies defaults, and validates configuration from a JSON file path.
func Load(path string) (*Config, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("config file path cannot be empty")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read config file %q: %w", path, err)
	}

	var cfg Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("failed to parse config JSON %q: %w", path, err)
	}

	if cfg.MaxBackupsPerFile == 0 {
		cfg.MaxBackupsPerFile = DefaultMaxBackupsPerFile
	}
	if cfg.DebounceMs == 0 {
		cfg.DebounceMs = DefaultDebounceMs
	}

	// Anchor relative backup_dir to the config file directory rather than the process working directory
	// (important when launched at Windows startup with System32 as CWD).
	if absCfgPath, absErr := filepath.Abs(path); absErr == nil {
		trimmedBackup := strings.TrimSpace(cfg.BackupDir)
		if trimmedBackup != "" && !filepath.IsAbs(trimmedBackup) {
			cfg.BackupDir = filepath.Join(filepath.Dir(absCfgPath), trimmedBackup)
		}
	}

	if err := cfg.Validate(); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// Validate checks that configuration values and filesystem paths are valid and consistent.
func (c *Config) Validate() error {
	if c == nil {
		return errors.New("config cannot be nil")
	}

	if c.MaxBackupsPerFile <= 0 {
		return fmt.Errorf("max_backups_per_file must be greater than 0, got %d", c.MaxBackupsPerFile)
	}
	if c.DebounceMs <= 0 {
		return fmt.Errorf("debounce_ms must be greater than 0, got %d", c.DebounceMs)
	}

	absBackupDir, err := validateBackupDir(c.BackupDir)
	if err != nil {
		return err
	}
	c.BackupDir = absBackupDir

	if len(c.WatchedFiles) == 0 {
		c.WatchedFiles = []string{}
	} else {
		normalizedFiles := make([]string, 0, len(c.WatchedFiles))
		seenFiles := make(map[string]struct{}, len(c.WatchedFiles))

		for i, rawPath := range c.WatchedFiles {
			absFile, err := validateWatchedFile(rawPath, absBackupDir)
			if err != nil {
				return fmt.Errorf("invalid watched_files[%d] (%q): %w", i, rawPath, err)
			}

			key := pathKey(absFile)
			if _, exists := seenFiles[key]; exists {
				continue
			}
			seenFiles[key] = struct{}{}
			normalizedFiles = append(normalizedFiles, absFile)
		}
		c.WatchedFiles = normalizedFiles
	}

	if len(c.WatchedDirs) == 0 {
		c.WatchedDirs = []string{}
	} else {
		normalizedDirs := make([]string, 0, len(c.WatchedDirs))
		seenDirs := make(map[string]struct{}, len(c.WatchedDirs))

		for i, rawDir := range c.WatchedDirs {
			absDir, err := validateWatchedDir(rawDir, absBackupDir)
			if err != nil {
				return fmt.Errorf("invalid watched_dirs[%d] (%q): %w", i, rawDir, err)
			}

			key := pathKey(absDir)
			if _, exists := seenDirs[key]; exists {
				continue
			}
			seenDirs[key] = struct{}{}
			normalizedDirs = append(normalizedDirs, absDir)
		}
		c.WatchedDirs = normalizedDirs
	}

	return nil
}

// DefaultConfig returns a valid baseline configuration with empty watched lists.
func DefaultConfig() *Config {
	return &Config{
		BackupDir:         `C:\MRFileGuardBackups`,
		MaxBackupsPerFile: DefaultMaxBackupsPerFile,
		DebounceMs:        DefaultDebounceMs,
		WatchedFiles:      []string{},
		WatchedDirs:       []string{},
	}
}

// Save validates and atomically writes the configuration to the specified JSON path.
func (c *Config) Save(path string) error {
	if strings.TrimSpace(path) == "" {
		return errors.New("config file path cannot be empty")
	}
	if err := c.Validate(); err != nil {
		return err
	}

	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal config JSON: %w", err)
	}
	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0700); err != nil {
			return fmt.Errorf("failed to create config directory %q: %w", dir, err)
		}
	}

	tmpFile, err := os.CreateTemp(dir, "config-*.json.tmp")
	if err != nil {
		return fmt.Errorf("failed to create temp config file: %w", err)
	}
	tmpPath := tmpFile.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	if err := tmpFile.Chmod(0600); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to set permissions on temp config file: %w", err)
	}
	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to write temp config file: %w", err)
	}
	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("failed to sync temp config file: %w", err)
	}
	if err := tmpFile.Close(); err != nil {
		return fmt.Errorf("failed to close temp config file: %w", err)
	}

	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to replace config file %q: %w", path, err)
	}
	_ = os.Chmod(path, 0600)
	cleanup = false
	return nil
}

// DebounceDuration returns the configured debounce window as a time.Duration.
func (c *Config) DebounceDuration() time.Duration {
	if c == nil || c.DebounceMs <= 0 {
		return time.Duration(DefaultDebounceMs) * time.Millisecond
	}
	return time.Duration(c.DebounceMs) * time.Millisecond
}

func validateBackupDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("backup_dir cannot be empty")
	}
	if err := validatePathSyntax(trimmed); err != nil {
		return "", fmt.Errorf("invalid backup_dir %q: %w", raw, err)
	}

	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("failed to resolve backup_dir %q: %w", raw, err)
	}

	info, err := os.Stat(absDir)
	if err == nil {
		if !info.IsDir() {
			return "", fmt.Errorf("backup_dir %q exists and is not a directory", absDir)
		}
		return absDir, nil
	}
	if !os.IsNotExist(err) {
		return "", fmt.Errorf("failed to inspect backup_dir %q: %w", absDir, err)
	}

	if err := validateVolumeExists(absDir); err != nil {
		return "", fmt.Errorf("invalid backup_dir %q: %w", absDir, err)
	}

	return absDir, nil
}

func validateWatchedFile(raw, absBackupDir string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("path cannot be empty")
	}
	if err := validatePathSyntax(trimmed); err != nil {
		return "", err
	}

	absFile, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("failed to resolve absolute path: %w", err)
	}

	info, err := os.Stat(absFile)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
			if isSubPath(absBackupDir, absFile) {
				return "", fmt.Errorf("target file %q cannot be inside backup_dir %q", absFile, absBackupDir)
			}
			return absFile, nil
		}
		return "", fmt.Errorf("failed to inspect target file %q: %w", absFile, err)
	}
	if info.IsDir() {
		return "", fmt.Errorf("target path %q is a directory, expected a file", absFile)
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("target path %q is not a regular file", absFile)
	}

	if isSubPath(absBackupDir, absFile) {
		return "", fmt.Errorf("target file %q cannot be inside backup_dir %q", absFile, absBackupDir)
	}

	return absFile, nil
}

func validateWatchedDir(raw, absBackupDir string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", errors.New("directory path cannot be empty")
	}
	if err := validatePathSyntax(trimmed); err != nil {
		return "", err
	}

	absDir, err := filepath.Abs(trimmed)
	if err != nil {
		return "", fmt.Errorf("failed to resolve absolute path: %w", err)
	}

	info, err := os.Stat(absDir)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) || os.IsNotExist(err) {
			if isSubPath(absBackupDir, absDir) {
				return "", fmt.Errorf("watched folder %q cannot be inside backup_dir %q", absDir, absBackupDir)
			}
			if isSubPath(absDir, absBackupDir) {
				return "", fmt.Errorf("backup_dir %q cannot be inside watched folder %q", absBackupDir, absDir)
			}
			return absDir, nil
		}
		return "", fmt.Errorf("failed to inspect target folder %q: %w", absDir, err)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("target path %q is a file, expected a folder", absDir)
	}

	if isSubPath(absBackupDir, absDir) {
		return "", fmt.Errorf("watched folder %q cannot be inside backup_dir %q", absDir, absBackupDir)
	}
	if isSubPath(absDir, absBackupDir) {
		return "", fmt.Errorf("backup_dir %q cannot be inside watched folder %q", absBackupDir, absDir)
	}

	return absDir, nil
}

func validatePathSyntax(p string) error {
	if strings.ContainsRune(p, 0) {
		return errors.New("path contains NUL byte")
	}

	if runtime.GOOS != "windows" {
		return nil
	}

	vol := filepath.VolumeName(p)
	rest := strings.TrimPrefix(p, vol)

	// Windows forbids these characters in path segments beyond the volume prefix.
	const invalidChars = "<>\"|?*"
	if strings.ContainsAny(rest, invalidChars) {
		return errors.New("path contains illegal Windows filename characters")
	}
	if strings.ContainsRune(rest, ':') {
		return errors.New("path contains unexpected ':' character")
	}

	return nil
}

func validateVolumeExists(absPath string) error {
	if runtime.GOOS != "windows" {
		return nil
	}

	vol := filepath.VolumeName(absPath)
	if vol == "" {
		return errors.New("missing Windows volume or UNC share")
	}

	root := vol + string(filepath.Separator)
	if _, err := os.Stat(root); err != nil {
		return fmt.Errorf("volume root %q is not accessible: %w", root, err)
	}
	return nil
}

func isSubPath(parentDir, targetPath string) bool {
	rel, err := filepath.Rel(pathKey(parentDir), pathKey(targetPath))
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func pathKey(p string) string {
	cleaned := filepath.Clean(p)
	if runtime.GOOS == "windows" {
		return strings.ToLower(cleaned)
	}
	return cleaned
}
