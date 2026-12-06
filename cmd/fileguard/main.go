package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"fileguard/internal/config"
	"fileguard/internal/engine"
	"fileguard/internal/tray"
	"fileguard/internal/win32"
	"fileguard/ui"

	"github.com/jchv/go-webview2"
)

const (
	singleInstanceMutexName = `Local\MR_FileGuard_SingleInstance_Mutex`
	errorAlreadyExists      = syscall.Errno(183)
)

var (
	errAlreadyRunning = errors.New("another instance of MR FileGuard is already running")

	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procCreateMutexW = kernel32DLL.NewProc("CreateMutexW")
)

// WatchedFileInfo summarizes a watched file for the GUI dashboard.
type WatchedFileInfo struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	SizeBytes   int64  `json:"size_bytes"`
	Exists      bool   `json:"exists"`
	BackupCount int    `json:"backup_count"`
}

// WatchedDirInfo summarizes a watched folder for the GUI dashboard.
type WatchedDirInfo struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	Exists      bool   `json:"exists"`
	FileCount   int    `json:"file_count"`
	BackupCount int    `json:"backup_count"`
}

// DashboardState holds the full application state rendered by the WebView2 UI.
type DashboardState struct {
	Paused            bool                  `json:"paused"`
	AutoStart         bool                  `json:"auto_start"`
	BackupDir         string                `json:"backup_dir"`
	ArchiveDir        string                `json:"archive_dir"`
	MaxBackupsPerFile int                   `json:"max_backups_per_file"`
	DebounceMs        int                   `json:"debounce_ms"`
	WatchedFiles      []WatchedFileInfo     `json:"watched_files"`
	WatchedDirs       []WatchedDirInfo      `json:"watched_dirs"`
	Backups           []engine.BackupRecord `json:"backups"`
}

// ActionResult represents the result of a native picker dialog action.
type ActionResult struct {
	Canceled bool            `json:"canceled"`
	State    *DashboardState `json:"state,omitempty"`
}

type appController struct {
	mu           sync.Mutex
	configPath   string
	cfg          *config.Config
	shadow       *engine.ShadowManager
	watcher      *engine.Watcher
	watchCancel  context.CancelFunc
	watchDone    chan struct{}
	paused       bool
	shuttingDown bool

	onChangeMu sync.RWMutex
	onChange   func()

	logMu   sync.Mutex
	logger  *log.Logger
	logFile *os.File
}

func main() {
	runtime.LockOSThread()

	configFlag := flag.String("config", "config.json", "Path to MR FileGuard JSON configuration file")
	flag.Parse()

	if err := run(*configFlag); err != nil {
		if errors.Is(err, errAlreadyRunning) {
			os.Exit(0)
		}
		_, _ = fmt.Fprintf(os.Stderr, "MR FileGuard error: %v\n", err)
		os.Exit(1)
	}
}

func run(rawConfigPath string) error {
	mutexHandle, err := acquireSingleInstanceMutex(singleInstanceMutexName)
	if err != nil {
		return err
	}
	defer func() {
		if mutexHandle != 0 {
			_ = syscall.CloseHandle(mutexHandle)
		}
	}()

	configPath, cfg, err := loadOrCreateConfig(rawConfigPath)
	if err != nil {
		return fmt.Errorf("failed to load configuration %q: %w", configPath, err)
	}

	app, err := newAppController(configPath, cfg)
	if err != nil {
		return err
	}
	defer app.Shutdown()

	if err := app.startMonitoring(); err != nil {
		return err
	}

	w := webview2.NewWithOptions(webview2.WebViewOptions{
		Debug:     false,
		AutoFocus: true,
		DataPath:  webviewDataPath(),
		WindowOptions: webview2.WindowOptions{
			Title:  "MR FileGuard — درع حماية وتشفير الملفات",
			Width:  1140,
			Height: 760,
			Center: true,
		},
	})
	if w == nil {
		return errors.New("failed to initialize WebView2 window (ensure Microsoft Edge WebView2 Runtime is installed)")
	}

	hwnd := uintptr(w.Window())
	cleanupIcon := win32.SetWindowIconFromICO(hwnd, tray.ShieldIconICO())
	defer cleanupIcon()

	var webviewClosed atomic.Bool
	allowClose, cleanupHook, err := win32.InstallCloseToTrayHook(hwnd, func() {
		if webviewClosed.Load() {
			return
		}
		w.Dispatch(func() {
			if webviewClosed.Load() {
				return
			}
			w.Eval("window.openCloseChoiceModal && window.openCloseChoiceModal()")
		})
	})
	if err != nil {
		w.Destroy()
		return fmt.Errorf("failed to install close-choice hook: %w", err)
	}
	defer cleanupHook()

	notifyUI := func() {
		if webviewClosed.Load() {
			return
		}
		w.Dispatch(func() {
			if webviewClosed.Load() {
				return
			}
			w.Eval("window.refreshDashboard && window.refreshDashboard()")
		})
	}
	app.setOnChange(notifyUI)

	var trayCtrl *tray.Controller
	trayCtrl = tray.NewController(tray.Handlers{
		IsPaused: app.IsPaused,
		OnOpenDashboard: func() {
			if webviewClosed.Load() {
				return
			}
			w.Dispatch(func() {
				if webviewClosed.Load() {
					return
				}
				win32.ShowAndFocusWindow(hwnd)
				w.Eval("window.refreshDashboard && window.refreshDashboard()")
			})
		},
		OnTogglePause: func() (bool, error) {
			paused, err := app.TogglePause()
			if err == nil {
				notifyUI()
			}
			return paused, err
		},
		GetBackupDir: app.GetBackupDir,
		OnReloadConfig: func() error {
			err := app.ReloadConfig()
			if err == nil {
				notifyUI()
			}
			return err
		},
		OnQuit: func() {
			app.Shutdown()
			if webviewClosed.CompareAndSwap(false, true) {
				allowClose()
				w.Dispatch(func() {
					w.Destroy()
				})
			}
		},
		OnError: func(err error) {
			app.logf("tray action error: %v", err)
		},
	})

	if err := bindDashboardRPC(w, app, hwnd, trayCtrl); err != nil {
		webviewClosed.Store(true)
		allowClose()
		w.Destroy()
		return err
	}

	w.SetHtml(ui.IndexHTML)

	trayDone := make(chan struct{})
	go func() {
		defer close(trayDone)
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		trayCtrl.Run()
	}()

	sigCtx, stopSignals := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	go func() {
		<-sigCtx.Done()
		app.logf("shutdown signal received; stopping MR FileGuard")
		trayCtrl.Quit()
	}()

	w.Run()

	webviewClosed.Store(true)
	trayCtrl.Quit()
	<-trayDone
	app.Shutdown()
	return nil
}

func bindDashboardRPC(w webview2.WebView, app *appController, hwnd uintptr, trayCtrl *tray.Controller) error {
	bindings := map[string]any{
		"fgGetState": func() (*DashboardState, error) {
			return app.GetDashboardState()
		},
		"fgPickAndAddFile": func() (*ActionResult, error) {
			selected, ok, err := win32.PickFile(hwnd, "اختر ملفاً لإضافته إلى مراقبة MR FileGuard")
			if err != nil {
				return nil, err
			}
			if !ok {
				return &ActionResult{Canceled: true}, nil
			}
			state, err := app.AddWatchedFile(selected)
			if err != nil {
				return nil, err
			}
			return &ActionResult{Canceled: false, State: state}, nil
		},
		"fgPickAndAddFolder": func() (*ActionResult, error) {
			selected, ok, err := win32.PickFolder(hwnd, "اختر مجلداً لمراقبة جميع ملفاته وحمايتها")
			if err != nil {
				return nil, err
			}
			if !ok {
				return &ActionResult{Canceled: true}, nil
			}
			state, err := app.AddWatchedDir(selected)
			if err != nil {
				return nil, err
			}
			return &ActionResult{Canceled: false, State: state}, nil
		},
		"fgRemoveWatchedDir": func(dirPath string) (*DashboardState, error) {
			return app.RemoveWatchedDir(dirPath)
		},
		"fgOpenFolder": func(folderPath string) error {
			return win32.OpenFolder(folderPath)
		},
		"fgPickBackupDir": func() (*ActionResult, error) {
			selected, ok, err := win32.PickFolder(hwnd, "اختر مجلد حفظ النسخ الاحتياطية المشفرة")
			if err != nil {
				return nil, err
			}
			if !ok {
				return &ActionResult{Canceled: true}, nil
			}
			state, err := app.UpdateBackupDir(selected)
			if err != nil {
				return nil, err
			}
			return &ActionResult{Canceled: false, State: state}, nil
		},
		"fgUpdateSettings": func(maxBackups int, debounceMs int) (*DashboardState, error) {
			return app.UpdateSettings(maxBackups, debounceMs)
		},
		"fgSetAutoStart": func(enabled bool) (*DashboardState, error) {
			if err := win32.SetAutoStart(win32.DefaultAutoStartValueName, enabled); err != nil {
				return nil, err
			}
			app.logf("updated Windows auto-start: enabled=%v", enabled)
			return app.GetDashboardState()
		},
		"fgTogglePause": func() (*DashboardState, error) {
			paused, err := app.TogglePause()
			if err != nil {
				return nil, err
			}
			if trayCtrl != nil {
				trayCtrl.SetPaused(paused)
			}
			return app.GetDashboardState()
		},
		"fgMinimizeToTray": func() error {
			win32.HideWindow(hwnd)
			app.logf("window minimized to system tray by user")
			return nil
		},
		"fgExitApp": func() error {
			app.logf("exit requested from close-choice modal")
			if trayCtrl != nil {
				trayCtrl.Quit()
			}
			return nil
		},
		"fgRemoveWatchedFile": func(targetPath string) (*DashboardState, error) {
			return app.RemoveWatchedFile(targetPath)
		},
		"fgRestoreBackup": func(archivePath, targetPath string) (*DashboardState, error) {
			return app.RestoreBackup(archivePath, targetPath)
		},
		"fgDeleteBackup": func(archivePath string) (*DashboardState, error) {
			return app.DeleteBackup(archivePath)
		},
		"fgOpenFileLocation": func(filePath string) error {
			return win32.SelectFileInExplorer(filePath)
		},
		"fgOpenBackupFolder": func() error {
			return win32.OpenFolder(app.GetBackupDir())
		},
		"fgOpenArchiveFolder": func() error {
			return win32.OpenFolder(app.GetArchiveDir())
		},
		"fgOpenURL": func(rawURL string) error {
			return win32.OpenURL(rawURL)
		},
	}

	for name, fn := range bindings {
		if err := w.Bind(name, fn); err != nil {
			return fmt.Errorf("failed to bind UI RPC %q: %w", name, err)
		}
	}
	return nil
}

func loadOrCreateConfig(rawConfigPath string) (string, *config.Config, error) {
	resolved := resolveConfigPath(rawConfigPath)
	if _, err := os.Stat(resolved); os.IsNotExist(err) && filepath.Base(resolved) == "config.json" {
		def := config.DefaultConfig()
		if saveErr := def.Save(resolved); saveErr != nil {
			return resolved, nil, fmt.Errorf("failed to create default config %q: %w", resolved, saveErr)
		}
		return resolved, def, nil
	}

	cfg, err := config.Load(resolved)
	if err != nil {
		return resolved, nil, err
	}
	return resolved, cfg, nil
}

func newAppController(configPath string, cfg *config.Config) (*appController, error) {
	app := &appController{
		configPath: configPath,
		cfg:        cloneConfig(cfg),
		logger:     log.New(os.Stderr, "[MR FileGuard] ", log.LstdFlags),
	}

	if err := app.initEngineLocked(app.cfg); err != nil {
		return nil, err
	}

	app.setupLogFileLocked(app.cfg.BackupDir)
	app.logf("initialized MR FileGuard (watched_files=%d, backup_dir=%s)", len(app.cfg.WatchedFiles), app.cfg.BackupDir)
	return app, nil
}

func (a *appController) setOnChange(fn func()) {
	a.onChangeMu.Lock()
	a.onChange = fn
	a.onChangeMu.Unlock()
}

func (a *appController) emitChange() {
	a.onChangeMu.RLock()
	fn := a.onChange
	a.onChangeMu.RUnlock()
	if fn != nil {
		fn()
	}
}

func (a *appController) startMonitoring() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.shuttingDown || a.paused {
		return nil
	}
	return a.startWatcherLocked()
}

func (a *appController) IsPaused() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.paused
}

func (a *appController) GetBackupDir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.cfg == nil {
		return ""
	}
	return a.cfg.BackupDir
}

func (a *appController) GetArchiveDir() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.shadow == nil {
		return ""
	}
	return a.shadow.ArchiveDir()
}

func (a *appController) GetDashboardState() (*DashboardState, error) {
	a.mu.Lock()
	cfg := cloneConfig(a.cfg)
	paused := a.paused
	archiveDir := ""
	if a.shadow != nil {
		archiveDir = a.shadow.ArchiveDir()
	}
	a.mu.Unlock()

	autoStart, _ := win32.IsAutoStartEnabled(win32.DefaultAutoStartValueName)

	watchedInfo := make([]WatchedFileInfo, 0, len(cfg.WatchedFiles))
	effectiveTargets := make([]string, 0, len(cfg.WatchedFiles))
	seenTargets := make(map[string]struct{}, len(cfg.WatchedFiles))

	for _, target := range cfg.WatchedFiles {
		info := WatchedFileInfo{
			Name: filepath.Base(target),
			Path: target,
		}
		if st, err := os.Stat(target); err == nil && !st.IsDir() {
			info.Exists = true
			info.SizeBytes = st.Size()
		}
		if count, err := engine.CountBackupsForFile(archiveDir, target); err == nil {
			info.BackupCount = count
		}
		watchedInfo = append(watchedInfo, info)

		key := strings.ToLower(filepath.Clean(target))
		if _, ok := seenTargets[key]; !ok {
			seenTargets[key] = struct{}{}
			effectiveTargets = append(effectiveTargets, target)
		}
	}

	watchedDirsInfo := make([]WatchedDirInfo, 0, len(cfg.WatchedDirs))
	absBackupClean := strings.ToLower(filepath.Clean(cfg.BackupDir))
	for _, dir := range cfg.WatchedDirs {
		dirInfo := WatchedDirInfo{
			Name: filepath.Base(dir),
			Path: dir,
		}
		if st, err := os.Stat(dir); err == nil && st.IsDir() {
			dirInfo.Exists = true
			_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return nil
				}
				cleanPath := strings.ToLower(filepath.Clean(path))
				if cleanPath == absBackupClean || strings.HasPrefix(cleanPath, absBackupClean+string(filepath.Separator)) {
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
				dirInfo.FileCount++
				if count, err := engine.CountBackupsForFile(archiveDir, path); err == nil {
					dirInfo.BackupCount += count
				}
				if _, ok := seenTargets[cleanPath]; !ok {
					seenTargets[cleanPath] = struct{}{}
					effectiveTargets = append(effectiveTargets, path)
				}
				return nil
			})
		}
		watchedDirsInfo = append(watchedDirsInfo, dirInfo)
	}

	backups, err := engine.ListArchiveBackups(archiveDir, effectiveTargets)
	if err != nil {
		return nil, err
	}

	return &DashboardState{
		Paused:            paused,
		AutoStart:         autoStart,
		BackupDir:         cfg.BackupDir,
		ArchiveDir:        archiveDir,
		MaxBackupsPerFile: cfg.MaxBackupsPerFile,
		DebounceMs:        cfg.DebounceMs,
		WatchedFiles:      watchedInfo,
		WatchedDirs:       watchedDirsInfo,
		Backups:           backups,
	}, nil
}

func (a *appController) AddWatchedFile(filePath string) (*DashboardState, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, errors.New("file path cannot be empty")
	}
	absTarget, err := filepath.Abs(filePath)
	if err != nil {
		return nil, fmt.Errorf("invalid file path %q: %w", filePath, err)
	}

	if err := a.applyConfigMutation(func(next *config.Config) error {
		for _, existing := range next.WatchedFiles {
			if strings.EqualFold(filepath.Clean(existing), filepath.Clean(absTarget)) {
				return errors.New("هذا الملف مضاف بالفعل للمراقبة")
			}
		}
		next.WatchedFiles = append(next.WatchedFiles, absTarget)
		return nil
	}); err != nil {
		return nil, err
	}

	a.logf("added watched file via UI: %q", absTarget)
	return a.GetDashboardState()
}

func (a *appController) RemoveWatchedFile(filePath string) (*DashboardState, error) {
	if strings.TrimSpace(filePath) == "" {
		return nil, errors.New("file path cannot be empty")
	}
	absTarget, err := filepath.Abs(filePath)
	if err != nil {
		return nil, err
	}

	if err := a.applyConfigMutation(func(next *config.Config) error {
		filtered := make([]string, 0, len(next.WatchedFiles))
		removed := false
		for _, existing := range next.WatchedFiles {
			if strings.EqualFold(filepath.Clean(existing), filepath.Clean(absTarget)) {
				removed = true
				continue
			}
			filtered = append(filtered, existing)
		}
		if !removed {
			return fmt.Errorf("file %q is not in watched_files", filePath)
		}
		next.WatchedFiles = filtered
		return nil
	}); err != nil {
		return nil, err
	}

	a.logf("removed watched file via UI: %q", absTarget)
	return a.GetDashboardState()
}

func (a *appController) AddWatchedDir(dirPath string) (*DashboardState, error) {
	if strings.TrimSpace(dirPath) == "" {
		return nil, errors.New("folder path cannot be empty")
	}
	absDir, err := filepath.Abs(dirPath)
	if err != nil {
		return nil, fmt.Errorf("invalid folder path %q: %w", dirPath, err)
	}

	if err := a.applyConfigMutation(func(next *config.Config) error {
		for _, existing := range next.WatchedDirs {
			if strings.EqualFold(filepath.Clean(existing), filepath.Clean(absDir)) {
				return errors.New("هذا المجلد مضاف بالفعل للمراقبة")
			}
		}
		next.WatchedDirs = append(next.WatchedDirs, absDir)
		return nil
	}); err != nil {
		return nil, err
	}

	a.logf("added watched folder via UI: %q", absDir)
	return a.GetDashboardState()
}

func (a *appController) RemoveWatchedDir(dirPath string) (*DashboardState, error) {
	if strings.TrimSpace(dirPath) == "" {
		return nil, errors.New("folder path cannot be empty")
	}
	absDir, err := filepath.Abs(dirPath)
	if err != nil {
		return nil, err
	}

	if err := a.applyConfigMutation(func(next *config.Config) error {
		filtered := make([]string, 0, len(next.WatchedDirs))
		removed := false
		for _, existing := range next.WatchedDirs {
			if strings.EqualFold(filepath.Clean(existing), filepath.Clean(absDir)) {
				removed = true
				continue
			}
			filtered = append(filtered, existing)
		}
		if !removed {
			return fmt.Errorf("folder %q is not in watched_dirs", dirPath)
		}
		next.WatchedDirs = filtered
		return nil
	}); err != nil {
		return nil, err
	}

	a.logf("removed watched folder via UI: %q", absDir)
	return a.GetDashboardState()
}

func (a *appController) UpdateBackupDir(newDir string) (*DashboardState, error) {
	if strings.TrimSpace(newDir) == "" {
		return nil, errors.New("backup directory cannot be empty")
	}

	if err := a.applyConfigMutation(func(next *config.Config) error {
		next.BackupDir = newDir
		return nil
	}); err != nil {
		return nil, err
	}

	a.logf("updated backup_dir via UI: %q", newDir)
	return a.GetDashboardState()
}

func (a *appController) UpdateSettings(maxBackups int, debounceMs int) (*DashboardState, error) {
	if err := a.applyConfigMutation(func(next *config.Config) error {
		next.MaxBackupsPerFile = maxBackups
		next.DebounceMs = debounceMs
		return nil
	}); err != nil {
		return nil, err
	}

	a.logf("updated settings via UI (max_backups_per_file=%d, debounce_ms=%d)", maxBackups, debounceMs)
	return a.GetDashboardState()
}

func (a *appController) RestoreBackup(archivePath, targetPath string) (*DashboardState, error) {
	a.mu.Lock()
	shadow := a.shadow
	cfg := cloneConfig(a.cfg)
	a.mu.Unlock()

	if shadow == nil {
		return nil, errors.New("shadow manager is not initialized")
	}

	absTarget, err := filepath.Abs(targetPath)
	if err != nil {
		return nil, fmt.Errorf("invalid target path %q: %w", targetPath, err)
	}

	indexedTarget, hasIndexed := shadow.LookupArchiveTarget(archivePath)
	allowedByIndex := hasIndexed && strings.EqualFold(filepath.Clean(indexedTarget), filepath.Clean(absTarget))
	if !isAllowedRestoreTarget(cfg, absTarget) && !allowedByIndex {
		return nil, fmt.Errorf("refusing restore to non-watched target path %q", targetPath)
	}

	if err := shadow.RestoreBackup(context.Background(), archivePath, absTarget); err != nil {
		return nil, err
	}

	// Re-attach the restored file/folder to the active watcher and ensure it remains tracked.
	a.mu.Lock()
	if !isAllowedRestoreTarget(a.cfg, absTarget) {
		a.cfg.WatchedFiles = append(a.cfg.WatchedFiles, absTarget)
		_ = a.cfg.Save(a.configPath)
	}
	w := a.watcher
	paused := a.paused
	a.mu.Unlock()

	if !paused && w != nil {
		if watchErr := w.EnsureTargetWatched(context.Background(), absTarget); watchErr != nil {
			a.logf("restored %q, but failed to re-attach watcher: %v", absTarget, watchErr)
		}
	}

	a.logf("decrypted and restored backup %q -> %q", archivePath, absTarget)
	return a.GetDashboardState()
}

func (a *appController) DeleteBackup(archivePath string) (*DashboardState, error) {
	archiveDir := a.GetArchiveDir()
	if err := engine.DeleteArchiveBackup(archiveDir, archivePath); err != nil {
		return nil, err
	}

	a.logf("deleted archive backup %q", archivePath)
	return a.GetDashboardState()
}

func (a *appController) TogglePause() (bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.shuttingDown {
		return a.paused, errors.New("application is shutting down")
	}

	if !a.paused {
		a.stopWatcherLocked()
		a.paused = true
		a.logf("monitoring paused by user")
		return true, nil
	}

	if err := a.initEngineLocked(a.cfg); err != nil {
		return true, err
	}
	if err := a.startWatcherLocked(); err != nil {
		return true, err
	}

	a.paused = false
	a.logf("monitoring resumed by user")
	return false, nil
}

func (a *appController) ReloadConfig() error {
	a.mu.Lock()
	configPath := a.configPath
	a.mu.Unlock()

	newCfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("reload failed: %w", err)
	}

	a.mu.Lock()
	defer a.mu.Unlock()

	if a.shuttingDown {
		return errors.New("application is shutting down")
	}

	if err := a.swapConfigLocked(newCfg); err != nil {
		return err
	}

	a.logf("configuration reloaded (watched_files=%d, backup_dir=%s)", len(newCfg.WatchedFiles), newCfg.BackupDir)
	return nil
}

func (a *appController) applyConfigMutation(mutate func(next *config.Config) error) error {
	a.mu.Lock()
	defer a.mu.Unlock()

	if a.shuttingDown {
		return errors.New("application is shutting down")
	}

	next := cloneConfig(a.cfg)
	if err := mutate(next); err != nil {
		return err
	}

	if err := next.Validate(); err != nil {
		return err
	}

	if err := a.swapConfigLocked(next); err != nil {
		return err
	}

	if err := next.Save(a.configPath); err != nil {
		return fmt.Errorf("applied in memory, but failed to save config.json: %w", err)
	}
	return nil
}

func (a *appController) swapConfigLocked(newCfg *config.Config) error {
	a.stopWatcherLocked()
	oldShadow := a.shadow
	a.shadow = nil

	if err := a.initEngineLocked(newCfg); err != nil {
		if restoreErr := a.initEngineLocked(a.cfg); restoreErr == nil && !a.paused {
			_ = a.startWatcherLocked()
		}
		if oldShadow != nil {
			oldShadow.Close()
		}
		return fmt.Errorf("engine initialization failed: %w", err)
	}
	if oldShadow != nil {
		oldShadow.Close()
	}

	a.cfg = cloneConfig(newCfg)
	a.setupLogFileLocked(a.cfg.BackupDir)

	if !a.paused {
		if err := a.startWatcherLocked(); err != nil {
			return fmt.Errorf("failed to restart watcher: %w", err)
		}
	}
	return nil
}

func (a *appController) Shutdown() {
	a.mu.Lock()
	if a.shuttingDown {
		a.mu.Unlock()
		return
	}
	a.shuttingDown = true
	a.stopWatcherLocked()
	shadow := a.shadow
	a.shadow = nil
	a.mu.Unlock()

	if shadow != nil {
		shadow.Close()
	}

	a.logf("MR FileGuard stopped cleanly")
	a.closeLogger()
}

func (a *appController) initEngineLocked(cfg *config.Config) error {
	shadow, err := engine.NewShadowManager(cfg.BackupDir, cfg.MaxBackupsPerFile)
	if err != nil {
		return fmt.Errorf("failed to initialize shadow manager: %w", err)
	}

	watcher, err := engine.NewWatcher(
		cfg,
		shadow,
		engine.WithOnBackup(func(targetPath, archivePath string) {
			a.logf("encrypted and archived pre-modification copy of %q -> %q", targetPath, archivePath)
			a.emitChange()
		}),
		engine.WithOnError(func(err error) {
			a.logf("watcher error: %v", err)
		}),
	)
	if err != nil {
		shadow.Close()
		return fmt.Errorf("failed to initialize watcher: %w", err)
	}

	a.shadow = shadow
	a.watcher = watcher
	return nil
}

func (a *appController) startWatcherLocked() error {
	if a.watcher == nil {
		return errors.New("watcher is not initialized")
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	w := a.watcher

	a.watchCancel = cancel
	a.watchDone = done

	go func() {
		defer close(done)
		if err := w.Start(ctx); err != nil && !errors.Is(err, context.Canceled) {
			a.logf("watcher stopped with error: %v", err)
		}
	}()

	return nil
}

func (a *appController) stopWatcherLocked() {
	cancel := a.watchCancel
	done := a.watchDone
	w := a.watcher

	a.watchCancel = nil
	a.watchDone = nil
	a.watcher = nil

	if cancel != nil {
		cancel()
	}

	if w != nil || done != nil {
		a.mu.Unlock()
		if w != nil {
			_ = w.Close()
		}
		if done != nil {
			<-done
		}
		a.mu.Lock()
	}
}

func (a *appController) setupLogFileLocked(backupDir string) {
	if backupDir == "" {
		return
	}
	logPath := filepath.Join(backupDir, "fileguard.log")
	f, err := os.OpenFile(logPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0600)
	if err != nil {
		return
	}
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if a.logFile != nil {
		_ = a.logFile.Close()
	}
	a.logFile = f
	a.logger = log.New(io.MultiWriter(os.Stderr, f), "[MR FileGuard] ", log.LstdFlags)
}

func (a *appController) closeLogger() {
	a.logMu.Lock()
	defer a.logMu.Unlock()
	if a.logFile != nil {
		_ = a.logFile.Close()
		a.logFile = nil
		a.logger = log.New(os.Stderr, "[MR FileGuard] ", log.LstdFlags)
	}
}

func (a *appController) logf(format string, args ...any) {
	a.logMu.Lock()
	l := a.logger
	if l != nil {
		l.Printf(format, args...)
	}
	a.logMu.Unlock()
}

func cloneConfig(src *config.Config) *config.Config {
	if src == nil {
		return config.DefaultConfig()
	}
	files := make([]string, len(src.WatchedFiles))
	copy(files, src.WatchedFiles)
	dirs := make([]string, len(src.WatchedDirs))
	copy(dirs, src.WatchedDirs)
	return &config.Config{
		BackupDir:         src.BackupDir,
		MaxBackupsPerFile: src.MaxBackupsPerFile,
		DebounceMs:        src.DebounceMs,
		WatchedFiles:      files,
		WatchedDirs:       dirs,
	}
}

func isAllowedRestoreTarget(cfg *config.Config, absTarget string) bool {
	if cfg == nil {
		return false
	}
	if isWatchedPath(cfg.WatchedFiles, absTarget) {
		return true
	}
	cleanedTarget := strings.ToLower(filepath.Clean(absTarget))
	for _, dir := range cfg.WatchedDirs {
		cleanedDir := strings.ToLower(filepath.Clean(dir))
		rel, err := filepath.Rel(cleanedDir, cleanedTarget)
		if err == nil && rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func isWatchedPath(watchedFiles []string, absTarget string) bool {
	cleanedTarget := filepath.Clean(absTarget)
	for _, wf := range watchedFiles {
		if strings.EqualFold(filepath.Clean(wf), cleanedTarget) {
			return true
		}
	}
	return false
}

func acquireSingleInstanceMutex(name string) (syscall.Handle, error) {
	if runtime.GOOS != "windows" {
		return 0, nil
	}

	ptr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return 0, fmt.Errorf("invalid mutex name %q: %w", name, err)
	}

	r1, _, callErr := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(ptr)))
	if r1 == 0 {
		return 0, fmt.Errorf("CreateMutexW failed: %w", callErr)
	}

	handle := syscall.Handle(r1)
	if errors.Is(callErr, errorAlreadyExists) {
		_ = syscall.CloseHandle(handle)
		return 0, errAlreadyRunning
	}

	return handle, nil
}

func resolveConfigPath(raw string) string {
	if _, err := os.Stat(raw); err == nil {
		return raw
	}
	if filepath.IsAbs(raw) {
		return raw
	}
	exePath, err := os.Executable()
	if err != nil {
		return raw
	}
	return filepath.Join(filepath.Dir(exePath), raw)
}

func webviewDataPath() string {
	if cacheDir, err := os.UserCacheDir(); err == nil && cacheDir != "" {
		return filepath.Join(cacheDir, "MR FileGuard", "WebView2")
	}
	return filepath.Join(os.TempDir(), "MR FileGuard", "WebView2")
}
