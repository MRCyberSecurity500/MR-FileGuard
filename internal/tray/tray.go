package tray

import (
	"errors"
	"os"
	"os/exec"
	"strings"
	"sync"

	"fileguard/assets"
	"github.com/energye/systray"
)

// Handlers wires System Tray actions to the application lifecycle and dashboard window.
type Handlers struct {
	IsPaused        func() bool
	OnOpenDashboard func()
	OnTogglePause   func() (paused bool, err error)
	GetBackupDir    func() string
	OnReloadConfig  func() error
	OnQuit          func()
	OnError         func(err error)
}

// Controller manages the Windows System Tray icon, menu items, and state synchronization.
type Controller struct {
	handlers   Handlers
	mu         sync.Mutex
	ready      bool
	statusItem *systray.MenuItem
	toggleItem *systray.MenuItem
	exitOnce   sync.Once
}

// ShieldIconICO returns a copy of the embedded multi-size assets/app.ico bytes.
func ShieldIconICO() []byte {
	out := make([]byte, len(assets.AppIconICO))
	copy(out, assets.AppIconICO)
	return out
}

// NewController creates a System Tray controller configured with the provided handlers.
func NewController(h Handlers) *Controller {
	return &Controller{handlers: h}
}

// Run starts the Windows System Tray event loop and blocks until Quit is requested.
func (c *Controller) Run() {
	reportErr := func(err error) {
		if err != nil && c.handlers.OnError != nil {
			c.handlers.OnError(err)
		}
	}

	onReady := func() {
		initialPaused := false
		if c.handlers.IsPaused != nil {
			initialPaused = c.handlers.IsPaused()
		}

		systray.SetTitle("MR FileGuard")
		systray.SetIcon(assets.AppIconICO)

		openDashItem := systray.AddMenuItem("فتح الواجهة (Open Dashboard)", "Show MR FileGuard dashboard window")
		systray.AddSeparator()

		statusItem := systray.AddMenuItem("Status: Active", "Current monitoring state")
		statusItem.Disable()
		toggleItem := systray.AddMenuItem("Pause Monitoring", "Pause or resume file monitoring")

		systray.AddSeparator()
		openFolderItem := systray.AddMenuItem("Open Backup Folder", "Open backup directory in File Explorer")
		reloadItem := systray.AddMenuItem("Reload Config", "Reload config.json without restarting")
		systray.AddSeparator()
		quitItem := systray.AddMenuItem("Quit", "Stop MR FileGuard and exit")

		c.mu.Lock()
		c.statusItem = statusItem
		c.toggleItem = toggleItem
		c.ready = true
		c.mu.Unlock()

		c.SetPaused(initialPaused)

		openDashboard := func() {
			if c.handlers.OnOpenDashboard != nil {
				c.handlers.OnOpenDashboard()
			}
		}

		systray.SetOnClick(func(_ systray.IMenu) {
			openDashboard()
		})
		systray.SetOnDClick(func(_ systray.IMenu) {
			openDashboard()
		})
		openDashItem.Click(openDashboard)

		toggleItem.Click(func() {
			if c.handlers.OnTogglePause == nil {
				return
			}
			paused, err := c.handlers.OnTogglePause()
			if err != nil {
				reportErr(err)
				return
			}
			c.SetPaused(paused)
		})

		openFolderItem.Click(func() {
			if c.handlers.GetBackupDir == nil {
				return
			}
			dir := strings.TrimSpace(c.handlers.GetBackupDir())
			if dir == "" {
				reportErr(errors.New("backup directory is not configured"))
				return
			}
			if err := openDirectoryInExplorer(dir); err != nil {
				reportErr(err)
			}
		})

		reloadItem.Click(func() {
			if c.handlers.OnReloadConfig == nil {
				return
			}
			if err := c.handlers.OnReloadConfig(); err != nil {
				reportErr(err)
				return
			}
			paused := false
			if c.handlers.IsPaused != nil {
				paused = c.handlers.IsPaused()
			}
			c.SetPaused(paused)
		})

		quitItem.Click(func() {
			systray.Quit()
		})
	}

	onExit := func() {
		c.exitOnce.Do(func() {
			if c.handlers.OnQuit != nil {
				c.handlers.OnQuit()
			}
		})
	}

	systray.Run(onReady, onExit)
}

// SetPaused updates the tray icon, tooltip, and status menu items to reflect paused state.
func (c *Controller) SetPaused(paused bool) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.ready {
		return
	}

	systray.SetIcon(assets.AppIconICO)

	if paused {
		systray.SetTooltip("MR FileGuard - Paused")
		if c.statusItem != nil {
			c.statusItem.SetTitle("Status: Paused")
		}
		if c.toggleItem != nil {
			c.toggleItem.SetTitle("Resume Monitoring")
		}
		return
	}

	systray.SetTooltip("MR FileGuard - Active")
	if c.statusItem != nil {
		c.statusItem.SetTitle("Status: Active")
	}
	if c.toggleItem != nil {
		c.toggleItem.SetTitle("Pause Monitoring")
	}
}

// Quit signals the System Tray loop to exit cleanly.
func (c *Controller) Quit() {
	systray.Quit()
}

// Run starts the Windows System Tray event loop using a default Controller.
func Run(h Handlers) {
	NewController(h).Run()
}

// Quit signals the System Tray loop to exit cleanly.
func Quit() {
	systray.Quit()
}

func openDirectoryInExplorer(dir string) error {
	if _, err := os.Stat(dir); err != nil {
		return err
	}
	cmd := exec.Command("explorer.exe", dir)
	if err := cmd.Start(); err != nil {
		return err
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}
