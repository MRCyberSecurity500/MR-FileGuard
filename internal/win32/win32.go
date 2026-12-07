package win32

import (
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

const (
	// AutoStartRunKeyPath is the Windows per-user Run registry subkey.
	AutoStartRunKeyPath = `Software\Microsoft\Windows\CurrentVersion\Run`
	// DefaultAutoStartValueName is the registry value name used by MR FileGuard.
	DefaultAutoStartValueName = "MR FileGuard"
	wmClose   = 0x0010
	wmSetIcon = 0x0080

	iconSmall = 0
	iconBig   = 1

	swHide    = 0
	swShow    = 5
	swRestore = 9

	ofnPathMustExist = 0x00000800
	ofnFileMustExist = 0x00001000
	ofnNoChangeDir   = 0x00000008
	ofnExplorer      = 0x00080000

	bifReturnOnlyFSDirs = 0x00000001
	bifEditBox          = 0x00000010
	bifNewDialogStyle   = 0x00000040

	coinitApartmentThreaded = 0x2
	gwlpWndProc             = ^uintptr(3) // -4
)

var (
	comdlg32DLL = syscall.NewLazyDLL("comdlg32.dll")
	shell32DLL  = syscall.NewLazyDLL("shell32.dll")
	ole32DLL    = syscall.NewLazyDLL("ole32.dll")
	user32DLL   = syscall.NewLazyDLL("user32.dll")

	procGetOpenFileNameW      = comdlg32DLL.NewProc("GetOpenFileNameW")
	procCommDlgExtendedError  = comdlg32DLL.NewProc("CommDlgExtendedError")
	procSHBrowseForFolderW    = shell32DLL.NewProc("SHBrowseForFolderW")
	procSHGetPathFromIDListW  = shell32DLL.NewProc("SHGetPathFromIDListW")
	procCoInitializeEx        = ole32DLL.NewProc("CoInitializeEx")
	procCoTaskMemFree         = ole32DLL.NewProc("CoTaskMemFree")
	procSetWindowLongPtrW     = user32DLL.NewProc("SetWindowLongPtrW")
	procCallWindowProcW       = user32DLL.NewProc("CallWindowProcW")
	procShowWindow            = user32DLL.NewProc("ShowWindow")
	procIsIconic              = user32DLL.NewProc("IsIconic")
	procSetForegroundWindow   = user32DLL.NewProc("SetForegroundWindow")
	procSendMessageW          = user32DLL.NewProc("SendMessageW")
	procCreateIconFromResEx   = user32DLL.NewProc("CreateIconFromResourceEx")
	procDestroyIcon           = user32DLL.NewProc("DestroyIcon")
)

type openFileNameW struct {
	lStructSize       uint32
	hwndOwner         uintptr
	hInstance         uintptr
	lpstrFilter       *uint16
	lpstrCustomFilter *uint16
	nMaxCustFilter    uint32
	nFilterIndex      uint32
	lpstrFile         *uint16
	nMaxFile          uint32
	lpstrFileTitle    *uint16
	nMaxFileTitle     uint32
	lpstrInitialDir   *uint16
	lpstrTitle        *uint16
	flags             uint32
	nFileOffset       uint16
	nFileExtension    uint16
	lpstrDefExt       *uint16
	lCustData         uintptr
	lpfnHook          uintptr
	lpTemplateName    *uint16
	pvReserved        uintptr
	dwReserved        uint32
	flagsEx           uint32
}

type browseInfoW struct {
	hwndOwner      uintptr
	pidlRoot       uintptr
	pszDisplayName *uint16
	lpszTitle      *uint16
	ulFlags        uint32
	lpfn           uintptr
	lParam         uintptr
	iImage         int32
}

type closeHookEntry struct {
	origWndProc uintptr
	allowClose  atomic.Bool
	onHide      func()
}

var (
	closeHooksMu sync.RWMutex
	closeHooks   = make(map[uintptr]*closeHookEntry)
	hookProcPtr  = syscall.NewCallback(closeSubclassWndProc)
)

// InstallCloseToTrayHook intercepts WM_CLOSE on hwnd so clicking 'X' invokes onCloseRequested
// (to present the Minimize-to-Tray vs Exit modal) instead of destroying the window immediately,
// until allowClose() is invoked.
func InstallCloseToTrayHook(hwnd uintptr, onCloseRequested func()) (allowClose func(), cleanup func(), err error) {
	if hwnd == 0 {
		return nil, nil, errors.New("window handle cannot be zero")
	}

	entry := &closeHookEntry{onHide: onCloseRequested}
	closeHooksMu.Lock()
	closeHooks[hwnd] = entry
	closeHooksMu.Unlock()

	origProc, _, callErr := procSetWindowLongPtrW.Call(hwnd, gwlpWndProc, hookProcPtr)
	if origProc == 0 {
		closeHooksMu.Lock()
		delete(closeHooks, hwnd)
		closeHooksMu.Unlock()
		return nil, nil, fmt.Errorf("SetWindowLongPtrW failed: %w", callErr)
	}

	entry.origWndProc = origProc

	allow := func() {
		entry.allowClose.Store(true)
	}
	clean := func() {
		closeHooksMu.Lock()
		delete(closeHooks, hwnd)
		closeHooksMu.Unlock()
	}
	return allow, clean, nil
}

func closeSubclassWndProc(hwnd, msg, wParam, lParam uintptr) uintptr {
	closeHooksMu.RLock()
	entry := closeHooks[hwnd]
	closeHooksMu.RUnlock()

	if entry == nil {
		return 0
	}

	if msg == wmClose && !entry.allowClose.Load() {
		if entry.onHide != nil {
			entry.onHide()
		} else {
			_, _, _ = procShowWindow.Call(hwnd, swHide)
		}
		return 0
	}

	r, _, _ := procCallWindowProcW.Call(entry.origWndProc, hwnd, msg, wParam, lParam)
	return r
}

// HideWindow hides a Win32 window without destroying it (Minimize to Tray).
func HideWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	_, _, _ = procShowWindow.Call(hwnd, swHide)
}

// ShowAndFocusWindow restores and brings a hidden or minimized Win32 window to the foreground.
func ShowAndFocusWindow(hwnd uintptr) {
	if hwnd == 0 {
		return
	}
	iconic, _, _ := procIsIconic.Call(hwnd)
	if iconic != 0 {
		_, _, _ = procShowWindow.Call(hwnd, swRestore)
	} else {
		_, _, _ = procShowWindow.Call(hwnd, swShow)
	}
	_, _, _ = procSetForegroundWindow.Call(hwnd)
}

// SetWindowIconFromICO creates HICONs from multi-size in-memory .ico bytes and applies them to hwnd.
// The returned cleanup function destroys the created icon handles when the window closes.
func SetWindowIconFromICO(hwnd uintptr, icoBytes []byte) func() {
	if hwnd == 0 || len(icoBytes) < 22 {
		return func() {}
	}
	if binary.LittleEndian.Uint16(icoBytes[0:2]) != 0 || binary.LittleEndian.Uint16(icoBytes[2:4]) != 1 {
		return func() {}
	}
	count := int(binary.LittleEndian.Uint16(icoBytes[4:6]))
	if count == 0 || len(icoBytes) < 6+count*16 {
		return func() {}
	}

	createEntryIcon := func(targetDim byte) uintptr {
		var chosen []byte
		for i := 0; i < count; i++ {
			entry := icoBytes[6+i*16 : 6+(i+1)*16]
			bytesInRes := int(binary.LittleEndian.Uint32(entry[8:12]))
			imgOffset := int(binary.LittleEndian.Uint32(entry[12:16]))
			if imgOffset < 6+count*16 || imgOffset+bytesInRes > len(icoBytes) || bytesInRes == 0 {
				continue
			}
			if chosen == nil || entry[0] == targetDim {
				chosen = icoBytes[imgOffset : imgOffset+bytesInRes]
				if entry[0] == targetDim {
					break
				}
			}
		}
		if len(chosen) == 0 {
			return 0
		}
		hIcon, _, _ := procCreateIconFromResEx.Call(
			uintptr(unsafe.Pointer(&chosen[0])),
			uintptr(len(chosen)),
			1,
			0x00030000,
			0,
			0,
			0x00008000,
		)
		return hIcon
	}

	hSmall := createEntryIcon(16)
	hBig := createEntryIcon(32)
	if hSmall != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconSmall, hSmall)
	}
	if hBig != 0 {
		_, _, _ = procSendMessageW.Call(hwnd, wmSetIcon, iconBig, hBig)
	}

	return func() {
		if hSmall != 0 {
			_, _, _ = procDestroyIcon.Call(hSmall)
		}
		if hBig != 0 && hBig != hSmall {
			_, _, _ = procDestroyIcon.Call(hBig)
		}
	}
}

// PickFile opens the native Windows file selection dialog (GetOpenFileNameW).
func PickFile(ownerHWND uintptr, title string) (string, bool, error) {
	const maxPathChars = 32768
	buf := make([]uint16, maxPathChars)

	filter := utf16DoubleNull("All Files (*.*)\x00*.*\x00")
	var titlePtr *uint16
	if strings.TrimSpace(title) != "" {
		var err error
		titlePtr, err = syscall.UTF16PtrFromString(title)
		if err != nil {
			return "", false, err
		}
	}

	ofn := openFileNameW{
		lStructSize: uint32(unsafe.Sizeof(openFileNameW{})),
		hwndOwner:   ownerHWND,
		lpstrFilter: &filter[0],
		lpstrFile:   &buf[0],
		nMaxFile:    maxPathChars,
		lpstrTitle:  titlePtr,
		flags:       ofnPathMustExist | ofnFileMustExist | ofnNoChangeDir | ofnExplorer,
	}

	ret, _, _ := procGetOpenFileNameW.Call(uintptr(unsafe.Pointer(&ofn)))
	if ret == 0 {
		extErr, _, _ := procCommDlgExtendedError.Call()
		if extErr == 0 {
			return "", false, nil
		}
		return "", false, fmt.Errorf("GetOpenFileNameW failed with code 0x%x", extErr)
	}

	return syscall.UTF16ToString(buf), true, nil
}

// PickFolder opens the native Windows folder selection dialog (SHBrowseForFolderW).
func PickFolder(ownerHWND uintptr, title string) (string, bool, error) {
	_, _, _ = procCoInitializeEx.Call(0, coinitApartmentThreaded)

	const maxDisplay = 260
	displayBuf := make([]uint16, maxDisplay)
	var titlePtr *uint16
	if strings.TrimSpace(title) != "" {
		var err error
		titlePtr, err = syscall.UTF16PtrFromString(title)
		if err != nil {
			return "", false, err
		}
	}

	bi := browseInfoW{
		hwndOwner:      ownerHWND,
		pszDisplayName: &displayBuf[0],
		lpszTitle:      titlePtr,
		ulFlags:        bifReturnOnlyFSDirs | bifEditBox | bifNewDialogStyle,
	}

	pidl, _, _ := procSHBrowseForFolderW.Call(uintptr(unsafe.Pointer(&bi)))
	if pidl == 0 {
		return "", false, nil
	}
	defer func() {
		_, _, _ = procCoTaskMemFree.Call(pidl)
	}()

	pathBuf := make([]uint16, 32768)
	ok, _, _ := procSHGetPathFromIDListW.Call(pidl, uintptr(unsafe.Pointer(&pathBuf[0])))
	if ok == 0 {
		return "", false, errors.New("SHGetPathFromIDListW could not resolve selected folder path")
	}

	return syscall.UTF16ToString(pathBuf), true, nil
}

// OpenURL opens a validated https:// or mailto: URI in the default Windows browser/handler.
func OpenURL(rawURL string) error {
	trimmed := strings.TrimSpace(rawURL)
	if !strings.HasPrefix(trimmed, "https://") && !strings.HasPrefix(trimmed, "mailto:") {
		return fmt.Errorf("unsupported URL scheme: %q", rawURL)
	}
	cmd := exec.Command("rundll32", "url.dll,FileProtocolHandler", trimmed)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to open URL %q: %w", trimmed, err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

// OpenFolder opens dirPath in Windows File Explorer.
func OpenFolder(dirPath string) error {
	trimmed := strings.TrimSpace(dirPath)
	if trimmed == "" {
		return errors.New("folder path cannot be empty")
	}
	if _, err := os.Stat(trimmed); err != nil {
		return fmt.Errorf("folder %q is not accessible: %w", trimmed, err)
	}
	cmd := exec.Command("explorer.exe", trimmed)
	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to launch explorer.exe: %w", err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

// SelectFileInExplorer opens Windows File Explorer with filePath highlighted.
// If filePath no longer exists, it opens its parent directory instead.
func SelectFileInExplorer(filePath string) error {
	trimmed := strings.TrimSpace(filePath)
	if trimmed == "" {
		return errors.New("file path cannot be empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return err
	}

	var cmd *exec.Cmd
	if _, statErr := os.Stat(absPath); statErr == nil {
		cmd = exec.Command("explorer.exe", "/select,"+absPath)
	} else {
		parent := filepath.Dir(absPath)
		if _, pErr := os.Stat(parent); pErr != nil {
			return fmt.Errorf("neither file nor parent directory exists: %q", absPath)
		}
		cmd = exec.Command("explorer.exe", parent)
	}

	if err := cmd.Start(); err != nil {
		return fmt.Errorf("failed to launch explorer.exe: %w", err)
	}
	go func() {
		_ = cmd.Wait()
	}()
	return nil
}

// IsAutoStartEnabled reports whether valueName is registered under HKCU\...\Run.
func IsAutoStartEnabled(valueName string) (bool, error) {
	if strings.TrimSpace(valueName) == "" {
		valueName = DefaultAutoStartValueName
	}
	return isAutoStartEnabledAtKey(registry.CURRENT_USER, AutoStartRunKeyPath, valueName)
}

// SetAutoStart enables or disables Windows startup execution under HKCU\...\Run
// using the current executable's full quoted path.
func SetAutoStart(valueName string, enabled bool) error {
	if strings.TrimSpace(valueName) == "" {
		valueName = DefaultAutoStartValueName
	}
	exePath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("failed to locate executable path: %w", err)
	}
	absExe, err := filepath.Abs(exePath)
	if err != nil {
		return fmt.Errorf("failed to resolve executable path: %w", err)
	}
	return setAutoStartAtKey(registry.CURRENT_USER, AutoStartRunKeyPath, valueName, absExe, enabled)
}

func isAutoStartEnabledAtKey(root registry.Key, subKey, valueName string) (bool, error) {
	k, err := registry.OpenKey(root, subKey, registry.QUERY_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("failed to open registry key %q: %w", subKey, err)
	}
	defer k.Close()

	val, _, err := k.GetStringValue(valueName)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return false, nil
		}
		return false, fmt.Errorf("failed to read registry value %q: %w", valueName, err)
	}
	return strings.TrimSpace(val) != "", nil
}

func setAutoStartAtKey(root registry.Key, subKey, valueName, exePath string, enabled bool) error {
	if enabled {
		k, _, err := registry.CreateKey(root, subKey, registry.SET_VALUE)
		if err != nil {
			return fmt.Errorf("failed to open registry key %q for writing: %w", subKey, err)
		}
		defer k.Close()

		cleanedExe := strings.Trim(strings.TrimSpace(exePath), `"`)
		quoted := `"` + cleanedExe + `"`
		if err := k.SetStringValue(valueName, quoted); err != nil {
			return fmt.Errorf("failed to write registry value %q: %w", valueName, err)
		}
		return nil
	}

	k, err := registry.OpenKey(root, subKey, registry.SET_VALUE)
	if err != nil {
		if errors.Is(err, registry.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("failed to open registry key %q for deletion: %w", subKey, err)
	}
	defer k.Close()

	if err := k.DeleteValue(valueName); err != nil && !errors.Is(err, registry.ErrNotExist) {
		return fmt.Errorf("failed to delete registry value %q: %w", valueName, err)
	}
	return nil
}

func utf16DoubleNull(s string) []uint16 {
	runes := []rune(s)
	out := make([]uint16, 0, len(runes)+2)
	for _, r := range runes {
		out = append(out, uint16(r))
	}
	out = append(out, 0, 0)
	return out
}
