package win32

import (
	"path/filepath"
	"runtime"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows/registry"
)

func TestWin32StructLayoutsOnAMD64(t *testing.T) {
	if runtime.GOOS != "windows" || runtime.GOARCH != "amd64" {
		t.Skip("windows/amd64 struct layout test")
	}

	if got := unsafe.Sizeof(openFileNameW{}); got != 152 {
		t.Fatalf("expected OPENFILENAMEW size 152 on amd64, got %d", got)
	}
	if got := unsafe.Sizeof(browseInfoW{}); got != 64 {
		t.Fatalf("expected BROWSEINFOW size 64 on amd64, got %d", got)
	}
}

func TestOpenURLRejectsUnsafeSchemes(t *testing.T) {
	for _, bad := range []string{"", "javascript:alert(1)", "cmd://calc", "http://example.com", "file:///C:/Windows/win.ini"} {
		if err := OpenURL(bad); err == nil {
			t.Fatalf("expected OpenURL to reject %q", bad)
		}
	}
}

func TestAutoStartRegistryHelpers(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("Windows registry test")
	}

	testSubKey := `Software\MR FileGuard Test\` + filepath.Base(t.TempDir())
	t.Cleanup(func() {
		_ = registry.DeleteKey(registry.CURRENT_USER, testSubKey)
		_ = registry.DeleteKey(registry.CURRENT_USER, `Software\MR FileGuard Test`)
	})

	enabled, err := isAutoStartEnabledAtKey(registry.CURRENT_USER, testSubKey, DefaultAutoStartValueName)
	if err != nil {
		t.Fatalf("initial check failed: %v", err)
	}
	if enabled {
		t.Fatal("expected initial auto-start to be false")
	}

	exePath := `C:\Tools\MR FileGuard\MR FileGuard.exe`
	if err := setAutoStartAtKey(registry.CURRENT_USER, testSubKey, DefaultAutoStartValueName, exePath, true); err != nil {
		t.Fatalf("enable auto-start failed: %v", err)
	}

	k, err := registry.OpenKey(registry.CURRENT_USER, testSubKey, registry.QUERY_VALUE)
	if err != nil {
		t.Fatalf("failed to inspect written registry key: %v", err)
	}
	rawVal, _, valErr := k.GetStringValue(DefaultAutoStartValueName)
	_ = k.Close()
	wantQuoted := `"` + exePath + `"`
	if valErr != nil || rawVal != wantQuoted {
		t.Fatalf("expected quoted autostart value %q, got %q (err=%v)", wantQuoted, rawVal, valErr)
	}

	enabled, err = isAutoStartEnabledAtKey(registry.CURRENT_USER, testSubKey, DefaultAutoStartValueName)
	if err != nil || !enabled {
		t.Fatalf("expected enabled=true after set, got enabled=%v err=%v", enabled, err)
	}

	if err := setAutoStartAtKey(registry.CURRENT_USER, testSubKey, DefaultAutoStartValueName, exePath, false); err != nil {
		t.Fatalf("disable auto-start failed: %v", err)
	}

	enabled, err = isAutoStartEnabledAtKey(registry.CURRENT_USER, testSubKey, DefaultAutoStartValueName)
	if err != nil || enabled {
		t.Fatalf("expected enabled=false after delete, got enabled=%v err=%v", enabled, err)
	}
}
