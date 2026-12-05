package update

import (
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/PoliNetworkOrg/esign/internal/install"
	"github.com/PoliNetworkOrg/esign/internal/launch"
)

func currentPlatform() platform { return win{} }

// win runs the release's installer silently.
type win struct{}

func (win) asset() string { return "PoliNetwork-eSign-Setup.exe" }

func (win) installable(exe string) (bool, string) {
	if _, err := os.Stat(filepath.Join(filepath.Dir(exe), install.UninstallerName)); err != nil {
		return false, "This copy was not installed with the installer: download PoliNetwork-eSign-Setup.exe once, and it will update itself from then on."
	}
	return true, ""
}

// prepare moves the installer out of the download directory, which is removed before the installer runs, and checks
// its signature when the running executable is signed.
func (win) prepare(_ context.Context, exe, file, _ string) (string, error) {
	if signed(exe) && !signed(file) {
		return "", fmt.Errorf("the installer is not signed, unlike the running version")
	}
	dst := filepath.Join(os.TempDir(), "PoliNetwork-eSign-Setup-update.exe")
	if err := copyTo(file, dst); err != nil {
		return "", err
	}
	return dst, nil
}

func copyTo(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

// apply starts the installer, which stops this process, replaces the files and starts the new version.
func (win) apply(_, installer string) error {
	if err := launch.SpawnDetached(installer, "/S", "/UPDATE"); err != nil {
		return err
	}
	go func() {
		time.Sleep(time.Second)
		os.Exit(0)
	}()
	return nil
}

// signed reports whether path carries a valid Authenticode signature.
func signed(path string) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return false
	}
	file := windows.WinTrustFileInfo{FilePath: p}
	file.Size = uint32(unsafe.Sizeof(file))
	data := windows.WinTrustData{
		UIChoice:                        windows.WTD_UI_NONE,
		RevocationChecks:                windows.WTD_REVOKE_NONE,
		UnionChoice:                     windows.WTD_CHOICE_FILE,
		FileOrCatalogOrBlobOrSgnrOrCert: unsafe.Pointer(&file),
		StateAction:                     windows.WTD_STATEACTION_VERIFY,
	}
	data.Size = uint32(unsafe.Sizeof(data))
	err = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	data.StateAction = windows.WTD_STATEACTION_CLOSE
	_ = windows.WinVerifyTrustEx(windows.InvalidHWND, &windows.WINTRUST_ACTION_GENERIC_VERIFY_V2, &data)
	return err == nil
}
