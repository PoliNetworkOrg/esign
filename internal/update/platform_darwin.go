package update

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/PoliNetworkOrg/esign/internal/autostart"
	"github.com/PoliNetworkOrg/esign/internal/install"
	"github.com/PoliNetworkOrg/esign/internal/launch"
)

func currentPlatform() platform { return darwin{} }

// darwin replaces the app bundle with the one in the release's .zip.
type darwin struct{}

func (darwin) asset() string { return "PoliNetwork-eSign-macos.zip" }

// teamOf returns the Developer ID team that signed path, "" for an ad-hoc or unsigned one.
func teamOf(path string) string {
	out, _ := exec.Command("/usr/bin/codesign", "-dv", "--verbose=2", path).CombinedOutput()
	for _, line := range strings.Split(string(out), "\n") {
		if team, ok := strings.CutPrefix(line, "TeamIdentifier="); ok && team != "not set" {
			return strings.TrimSpace(team)
		}
	}
	return ""
}

func (darwin) installable(exe string) (bool, string) {
	app, ok := install.BundleOf(exe)
	if !ok {
		return false, "PoliNetwork eSign is not running from its app: download the new version by hand."
	}
	if teamOf(app) == "" {
		return false, "This copy is not signed by PoliNetwork: download the new version by hand."
	}
	if !writable(filepath.Dir(app)) {
		return false, fmt.Sprintf("PoliNetwork eSign cannot write to %s: download the new version and drag it there.", filepath.Dir(app))
	}
	return true, ""
}

// writable reports whether files can be created in dir.
func writable(dir string) bool {
	f, err := os.CreateTemp(dir, ".polinetwork-esign-*")
	if err != nil {
		return false
	}
	name := f.Name()
	f.Close()
	os.Remove(name)
	return true
}

// prepare unpacks the app next to the running one (the same volume, so that it can be renamed into place) and
// checks that the running app's team signed it.
func (darwin) prepare(ctx context.Context, exe, file, _ string) (string, error) {
	app, ok := install.BundleOf(exe)
	if !ok {
		return "", errNotInstallable
	}
	team := teamOf(app)
	if team == "" {
		return "", errNotInstallable
	}
	staging, err := os.MkdirTemp(filepath.Dir(app), ".PoliNetwork eSign update ")
	if err != nil {
		return "", err
	}
	if out, err := exec.CommandContext(ctx, "/usr/bin/ditto", "-x", "-k", file, staging).CombinedOutput(); err != nil {
		os.RemoveAll(staging)
		return "", fmt.Errorf("unpack: %v: %s", err, bytes.TrimSpace(out))
	}
	next := filepath.Join(staging, install.AppName)
	requirement := fmt.Sprintf(`=identifier "%s" and anchor apple generic and certificate leaf[subject.OU] = "%s"`, install.BundleID, team)
	if out, err := exec.CommandContext(ctx, "/usr/bin/codesign", "--verify", "--strict", "--deep", "-R", requirement, next).CombinedOutput(); err != nil {
		os.RemoveAll(staging)
		return "", fmt.Errorf("the new version is not signed by team %s: %s", team, bytes.TrimSpace(out))
	}
	return next, nil
}

// apply swaps the bundles and restarts the service from the new one.
func (darwin) apply(exe, next string) error {
	app, ok := install.BundleOf(exe)
	if !ok {
		return errNotInstallable
	}
	staging := filepath.Dir(next)
	old := filepath.Join(staging, "previous.app")
	if err := os.Rename(app, old); err != nil {
		return err
	}
	if err := os.Rename(next, app); err != nil {
		_ = os.Rename(old, app)
		return err
	}
	_ = os.RemoveAll(staging)
	_ = exec.Command("/System/Library/Frameworks/CoreServices.framework/Frameworks/LaunchServices.framework/Support/lsregister", "-f", app).Run()
	return restart(exe)
}

// restart runs the service again from exe's path, now the new version. Started at login, launchd restarts it;
// otherwise a detached shell starts it once this process has freed the port.
func restart(exe string) error {
	leave := 500 * time.Millisecond
	if registered, ok := autostart.Installed(); ok && registered == exe {
		// launchd stops this process and starts the new one.
		if err := launch.SpawnDetached("/bin/launchctl", "kickstart", "-k", "gui/"+strconv.Itoa(os.Getuid())+"/"+autostart.Label); err != nil {
			return err
		}
		leave = 10 * time.Second
	} else if err := launch.SpawnDetached("/bin/sh", "-c", `sleep 2; exec "$0" serve`, exe); err != nil {
		return err
	}
	// Leave in any case, so that the new version can take the port.
	go func() {
		time.Sleep(leave)
		os.Exit(0)
	}()
	return nil
}
