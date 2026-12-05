package main

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/PoliNetworkOrg/esign/internal/install"
)

// AppKit, which reads the launch's Apple Event, must run on the main thread.
func init() { runtime.LockOSThread() }

// openedAsApp reports whether Launch Services started the app bundle: from Finder, the Dock or a link.
func openedAsApp() bool {
	_, ok := install.BundleOf(executable())
	return ok
}

// attachConsole reports whether output reaches the user: the LaunchAgent and terminals capture stderr.
func attachConsole() bool { return true }

func serviceLog(string) io.Writer { return os.Stderr }

func osVersion() string {
	out, err := exec.Command("/usr/bin/sw_vers", "-productVersion").Output()
	if err != nil {
		return "macOS"
	}
	return "macOS " + strings.TrimSpace(string(out))
}

func plistString(path, key string) string {
	out, err := exec.Command("/usr/bin/plutil", "-extract", key, "raw", "-o", "-", path).Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// privacySettings opens Full Disk Access in System Settings, which also grants reading CIE ID's pairing cache: macOS
// lets no program ask for it. The list shows only the apps someone added, so the app is also shown in the Finder,
// from where the user drags it into the list.
func privacySettings() error {
	if app, ok := install.BundleOf(executable()); ok {
		_ = exec.Command("/usr/bin/open", "-R", app).Run()
	}
	return exec.Command("/usr/bin/open", "x-apple.systempreferences:com.apple.preference.security?Privacy_AllFiles").Run()
}

// systemNotes reports the CIE ID app and the cards paired in it. Pairing the card in CIE ID is the setup check on
// macOS: a card that pairs there signs here too.
func systemNotes() []string {
	var notes []string
	app := "/Applications/CIE ID.app"
	if _, err := os.Stat(app); err == nil {
		info := filepath.Join(app, "Contents", "Info.plist")
		notes = append(notes, fmt.Sprintf("CIE ID: %s %s (%s)", app, plistString(info, "CFBundleShortVersionString"), plistString(info, "CFBundleIdentifier")))
	} else {
		notes = append(notes, "CIE ID: not installed (Mac App Store, where it is called \"Software CIE\")")
	}
	home, _ := os.UserHomeDir()
	cache := filepath.Join(home, "Library", "Group Containers", "group.it.ipzs.SoftwareCIE", "Library", "Caches", "CIEPKI")
	entries, err := os.ReadDir(cache)
	switch {
	case err == nil:
		n := 0
		for _, e := range entries {
			if strings.HasSuffix(e.Name(), ".cache") {
				n++
			}
		}
		note := fmt.Sprintf("paired cards: %d in %s", n, cache)
		if n == 0 {
			note += "; pair the card in CIE ID"
		}
		notes = append(notes, note)
	case os.IsPermission(err):
		notes = append(notes, "paired cards: unknown, macOS did not let this program read "+cache)
	default:
		notes = append(notes, "paired cards: none ("+cache+" is absent); pair the card in CIE ID")
	}
	return notes
}
