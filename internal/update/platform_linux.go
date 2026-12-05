package update

import (
	"context"
	"strings"
)

func currentPlatform() platform { return linux{} }

// linux leaves updates to the package manager.
type linux struct{}

func (linux) asset() string { return "" }

func (linux) installable(exe string) (bool, string) {
	if strings.HasPrefix(exe, "/usr/") {
		return false, "Updates come with the rest of the system, from your package manager."
	}
	return false, "Download the new version from the releases page."
}

func (linux) prepare(context.Context, string, string, string) (string, error) {
	return "", errNotInstallable
}

func (linux) apply(string, string) error { return errNotInstallable }
