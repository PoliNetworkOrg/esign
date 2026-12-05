// Package update keeps PoliNetwork eSign up to date: it looks for a newer release on GitHub, downloads the file for
// this platform, checks it against the release's SHA256SUMS.txt and the platform's signature, and installs it while
// no signature is running.
//
//   - macOS: the release's .zip holds the app; it must be signed by the same Developer ID team as the running app,
//     replaces the app bundle in place and restarts the service.
//   - Windows: the release's installer runs silently (only where the installer installed the app); when the running
//     executable is Authenticode-signed, the installer must be too.
//   - Linux: the package manager updates the app; the updater only reports new releases.
package update

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Repository is where releases are published.
const Repository = "PoliNetworkOrg/esign"

// ReleasesPage is where a release can be downloaded by hand.
const ReleasesPage = "https://github.com/" + Repository + "/releases/latest"

// Status is what the updater is doing.
type Status string

const (
	// StatusDisabled: this build is not a release (a development build).
	StatusDisabled Status = "disabled"
	StatusIdle     Status = "idle"
	StatusChecking Status = "checking"
	StatusCurrent  Status = "current"
	// StatusAvailable: a newer release exists and was not installed yet.
	StatusAvailable   Status = "available"
	StatusDownloading Status = "downloading"
	// StatusWaiting: downloaded and checked, waiting for the running signature to end.
	StatusWaiting    Status = "waiting"
	StatusInstalling Status = "installing"
	StatusFailed     Status = "failed"
)

// State is the updater's state, as the app shows it.
type State struct {
	Current string `json:"current"`
	Status  Status `json:"status"`
	// Latest is the newest release found, when newer than Current.
	Latest string `json:"latest,omitempty"`
	// Error explains StatusFailed.
	Error string `json:"error,omitempty"`
	// CheckedAt is when the last check finished.
	CheckedAt *time.Time `json:"checkedAt,omitempty"`
	// Installable is false when updates cannot be installed here; Reason says why and how to update instead.
	Installable bool   `json:"installable"`
	Reason      string `json:"reason,omitempty"`
	// Automatic installs releases as soon as they are found.
	Automatic bool `json:"automatic"`
	// Page is where to download the release by hand.
	Page string `json:"page"`
}

// Options configures an Updater.
type Options struct {
	// Current is the running version, a release tag such as "v1.2.3"; anything else disables the updater.
	Current string
	// Exe is the running executable.
	Exe string
	// Automatic reports whether releases are installed as soon as they are found.
	Automatic func() bool
	// RunIdle runs fn while no signature can start, or reports false when one is running (Server.RunIdle).
	RunIdle func(fn func() error) (bool, error)
	// Interval between checks; 6 hours when zero.
	Interval time.Duration
	// API is the GitHub API base URL; https://api.github.com when empty (tests replace it).
	API    string
	Client *http.Client
	Logger *slog.Logger
	// platform replaces the running platform's in tests.
	platform platform
}

// platform installs a release on one operating system.
type platform interface {
	// installable reports whether exe can update itself, or why not.
	installable(exe string) (bool, string)
	// asset is the release file to download.
	asset() string
	// prepare checks the downloaded file and readies it for apply, in dir.
	prepare(ctx context.Context, exe, file, dir string) (string, error)
	// apply installs what prepare readied and restarts the service. On success it does not return: it ends the
	// process (exitAfter), still inside RunIdle, so that no signature starts while the service goes away.
	apply(exe, prepared string) error
}

// Updater checks for and installs releases.
type Updater struct {
	opts Options
	plat platform

	mu    sync.Mutex
	state State
	// busy is set while a check or an install runs.
	busy bool
}

// New returns an updater; Run starts its periodic checks.
func New(opts Options) *Updater {
	if opts.Interval <= 0 {
		opts.Interval = 6 * time.Hour
	}
	if opts.API == "" {
		opts.API = "https://api.github.com"
	}
	if opts.Client == nil {
		opts.Client = &http.Client{Timeout: 10 * time.Minute}
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.Automatic == nil {
		opts.Automatic = func() bool { return true }
	}
	plat := opts.platform
	if plat == nil {
		plat = currentPlatform()
	}
	u := &Updater{opts: opts, plat: plat}
	u.state = State{Current: opts.Current, Status: StatusIdle, Page: ReleasesPage}
	if _, ok := parseVersion(opts.Current); !ok {
		u.state.Status = StatusDisabled
		u.state.Reason = "This is a development build: it does not update itself."
		return u
	}
	u.state.Installable, u.state.Reason = plat.installable(opts.Exe)
	return u
}

// State returns the current state.
func (u *Updater) State() State {
	u.mu.Lock()
	defer u.mu.Unlock()
	st := u.state
	st.Automatic = u.opts.Automatic()
	return st
}

func (u *Updater) set(f func(*State)) {
	u.mu.Lock()
	defer u.mu.Unlock()
	f(&u.state)
}

// Run checks a minute after it starts, then every Interval, until ctx ends.
func (u *Updater) Run(ctx context.Context) {
	if u.State().Status == StatusDisabled {
		return
	}
	timer := time.NewTimer(time.Minute)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		u.cycle(ctx, false)
		timer.Reset(u.opts.Interval)
	}
}

// Check looks for a release now, in the background.
func (u *Updater) Check() { u.start(false) }

// Install installs the release found, in the background.
func (u *Updater) Install() { u.start(true) }

func (u *Updater) start(install bool) {
	if u.State().Status == StatusDisabled {
		return
	}
	go u.cycle(context.Background(), install)
}

// cycle checks for a release and installs it when asked or automatic. One cycle runs at a time.
func (u *Updater) cycle(ctx context.Context, install bool) {
	u.mu.Lock()
	if u.busy {
		u.mu.Unlock()
		return
	}
	u.busy = true
	u.mu.Unlock()
	defer func() {
		u.mu.Lock()
		u.busy = false
		u.mu.Unlock()
	}()

	rel, err := u.check(ctx)
	if err != nil {
		u.opts.Logger.Warn("check for updates", "error", err)
		u.set(func(s *State) { s.Status, s.Error = StatusFailed, "Could not check for updates: "+err.Error() })
		return
	}
	if rel == nil || !(install || u.opts.Automatic()) {
		return
	}
	if ok, _ := u.plat.installable(u.opts.Exe); !ok {
		return
	}
	if err := u.install(ctx, rel); err != nil {
		u.opts.Logger.Warn("install update", "version", rel.Tag, "error", err)
		u.set(func(s *State) { s.Status, s.Error = StatusFailed, "The update failed: "+err.Error() })
	}
}

type release struct {
	Tag    string `json:"tag_name"`
	Draft  bool   `json:"draft"`
	Pre    bool   `json:"prerelease"`
	Assets []struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	} `json:"assets"`
}

func (r *release) assetURL(name string) (string, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a.URL, true
		}
	}
	return "", false
}

// check fetches the latest release and returns it when it is newer than the running version.
func (u *Updater) check(ctx context.Context) (*release, error) {
	u.set(func(s *State) { s.Status, s.Error = StatusChecking, "" })
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.opts.API+"/repos/"+Repository+"/releases/latest", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "PoliNetwork-eSign/"+u.opts.Current)
	res, err := u.opts.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GitHub answered %s", res.Status)
	}
	var rel release
	if err := json.NewDecoder(io.LimitReader(res.Body, 1<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	now := time.Now()
	current, _ := parseVersion(u.opts.Current)
	latest, ok := parseVersion(rel.Tag)
	if !ok || rel.Draft || rel.Pre || !latest.newer(current) {
		u.set(func(s *State) { s.Status, s.Latest, s.CheckedAt = StatusCurrent, "", &now })
		return nil, nil
	}
	u.set(func(s *State) { s.Status, s.Latest, s.CheckedAt = StatusAvailable, rel.Tag, &now })
	return &rel, nil
}

// install downloads, checks and applies rel, waiting for a running signature to end.
func (u *Updater) install(ctx context.Context, rel *release) error {
	assetURL, ok := rel.assetURL(u.plat.asset())
	if !ok {
		return fmt.Errorf("release %s has no %s", rel.Tag, u.plat.asset())
	}
	sumsURL, ok := rel.assetURL("SHA256SUMS.txt")
	if !ok {
		return fmt.Errorf("release %s has no SHA256SUMS.txt", rel.Tag)
	}
	u.set(func(s *State) { s.Status = StatusDownloading })
	dir, err := os.MkdirTemp("", "polinetwork-esign-update-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	sums, err := u.fetch(ctx, sumsURL, 1<<20)
	if err != nil {
		return fmt.Errorf("download SHA256SUMS.txt: %w", err)
	}
	want, err := sumOf(sums, u.plat.asset())
	if err != nil {
		return err
	}
	file := filepath.Join(dir, u.plat.asset())
	if err := u.download(ctx, assetURL, file, want); err != nil {
		return err
	}
	prepared, err := u.plat.prepare(ctx, u.opts.Exe, file, dir)
	if err != nil {
		return err
	}
	// prepare put what apply needs elsewhere; apply ends the process, so the deferred removal would not run.
	_ = os.RemoveAll(dir)
	u.set(func(s *State) { s.Status = StatusWaiting })
	for {
		ran, err := u.opts.RunIdle(func() error {
			u.set(func(s *State) { s.Status = StatusInstalling })
			u.opts.Logger.Info("installing update", "from", u.opts.Current, "to", rel.Tag)
			return u.plat.apply(u.opts.Exe, prepared)
		})
		if ran {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(5 * time.Second):
		}
	}
}

func (u *Updater) get(ctx context.Context, url string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "PoliNetwork-eSign/"+u.opts.Current)
	res, err := u.opts.Client.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("%s answered %s", url, res.Status)
	}
	return res, nil
}

func (u *Updater) fetch(ctx context.Context, url string, limit int64) ([]byte, error) {
	res, err := u.get(ctx, url)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	return io.ReadAll(io.LimitReader(res.Body, limit))
}

// download saves url to path and checks its SHA-256.
func (u *Updater) download(ctx context.Context, url, path, want string) error {
	res, err := u.get(ctx, url)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	h := sha256.New()
	_, err = io.Copy(io.MultiWriter(f, h), io.LimitReader(res.Body, 512<<20))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	if got := hex.EncodeToString(h.Sum(nil)); got != want {
		return fmt.Errorf("%s does not match SHA256SUMS.txt", filepath.Base(path))
	}
	return nil
}

// sumOf finds name's SHA-256 in a sha256sum listing.
func sumOf(sums []byte, name string) (string, error) {
	sc := bufio.NewScanner(strings.NewReader(string(sums)))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == name && len(fields[0]) == 64 {
			return strings.ToLower(fields[0]), nil
		}
	}
	return "", fmt.Errorf("SHA256SUMS.txt lists no %s", name)
}

type version struct{ major, minor, patch int }

var tagPattern = regexp.MustCompile(`^v(\d+)\.(\d+)\.(\d+)$`)

// parseVersion reads a release tag, "v1.2.3"; pre-releases and other strings are not releases.
func parseVersion(tag string) (version, bool) {
	m := tagPattern.FindStringSubmatch(tag)
	if m == nil {
		return version{}, false
	}
	var v version
	v.major, _ = strconv.Atoi(m[1])
	v.minor, _ = strconv.Atoi(m[2])
	v.patch, _ = strconv.Atoi(m[3])
	return v, true
}

func (v version) newer(than version) bool {
	if v.major != than.major {
		return v.major > than.major
	}
	if v.minor != than.minor {
		return v.minor > than.minor
	}
	return v.patch > than.patch
}

// exitAfter ends the process after d, the time its replacement needs to take over. It is called inside RunIdle, which
// keeps the card locked until then.
var exitAfter = func(d time.Duration) {
	time.Sleep(d)
	os.Exit(0)
}

// errNotInstallable is returned by apply when the app cannot replace itself.
var errNotInstallable = errors.New("this installation cannot update itself")
