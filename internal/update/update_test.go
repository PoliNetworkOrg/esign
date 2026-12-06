package update

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync"
	"testing"
	"time"
)

func TestParseVersion(t *testing.T) {
	for tag, ok := range map[string]bool{"v1.2.3": true, "v0.10.0": true, "1.2.3": false, "v1.2": false, "v1.2.3-rc.1": false, "dev": false} {
		if _, got := parseVersion(tag); got != ok {
			t.Errorf("parseVersion(%q) = %v, want %v", tag, got, ok)
		}
	}
	a, _ := parseVersion("v0.10.0")
	b, _ := parseVersion("v0.9.12")
	if !a.newer(b) || b.newer(a) || a.newer(a) {
		t.Error("v0.10.0 must be newer than v0.9.12, and neither newer than itself")
	}
}

func TestSumOf(t *testing.T) {
	sum := "ABCDEF0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
	sums := []byte("0000000000000000000000000000000000000000000000000000000000000000  other.zip\n" + sum + " *app.zip\n")
	got, err := sumOf(sums, "app.zip")
	if err != nil || got != "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789" {
		t.Fatalf("sumOf = %q, %v", got, err)
	}
	if _, err := sumOf(sums, "missing.zip"); err == nil {
		t.Fatal("sumOf found a missing file")
	}
}

// fake is a platform that records what it is asked to do.
type fake struct {
	mu         sync.Mutex
	installOK  bool
	prepared   []byte
	applied    string
	prepareErr error
}

func (f *fake) installable(string) (bool, string) {
	if f.installOK {
		return true, ""
	}
	return false, "not here"
}
func (f *fake) asset() string { return "app.zip" }
func (f *fake) prepare(_ context.Context, _, file, _ string) (string, error) {
	if f.prepareErr != nil {
		return "", f.prepareErr
	}
	data, err := os.ReadFile(file)
	f.mu.Lock()
	f.prepared = data
	f.mu.Unlock()
	return "ready", err
}
func (f *fake) apply(_, prepared string) error {
	f.mu.Lock()
	f.applied = prepared
	f.mu.Unlock()
	return nil
}

// releases serves a GitHub API with one release holding payload as app.zip, and its checksum.
func releases(t *testing.T, tag string, payload []byte, sum string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/repos/" + Repository + "/releases/latest":
			if r.Header.Get("User-Agent") == "" {
				http.Error(w, "no user agent", http.StatusForbidden)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"tag_name": tag,
				"assets": []map[string]string{
					{"name": "app.zip", "browser_download_url": srv.URL + "/download/app.zip"},
					{"name": "SHA256SUMS.txt", "browser_download_url": srv.URL + "/download/SHA256SUMS.txt"},
				},
			})
		case "/download/app.zip":
			_, _ = w.Write(payload)
		case "/download/SHA256SUMS.txt":
			fmt.Fprintf(w, "%s  app.zip\n", sum)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func sha(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

func waitFor(t *testing.T, u *Updater, want ...Status) State {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		st := u.State()
		for _, w := range want {
			if st.Status == w && !u.isBusy() {
				return st
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("status %q (%s), want %v", st.Status, st.Error, want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (u *Updater) isBusy() bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.busy
}

func idle(fn func() error) (bool, error) { return true, fn() }

func TestDevelopmentBuildIsDisabled(t *testing.T) {
	u := New(Options{Current: "dev", platform: &fake{installOK: true}})
	if st := u.State(); st.Status != StatusDisabled {
		t.Fatalf("status %q", st.Status)
	}
	u.Check() // does nothing
	if st := u.State(); st.Status != StatusDisabled {
		t.Fatalf("status %q after Check", st.Status)
	}
}

func TestCurrent(t *testing.T) {
	srv := releases(t, "v1.0.0", nil, "")
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: idle, platform: &fake{installOK: true}})
	u.Check()
	if st := waitFor(t, u, StatusCurrent, StatusFailed); st.Status != StatusCurrent || st.CheckedAt == nil {
		t.Fatalf("state %+v", st)
	}
}

func TestInstallsAutomatically(t *testing.T) {
	payload := []byte("new app")
	srv := releases(t, "v1.1.0", payload, sha(payload))
	f := &fake{installOK: true}
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: idle, platform: f})
	u.Check()
	waitFor(t, u, StatusInstalling, StatusFailed)
	f.mu.Lock()
	defer f.mu.Unlock()
	if string(f.prepared) != "new app" || f.applied != "ready" {
		t.Fatalf("prepared %q, applied %q", f.prepared, f.applied)
	}
}

func TestManualInstall(t *testing.T) {
	payload := []byte("new app")
	srv := releases(t, "v1.1.0", payload, sha(payload))
	f := &fake{installOK: true}
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: idle, platform: f, Automatic: func() bool { return false }})
	u.Check()
	if st := waitFor(t, u, StatusAvailable, StatusFailed); st.Latest != "v1.1.0" || st.Automatic {
		t.Fatalf("state %+v", st)
	}
	if f.applied != "" {
		t.Fatal("installed without being asked")
	}
	u.Install()
	waitFor(t, u, StatusInstalling, StatusFailed)
	if f.applied != "ready" {
		t.Fatal("not installed")
	}
}

func TestChecksumMismatch(t *testing.T) {
	srv := releases(t, "v1.1.0", []byte("tampered"), sha([]byte("original")))
	f := &fake{installOK: true}
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: idle, platform: f})
	u.Check()
	if st := waitFor(t, u, StatusFailed, StatusInstalling); st.Status != StatusFailed || f.prepared != nil {
		t.Fatalf("state %+v, prepared %q", st, f.prepared)
	}
}

func TestPrepareFailure(t *testing.T) {
	payload := []byte("new app")
	srv := releases(t, "v1.1.0", payload, sha(payload))
	f := &fake{installOK: true, prepareErr: errors.New("bad signature")}
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: idle, platform: f})
	u.Check()
	if st := waitFor(t, u, StatusFailed, StatusInstalling); st.Status != StatusFailed || f.applied != "" {
		t.Fatalf("state %+v, applied %q", st, f.applied)
	}
}

func TestNotInstallableOnlyReports(t *testing.T) {
	payload := []byte("new app")
	srv := releases(t, "v1.1.0", payload, sha(payload))
	f := &fake{}
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: idle, platform: f})
	if st := u.State(); st.Installable || st.Reason != "not here" {
		t.Fatalf("state %+v", st)
	}
	u.Install()
	if st := waitFor(t, u, StatusAvailable, StatusFailed); st.Status != StatusAvailable || f.prepared != nil {
		t.Fatalf("state %+v", st)
	}
}

func TestWaitsForSignature(t *testing.T) {
	payload := []byte("new app")
	srv := releases(t, "v1.1.0", payload, sha(payload))
	f := &fake{installOK: true}
	var mu sync.Mutex
	signing := true
	runIdle := func(fn func() error) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		if signing {
			return false, nil
		}
		return true, fn()
	}
	u := New(Options{Current: "v1.0.0", API: srv.URL, RunIdle: runIdle, platform: f})
	u.Check()
	deadline := time.Now().Add(5 * time.Second)
	for u.State().Status != StatusWaiting {
		if time.Now().After(deadline) {
			t.Fatalf("status %q", u.State().Status)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if f.applied != "" {
		t.Fatal("installed during a signature")
	}
	mu.Lock()
	signing = false
	mu.Unlock()
	// The updater tries again every 5 seconds.
	deadline = time.Now().Add(10 * time.Second)
	for {
		f.mu.Lock()
		done := f.applied == "ready"
		f.mu.Unlock()
		if done {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("not installed after the signature")
		}
		time.Sleep(50 * time.Millisecond)
	}
}
