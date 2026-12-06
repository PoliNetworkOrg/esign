// Package config reads PoliNetwork eSign's settings from its JSON file and the platform defaults, and saves the
// ones the app changes.
package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// DefaultPort is the loopback port the dashboard looks for.
const DefaultPort = 47321

// DefaultOrigins are the dashboards allowed by default.
var DefaultOrigins = []string{"https://admin.polinetwork.org"}

// DevOrigins are added with --dev: dashboards run locally on any port.
var DevOrigins = []string{"http://localhost:*", "http://127.0.0.1:*"}

// Config is the agent configuration file, `config.json` in Dir().
type Config struct {
	Port int `json:"port,omitempty"`
	// AllowedOrigins replaces DefaultOrigins when set.
	AllowedOrigins []string `json:"allowedOrigins,omitempty"`
	// PKCS11Module overrides the discovered official CIE middleware module.
	PKCS11Module string `json:"pkcs11Module,omitempty"`
	// OpenCIEModule overrides the discovered OpenCIE module.
	OpenCIEModule string `json:"openCieModule,omitempty"`
	// Strategy picks the signing method: StrategyBuiltin (default) or StrategyMiddleware. It sets Providers when the
	// file names none.
	Strategy string `json:"strategy,omitempty"`
	// Providers in order of preference: "cie-mw" (official middleware), "opencie", "cie" (built-in PC/SC), "soft".
	// Set in the file, it overrides Strategy (ProvidersSet).
	Providers []string `json:"providers,omitempty"`
	// ProvidersSet is true when the file names the providers.
	ProvidersSet bool `json:"-"`
	// AutoUpdate installs new releases by itself; true when unset.
	AutoUpdate *bool `json:"autoUpdate,omitempty"`
	// Worker says when PKCS#11 modules run in a child process: WorkerAuto (default), WorkerAlways or WorkerNever.
	Worker string `json:"worker,omitempty"`
}

// Signing strategies. Builtin talks to the card itself over PC/SC: nothing else to install, no pairing and no
// macOS permission, and CIE ID keeps working beside it; the CIE middleware is the fallback for cards it cannot read.
// Middleware prefers the official CIE middleware, which needs CIE ID and the card paired in it.
const (
	StrategyBuiltin    = "builtin"
	StrategyMiddleware = "middleware"
)

// ProviderOrder is the providers a strategy tries, in order.
func ProviderOrder(strategy string) []string {
	if strategy == StrategyMiddleware {
		return []string{"cie-mw", "opencie", "cie"}
	}
	return []string{"cie", "cie-mw", "opencie"}
}

// AutoUpdates reports whether new releases are installed by themselves.
func (c Config) AutoUpdates() bool { return c.AutoUpdate == nil || *c.AutoUpdate }

// Worker modes. Auto uses a child process when the module needs one: another CPU architecture (the official macOS
// middleware is x86_64 only), or a different environment (the macOS App Store middleware); Always also isolates
// modules that could be loaded in-process, so a crashing middleware cannot take the agent down.
const (
	WorkerAuto   = "auto"
	WorkerAlways = "always"
	WorkerNever  = "never"
)

// Dir is the agent's per-user configuration directory. Until v0.1.x it was "PoliNetwork Sign Agent": the first call
// after an update moves that directory, with the configuration and pairing caches, here.
func Dir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	dir := filepath.Join(base, "PoliNetwork eSign")
	if _, err := os.Stat(dir); errors.Is(err, os.ErrNotExist) {
		_ = os.Rename(filepath.Join(base, "PoliNetwork Sign Agent"), dir)
	}
	return dir, nil
}

// Load reads the configuration file, if any, and applies defaults.
func Load(path string) (Config, error) {
	var c Config
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return c, err
	default:
		if err := json.Unmarshal(data, &c); err != nil {
			return c, fmt.Errorf("%s: %w", path, err)
		}
	}
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if len(c.AllowedOrigins) == 0 {
		c.AllowedOrigins = append([]string{}, DefaultOrigins...)
	}
	switch c.Worker {
	case "":
		c.Worker = WorkerAuto
	case WorkerAuto, WorkerAlways, WorkerNever:
	default:
		return c, fmt.Errorf("%s: worker must be %q, %q or %q", path, WorkerAuto, WorkerAlways, WorkerNever)
	}
	switch c.Strategy {
	case "":
		c.Strategy = StrategyBuiltin
	case StrategyBuiltin, StrategyMiddleware:
	default:
		return c, fmt.Errorf("%s: strategy must be %q or %q", path, StrategyBuiltin, StrategyMiddleware)
	}
	c.ProvidersSet = len(c.Providers) > 0
	if !c.ProvidersSet {
		c.Providers = ProviderOrder(c.Strategy)
	}
	return c, nil
}

// Settings are what the app changes. Nil fields stay as they are.
type Settings struct {
	Strategy   *string `json:"strategy,omitempty"`
	AutoUpdate *bool   `json:"autoUpdate,omitempty"`
}

// Save writes settings into the configuration file at path, keeping its other keys. A new strategy drops the file's
// providers, which would override it.
func Save(path string, s Settings) error {
	raw := map[string]json.RawMessage{}
	data, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return err
	default:
		if err := json.Unmarshal(data, &raw); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
	}
	if s.Strategy != nil {
		if *s.Strategy != StrategyBuiltin && *s.Strategy != StrategyMiddleware {
			return fmt.Errorf("unknown strategy %q", *s.Strategy)
		}
		raw["strategy"], _ = json.Marshal(*s.Strategy)
		delete(raw, "providers")
	}
	if s.AutoUpdate != nil {
		raw["autoUpdate"], _ = json.Marshal(*s.AutoUpdate)
	}
	out, err := json.MarshalIndent(raw, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(out, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
