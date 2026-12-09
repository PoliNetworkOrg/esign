package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"sync"

	"github.com/PoliNetworkOrg/esign/internal/config"
	"github.com/PoliNetworkOrg/esign/internal/server"
	"github.com/PoliNetworkOrg/esign/internal/update"
)

// service is the running `esign serve`: its configuration, providers, server and updater, and the settings the app
// changes while it runs.
type service struct {
	path    string
	dir     string
	useSoft bool
	// fixed is set when command-line flags choose the module, which the strategy then does not change.
	fixed bool

	// saving serialises saveSettings, which can wait for a signature; mu guards the fields below for short reads.
	saving  sync.Mutex
	mu      sync.Mutex
	cfg     config.Config
	specs   []providerSpec
	srv     *server.Server
	updater *update.Updater
}

func (s *service) config() config.Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cfg
}

func (s *service) close() {
	s.mu.Lock()
	specs := s.specs
	s.specs = nil
	s.mu.Unlock()
	closeProviders(specs)
}

func (s *service) hooks() server.AppHooks {
	return server.AppHooks{
		Settings: func() server.AppSettings {
			cfg := s.config()
			return server.AppSettings{
				Strategy:      cfg.Strategy,
				StrategyFixed: s.fixed || cfg.ProvidersSet,
				AutoUpdate:    cfg.AutoUpdates(),
			}
		},
		SaveSettings: s.saveSettings,
		Middleware:   s.middleware,
		Update:       func() update.State { return s.updater.State() },
		CheckUpdate:  func() { s.updater.Check() },
		InstallUpdate: func() {
			s.updater.Install()
		},
	}
}

func (s *service) middleware() (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, spec := range s.specs {
		if spec.Name == "cie-mw" {
			return spec.Module, spec.Rosetta
		}
	}
	return firstExisting(cieModules()), false
}

// saveSettings writes the settings and applies them: a new strategy replaces the providers once no signature runs.
// When the providers cannot be replaced, the file is put back as it was, so that the failed strategy does not apply
// at the next start either.
func (s *service) saveSettings(ctx context.Context, set config.Settings) error {
	s.saving.Lock()
	defer s.saving.Unlock()
	cur := s.config()
	if set.Strategy != nil && *set.Strategy == cur.Strategy {
		// Unchanged: saving it would drop providers that the file lists.
		set.Strategy = nil
	}
	if set.Strategy != nil && (s.fixed || cur.ProvidersSet) {
		return errors.New("the configuration file or the command line chooses the providers")
	}
	prev, prevErr := os.ReadFile(s.path)
	if prevErr != nil && !errors.Is(prevErr, fs.ErrNotExist) {
		return prevErr
	}
	restore := func(cause error) error {
		var err error
		if prevErr != nil {
			err = os.Remove(s.path)
		} else {
			err = os.WriteFile(s.path, prev, 0o600)
		}
		if err != nil {
			return fmt.Errorf("%w (and restoring %s failed: %v)", cause, s.path, err)
		}
		return cause
	}
	if err := config.Save(s.path, set); err != nil {
		return err
	}
	cfg, err := config.Load(s.path)
	if err != nil {
		return restore(err)
	}
	// Keep what the command line set over the file.
	cfg.Port, cfg.AllowedOrigins = cur.Port, cur.AllowedOrigins
	cfg.PKCS11Module, cfg.OpenCIEModule = cur.PKCS11Module, cur.OpenCIEModule
	if cfg.Strategy == cur.Strategy {
		cfg.Providers = cur.Providers
		s.mu.Lock()
		s.cfg = cfg
		s.mu.Unlock()
		return nil
	}
	specs, err := buildProviders(cfg, s.dir, s.useSoft)
	if err != nil {
		return restore(err)
	}
	if _, err := s.srv.SetProviders(ctx, providersOf(specs)); err != nil {
		closeProviders(specs)
		return restore(err)
	}
	s.mu.Lock()
	old := s.specs
	s.cfg, s.specs = cfg, specs
	s.mu.Unlock()
	go closeProviders(old)
	return nil
}
