package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/PoliNetworkOrg/esign/internal/config"
)

// TestSaveSettingsKeepsListedProviders: the app sends the current strategy with other settings; that must not drop
// the providers the configuration file lists.
func TestSaveSettingsKeepsListedProviders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, []byte(`{"providers":["soft"]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	s := &service{path: path, cfg: cfg}
	same, off := cfg.Strategy, false
	if err := s.saveSettings(context.Background(), config.Settings{Strategy: &same, AutoUpdate: &off}); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(path)
	if !strings.Contains(string(data), `"soft"`) || !strings.Contains(string(data), `"autoUpdate": false`) {
		t.Fatalf("config file: %s", data)
	}
	other := config.StrategyMiddleware
	if err := s.saveSettings(context.Background(), config.Settings{Strategy: &other}); err == nil {
		t.Fatal("changed the strategy over listed providers")
	}
}
