package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestLoadDefaults(t *testing.T) {
	c, err := Load(filepath.Join(t.TempDir(), "missing.json"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Strategy != StrategyBuiltin || c.ProvidersSet || !reflect.DeepEqual(c.Providers, ProviderOrder(StrategyBuiltin)) {
		t.Fatalf("defaults %+v", c)
	}
	if c.Providers[0] != "cie" {
		t.Fatalf("the built-in provider must come first: %v", c.Providers)
	}
	if !c.AutoUpdates() {
		t.Fatal("updates must be automatic by default")
	}
}

func TestLoadStrategy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "config.json")
	write := func(s string) {
		if err := os.WriteFile(path, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(`{"strategy":"middleware","autoUpdate":false}`)
	c, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if c.Providers[0] != "cie-mw" || c.ProvidersSet || c.AutoUpdates() {
		t.Fatalf("%+v", c)
	}
	write(`{"strategy":"middleware","providers":["soft"]}`)
	if c, _ = Load(path); !c.ProvidersSet || !reflect.DeepEqual(c.Providers, []string{"soft"}) {
		t.Fatalf("explicit providers: %+v", c)
	}
	write(`{"strategy":"other"}`)
	if _, err := Load(path); err == nil {
		t.Fatal("an unknown strategy loaded")
	}
}

func TestSave(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "config.json")
	if err := Save(path, Settings{AutoUpdate: new(bool)}); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(`{"port":47400,"providers":["cie-mw"],"autoUpdate":false}`), 0o600); err != nil {
		t.Fatal(err)
	}
	mw := StrategyMiddleware
	if err := Save(path, Settings{Strategy: &mw}); err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	data, _ := os.ReadFile(path)
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	if raw["port"] != float64(47400) || raw["strategy"] != "middleware" || raw["autoUpdate"] != false {
		t.Fatalf("other keys must stay: %v", raw)
	}
	if _, ok := raw["providers"]; ok {
		t.Fatal("a new strategy must drop the providers that would override it")
	}
	bad := "fastest"
	if err := Save(path, Settings{Strategy: &bad}); err == nil {
		t.Fatal("saved an unknown strategy")
	}
	if fi, err := os.Stat(path); err != nil || (fi.Mode().Perm()&0o077 != 0 && os.PathSeparator == '/') {
		t.Fatalf("mode %v, %v", fi.Mode(), err)
	}
}
