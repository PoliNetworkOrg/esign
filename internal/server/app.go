package server

import (
	"context"
	"encoding/json"
	"net/http"
	"time"

	"github.com/PoliNetworkOrg/esign/internal/config"
	"github.com/PoliNetworkOrg/esign/internal/token"
	"github.com/PoliNetworkOrg/esign/internal/update"
)

// AppHooks connect the PoliNetwork eSign app, the window that shows the reader, the signing method and updates, to
// the settings and the updater. Its requests go through the same checks as the pages' (Server.api): a web page
// cannot make them.
type AppHooks struct {
	// Settings returns the current settings.
	Settings func() AppSettings
	// SaveSettings saves new settings and applies them.
	SaveSettings func(ctx context.Context, s config.Settings) error
	// Update returns the updater's state.
	Update func() update.State
	// Middleware is the official CIE middleware module found on this computer, "" when none: the app shows it without
	// loading it, which is costly (a helper process, under Rosetta on Apple Silicon) and may make macOS ask the user.
	// rosetta is set when the module needs Rosetta on this Mac: it is then loaded only when the user prefers it.
	Middleware func() (module string, rosetta bool)
	// CheckUpdate looks for a new release now; InstallUpdate installs the one found. Both return at once.
	CheckUpdate   func()
	InstallUpdate func()
}

// AppSettings are the settings the app shows.
type AppSettings struct {
	Strategy string `json:"strategy"`
	// StrategyFixed is set when the configuration file names the providers, which the strategy then does not change.
	StrategyFixed bool `json:"strategyFixed"`
	AutoUpdate    bool `json:"autoUpdate"`
}

type appResponse struct {
	statusResponse
	// Signing is the provider a signature started now would try first, "" when none.
	Signing  string        `json:"signing"`
	Settings *AppSettings  `json:"settings,omitempty"`
	Update   *update.State `json:"update,omitempty"`
	// Middleware is AppHooks.Middleware's module; MiddlewareRosetta whether it needs Rosetta.
	Middleware        string `json:"middleware"`
	MiddlewareRosetta bool   `json:"middlewareRosetta"`
}

// app answers the window's poll: the providers as /api/status reports them, plus the settings, the updater's state
// and the middleware found.
func (s *Server) app(w http.ResponseWriter, r *http.Request) {
	res := appResponse{}
	if s.opts.App.Middleware != nil {
		res.Middleware, res.MiddlewareRosetta = s.opts.App.Middleware()
	}
	if s.opts.App.Settings != nil {
		st := s.opts.App.Settings()
		res.Settings = &st
	}
	if s.opts.App.Update != nil {
		u := s.opts.App.Update()
		res.Update = &u
	}
	// Like /api/status: the card is not queued behind a running signature.
	if !s.card.TryLock() {
		writeJSON(w, http.StatusOK, map[string]any{"busy": true, "version": s.opts.Version, "settings": res.Settings, "update": res.Update, "middleware": res.Middleware, "middlewareRosetta": res.MiddlewareRosetta})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	res.statusResponse = s.statuses(ctx)
	cancel()
	s.card.Unlock()
	res.Signing = signingProvider(res.Providers)
	writeJSON(w, http.StatusOK, res)
}

// signingProvider is the provider Server.open tries first.
func signingProvider(statuses []token.Status) string {
	for _, st := range statuses {
		if usable(st) {
			return st.Provider
		}
	}
	return ""
}

func (s *Server) saveSettings(w http.ResponseWriter, r *http.Request) {
	if s.opts.App.SaveSettings == nil {
		writeError(w, http.StatusNotFound, "not_supported", "Settings cannot be changed here.")
		return
	}
	var req config.Settings
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	if err := s.opts.App.SaveSettings(ctx, req); err != nil {
		s.opts.Logger.Warn("save settings", "error", err)
		writeError(w, http.StatusConflict, "settings_failed", "The settings could not be saved: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "saved"})
}

func (s *Server) updateAction(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<10)).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "Malformed request")
		return
	}
	var run func()
	switch req.Action {
	case "check":
		run = s.opts.App.CheckUpdate
	case "install":
		run = s.opts.App.InstallUpdate
	default:
		writeError(w, http.StatusBadRequest, "bad_request", "action must be check or install")
		return
	}
	if run == nil {
		writeError(w, http.StatusNotFound, "not_supported", "Updates are not managed here.")
		return
	}
	run()
	writeJSON(w, http.StatusAccepted, map[string]string{"status": "started"})
}
