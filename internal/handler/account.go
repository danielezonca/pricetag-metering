package handler

import (
	"html"
	"io/fs"
	"net/http"
	"strings"

	"github.com/redhat-et/pricetag-metering/internal/config"
	"github.com/redhat-et/pricetag-metering/internal/dashboard"
)

// AccountHandler renders the personal Usage + API Keys shell. The gateway host
// is injected at serve time, exactly like /welcome, so no cluster-specific URL
// enters the repository.
type AccountHandler struct {
	cfg config.Config
	// dashboardGate decides whether the usage views are visible; the account
	// and key surface stays available to region-blocked users.
	dashboardGate *DashboardCountryGate
}

func NewAccountHandler(cfg config.Config) *AccountHandler {
	return &AccountHandler{cfg: cfg}
}

// SetDashboardGate wires the usage-visibility policy into the account page.
func (h *AccountHandler) SetDashboardGate(g *DashboardCountryGate) {
	h.dashboardGate = g
}

func (h *AccountHandler) ServeAccount(w http.ResponseWriter, r *http.Request) {
	data, err := fs.ReadFile(dashboard.FS, "account.html")
	if err != nil {
		http.Error(w, "page not found", http.StatusInternalServerError)
		return
	}
	data, err = dashboard.ForMode(data, h.cfg.StandaloneManagement())
	if err != nil {
		http.Error(w, "page not available", http.StatusInternalServerError)
		return
	}
	gateway := h.cfg.Welcome.GatewayURL
	if gateway == "" {
		gateway = welcomeGatewayFallback
	}
	// Main may intentionally disable account key management while the
	// identity flow is being updated. Only load and inject the controls when
	// the template still opts in with its marker; otherwise serve its
	// Coming soon state as-is.
	if h.cfg.StandaloneManagement() && strings.Contains(string(data), "/* ACCOUNT_KEY_CONTROLS */") {
		controls, err := fs.ReadFile(dashboard.FS, "management-key-controls.js")
		if err != nil {
			http.Error(w, "key controls unavailable", 500)
			return
		}
		tables, err := fs.ReadFile(dashboard.FS, "management-table-controls.js")
		if err != nil {
			http.Error(w, "table controls unavailable", 500)
			return
		}
		data = []byte(strings.Replace(string(data), "/* ACCOUNT_KEY_CONTROLS */", string(controls)+"\n"+string(tables), 1))
	}
	usageVisible := "true"
	if h.dashboardGate != nil && !h.dashboardGate.Visible(r.Context(), r) {
		usageVisible = "false"
	}
	keysAllowed := "true"
	if !h.cfg.StandaloneManagement() && len(NormalizeGroups(sessionGroups(r, h.cfg))) == 0 {
		keysAllowed = "false"
	}
	page := strings.NewReplacer(
		"{{GATEWAY_URL}}", html.EscapeString(gateway),
		"{{USAGE_VISIBLE}}", usageVisible,
		"{{KEYS_ALLOWED}}", keysAllowed,
	).Replace(string(data))
	if h.cfg.StandaloneManagement() {
		page = string(dashboard.WithSessionDialog([]byte(page)))
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write([]byte(page))
}
