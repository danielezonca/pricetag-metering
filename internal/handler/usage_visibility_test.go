package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/google/uuid"

	"github.com/redhat-et/pricetag-metering/internal/config"
	"github.com/redhat-et/pricetag-metering/internal/storage"
)

func usageVisibilityFixture(t *testing.T) (*storage.Store, *DashboardCountryGate, config.Config, string, string, string) {
	t.Helper()
	store, ctx := openHandlerTestStore(t)
	cfg := config.Config{UserHeader: "X-Auth-Username", GroupsHeader: "X-Auth-Groups"}
	if _, err := store.AddDashboardBlockedCountry(ctx, "test", "NL"); err != nil {
		t.Fatal(err)
	}
	blockedID := uuid.NewString()
	blockedUser := "usage-hidden@example.com"
	if _, err := store.CreatePartnerUser(ctx, "test", blockedID, map[string]any{
		"email": blockedUser, "first_name": "Usage", "last_name": "Hidden", "country": "NL",
	}); err != nil {
		t.Fatal(err)
	}
	visibleID := uuid.NewString()
	visibleUser := "usage-visible@example.com"
	if _, err := store.CreatePartnerUser(ctx, "test", visibleID, map[string]any{
		"email": visibleUser, "first_name": "Usage", "last_name": "Visible", "country": "US",
	}); err != nil {
		t.Fatal(err)
	}
	gate := NewDashboardCountryGate(store, cfg)
	return store, gate, cfg, blockedUser, visibleUser, blockedID
}

func requestFor(user string, cfg config.Config) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/account", nil)
	req.Header.Set(cfg.UserHeader, user)
	return req
}

func TestDashboardCountryGateVisible(t *testing.T) {
	store, gate, cfg, blocked, visible, blockedID := usageVisibilityFixture(t)
	ctx := t.Context()

	if gate.Visible(ctx, requestFor(blocked, cfg)) {
		t.Fatal("blocked country must hide usage")
	}
	if !gate.Visible(ctx, requestFor(visible, cfg)) {
		t.Fatal("unblocked country must expose usage")
	}

	// Super-admins own the policy and stay exempt.
	if _, err := store.UpdatePartnerUserAccess(ctx, "test", blockedID, storage.PartnerRoleSuperAdmin, nil); err != nil {
		t.Fatal(err)
	}
	gate.Invalidate()
	if !gate.Visible(ctx, requestFor(blocked, cfg)) {
		t.Fatal("super-admin must be exempt from usage visibility")
	}
}

func TestWhoAmIExposesUsageVisibility(t *testing.T) {
	store, gate, cfg, blocked, visible, _ := usageVisibilityFixture(t)
	h := NewKeysHandler(nil, cfg, store)
	h.SetDashboardGate(gate)

	for _, tc := range []struct {
		user    string
		visible bool
	}{
		{blocked, false},
		{visible, true},
	} {
		rec := httptest.NewRecorder()
		h.HandleWhoAmI(rec, requestFor(tc.user, cfg))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d: %s", tc.user, rec.Code, rec.Body.String())
		}
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		if got := body["usageVisible"]; got != tc.visible {
			t.Fatalf("%s: usageVisible = %v, want %v", tc.user, got, tc.visible)
		}
		if got := body["keysAllowed"]; got != false {
			t.Fatalf("%s: keysAllowed = %v, want false without group claims", tc.user, got)
		}
		_, hasQuota := body["quota"]
		if hasQuota != tc.visible {
			t.Fatalf("%s: quota present = %v, want %v", tc.user, hasQuota, tc.visible)
		}
	}
}

func TestAccountPageHidesUsageForBlockedCountry(t *testing.T) {
	_, gate, cfg, blocked, visible, _ := usageVisibilityFixture(t)
	h := NewAccountHandler(cfg)
	h.SetDashboardGate(gate)

	for _, tc := range []struct {
		user  string
		value string
	}{
		{blocked, `data-usage-visible="false"`},
		{visible, `data-usage-visible="true"`},
	} {
		rec := httptest.NewRecorder()
		h.ServeAccount(rec, requestFor(tc.user, cfg))
		if rec.Code != http.StatusOK {
			t.Fatalf("%s: status %d", tc.user, rec.Code)
		}
		if !strings.Contains(rec.Body.String(), tc.value) {
			t.Fatalf("%s: account page is missing %q", tc.user, tc.value)
		}
		if !strings.Contains(rec.Body.String(), `data-keys-allowed="false"`) {
			t.Fatalf("%s: account page should start with keys denied without group claims", tc.user)
		}
	}

	// A session with groups renders the key surface from the first byte.
	rec := httptest.NewRecorder()
	req := requestFor(blocked, cfg)
	req.Header.Set(cfg.GroupsHeader, `["enmaas-users"]`)
	h.ServeAccount(rec, req)
	if !strings.Contains(rec.Body.String(), `data-keys-allowed="true"`) {
		t.Fatal("account page should allow keys when the session carries groups")
	}
}
