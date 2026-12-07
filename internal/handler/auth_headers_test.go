package handler

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/redhat-et/pricetag-metering/internal/config"
)

func TestRequireAuthClearsSpoofedIdentityHeaders(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	cfg := config.Config{UserHeader: "X-Forwarded-User", GroupsHeader: "X-Forwarded-Groups"}
	h := NewAuthHandler(cfg)

	tests := []struct {
		name       string
		groups     []string
		wantGroups string
	}{
		{name: "empty session groups", groups: nil, wantGroups: ""},
		{name: "session groups replace spoofed header", groups: []string{"GE", `evil","admin`}, wantGroups: `["GE","evil\",\"admin"]`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cookieResponse := httptest.NewRecorder()
			h.setCookie(cookieResponse, "alice@example.com", tc.groups, "", "")

			request := httptest.NewRequest(http.MethodGet, "/api/v1/me/keys", nil)
			request.AddCookie(cookieResponse.Result().Cookies()[0])
			request.Header.Set(cfg.UserHeader, "spoofed@example.com")
			request.Header.Set(cfg.GroupsHeader, `["super_admin"]`)
			request.Header.Set(realUserHeader, "spoofed-admin@example.com")

			response := httptest.NewRecorder()
			h.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
				if got := r.Header.Get(cfg.UserHeader); got != "alice@example.com" {
					t.Errorf("user header = %q, want signed-session user", got)
				}
				if got := r.Header.Get(cfg.GroupsHeader); got != tc.wantGroups {
					t.Errorf("groups header = %q, want %q", got, tc.wantGroups)
				}
				if got := r.Header.Get(realUserHeader); got != "" {
					t.Errorf("real-user header = %q, want cleared", got)
				}
				w.WriteHeader(http.StatusNoContent)
			})(response, request)
			if response.Code != http.StatusNoContent {
				t.Fatalf("status = %d, want %d", response.Code, http.StatusNoContent)
			}
		})
	}
}

func TestRequireAuthGroupsHeaderIsValidJSON(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	cfg := config.Config{UserHeader: "X-Forwarded-User", GroupsHeader: "X-Forwarded-Groups"}
	h := NewAuthHandler(cfg)
	groups := []string{`a","b`, "GE"}

	cookieResponse := httptest.NewRecorder()
	h.setCookie(cookieResponse, "alice@example.com", groups, "", "")
	request := httptest.NewRequest(http.MethodGet, "/", nil)
	request.AddCookie(cookieResponse.Result().Cookies()[0])

	h.RequireAuth(func(w http.ResponseWriter, r *http.Request) {
		var decoded []string
		if err := json.Unmarshal([]byte(r.Header.Get(cfg.GroupsHeader)), &decoded); err != nil {
			t.Fatalf("groups header is not valid JSON: %v", err)
		}
		if len(decoded) != len(groups) || decoded[0] != groups[0] || decoded[1] != groups[1] {
			t.Fatalf("decoded groups = %#v, want %#v", decoded, groups)
		}
		w.WriteHeader(http.StatusNoContent)
	})(httptest.NewRecorder(), request)
}

func TestSessionCookieCompressesLargeGroupMembership(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{UserHeader: "X-Forwarded-User", GroupsHeader: "X-Forwarded-Groups"})
	groups := make([]string, 150)
	for i := range groups {
		groups[i] = fmt.Sprintf("corporate-group-%03d-region-members-%08x", i, i*7919)
	}

	w := httptest.NewRecorder()
	h.setCookie(w, "large-groups@example.com", groups, "", "oidc")
	cookie := w.Result().Cookies()[0]
	if len(cookie.Name)+len(cookie.Value) >= 4096 {
		t.Fatalf("compressed session cookie is too large: %d bytes", len(cookie.Name)+len(cookie.Value))
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(cookie)
	if got := h.AuthenticatedUser(req); got != "large-groups@example.com" {
		t.Fatalf("authenticated user = %q, want large-groups@example.com", got)
	}
	if got := h.readCookie(req); got == nil || len(got.Groups) != len(groups) {
		t.Fatalf("large group membership did not round-trip: %#v", got)
	}
}

func TestSessionCookieRejectsPayloadThatRemainsTooLarge(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{UserHeader: "X-Forwarded-User", GroupsHeader: "X-Forwarded-Groups"})
	groups := make([]string, 500)
	for i := range groups {
		groups[i] = fmt.Sprintf("group-%08d-%064x", i, i*7919)
	}

	w := httptest.NewRecorder()
	if h.setCookie(w, "too-large@example.com", groups, "", "oidc") {
		t.Fatal("oversized session cookie was written")
	}
	if got := w.Result().Cookies(); len(got) != 0 {
		t.Fatalf("oversized session emitted %d cookies", len(got))
	}
}

func TestRequireAuthForcesSSOForLegacyOrKeySessions(t *testing.T) {
	h := newTestOIDCHandler(t, false)
	next := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }

	for _, method := range []string{"", "session", "api_key"} {
		t.Run("method="+method, func(t *testing.T) {
			w := httptest.NewRecorder()
			h.setCookie(w, "alice", nil, "", method)
			req := httptest.NewRequest("GET", "/account", nil)
			req.AddCookie(w.Result().Cookies()[0])
			rec := httptest.NewRecorder()
			h.RequireAuth(next)(rec, req)
			if rec.Code != http.StatusFound || rec.Header().Get("Location") != "/oauth/login?reauth=1" {
				t.Fatalf("status=%d location=%q, want 302 to reauth", rec.Code, rec.Header().Get("Location"))
			}
			cleared := false
			for _, c := range rec.Result().Cookies() {
				if c.Name == cookieName && c.MaxAge < 0 {
					cleared = true
				}
			}
			if !cleared {
				t.Fatal("rejected session cookie was not cleared")
			}
		})
	}

	w := httptest.NewRecorder()
	h.setCookie(w, "alice", nil, "", "oidc")
	req := httptest.NewRequest("GET", "/account", nil)
	req.AddCookie(w.Result().Cookies()[0])
	rec := httptest.NewRecorder()
	h.RequireAuth(next)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("OIDC session rejected: %d", rec.Code)
	}

	h.cfg.KeyLoginEnabled = true
	w = httptest.NewRecorder()
	h.setCookie(w, "alice", nil, "", "api_key")
	req = httptest.NewRequest("GET", "/account", nil)
	req.AddCookie(w.Result().Cookies()[0])
	rec = httptest.NewRecorder()
	h.RequireAuth(next)(rec, req)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("explicit key login session rejected: %d", rec.Code)
	}
}

// When OIDC is enabled but the provider failed to initialize, the login page
// and the session gate must agree: key login is the documented fallback.
func TestProviderUnavailableKeepsKeyLoginFallback(t *testing.T) {
	t.Setenv("SESSION_SECRET", "test-session-secret")
	h := NewAuthHandler(config.Config{OIDC: config.OIDC{Enabled: true}, UserHeader: "X-User"})
	if h.oidc != nil {
		t.Fatal("test requires an uninitialized provider")
	}
	rec := httptest.NewRecorder()
	h.HandleLogin(rec, httptest.NewRequest(http.MethodGet, "/login", nil))
	body := rec.Body.String()
	if !strings.Contains(body, `name="api_key"`) {
		t.Fatal("key login form must remain available when SSO is unavailable")
	}
	if !strings.Contains(body, "SSO is temporarily unavailable") {
		t.Fatal("missing SSO-unavailable notice")
	}

	next := func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) }
	w := httptest.NewRecorder()
	h.setCookie(w, "alice", nil, "", "api_key")
	req := httptest.NewRequest("GET", "/account", nil)
	req.AddCookie(w.Result().Cookies()[0])
	gate := httptest.NewRecorder()
	h.RequireAuth(next)(gate, req)
	if gate.Code != http.StatusNoContent {
		t.Fatalf("api_key fallback rejected during provider outage: %d", gate.Code)
	}
}
