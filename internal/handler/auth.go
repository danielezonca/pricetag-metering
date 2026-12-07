package handler

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/redhat-et/pricetag-metering/internal/config"
	"github.com/redhat-et/pricetag-metering/internal/dashboard"
	"github.com/redhat-et/pricetag-metering/internal/maasapi"
	"github.com/redhat-et/pricetag-metering/internal/storage"
)

const (
	cookieName   = "metering_session"
	cookieMaxAge = 7 * 24 * time.Hour
	// Bound decompression of an authenticated session cookie.
	sessionPayloadLimit = 64 << 10
	sessionCookieLimit  = 4096
	sessionCookieWarnAt = 3800

	// realUserHeader carries the true session identity while an admin is
	// "viewing as" another user, so the UI can render a banner and the
	// whoami endpoint can report both identities.
	realUserHeader = "X-Forwarded-Real-User"
)

type sessionPayload struct {
	Username string   `json:"username"`
	Groups   []string `json:"groups"`
	// As, when set by an admin via HandleImpersonate, swaps the identity
	// header to this user for the rest of the session.
	As string `json:"as,omitempty"`
	// Method records how the session authenticated (oidc or api_key) so the
	// policy acknowledgement can persist it as evidence.
	Method string `json:"method,omitempty"`
	Exp    int64  `json:"exp"`
}

type AuthHandler struct {
	cfg    config.Config
	secret []byte
	// httpClient is the OIDC client (system roots, normal redirect handling).
	// validatorClient is the dashboard login validator, which carries the MaaS
	// TLS options and never follows redirects (its body is the user's key).
	httpClient      *http.Client
	validatorClient *http.Client
	oidc            *oidcProvider
	// orgStore backs the post-login manager redirect: people whose directory
	// record has reports land on /manager, the view they actually came for.
	// Optional — a nil store (or a lookup failure) keeps the old behaviour
	// and lands everyone on /dashboard.
	orgStore  *storage.Store
	oidcStore oidcPartnerStore
	// onboardingGate, when set, sends a just-authenticated user who has not
	// cleared the EnMaaS eligibility gates to /onboarding instead of the
	// dashboard. Optional so login stays constructible without a directory.
	onboardingGate *AccessGate
}

// SetOnboardingGate wires the eligibility gate used by the login redirect.
func (h *AuthHandler) SetOnboardingGate(g *AccessGate) { h.onboardingGate = g }

type oidcPartnerStore interface {
	GetPartnerUser(context.Context, string) (storage.PartnerUser, error)
	CurrentPartnerUserLogin(context.Context, string) (string, error)
	PatchPartnerUser(context.Context, string, string, map[string]any) (storage.PartnerUser, error)
}

// SetOrgStore wires the directory lookup used by the login redirect. Kept a
// setter so login stays constructible without a database (tests, lite
// deployments).
func (h *AuthHandler) SetOrgStore(s *storage.Store) {
	h.orgStore = s
	h.oidcStore = s
}

func (h *AuthHandler) setOIDCPartnerStore(s oidcPartnerStore) { h.oidcStore = s }

func NewAuthHandler(cfg config.Config) *AuthHandler {
	secret := []byte(os.Getenv("SESSION_SECRET"))
	if len(secret) == 0 {
		secret = make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			panic("failed to generate session secret: " + err.Error())
		}
		slog.Warn("SESSION_SECRET not set — using random secret (sessions won't survive restarts)")
	}
	// The OIDC client is deliberately independent of the MaaS TLS knobs: a
	// deployment that opts into MAAS_API_INSECURE_SKIP_VERIFY for the
	// in-cluster maas-api must never disable verification of the corporate IdP.
	// Redirect following stays at the default for discovery/token endpoints.
	httpClient, err := maasapi.NewHTTPClient(maasapi.ClientOptions{
		UseEnvProxy:     true,
		FollowRedirects: true,
	})
	if err != nil {
		slog.Error("OIDC client configuration invalid", "error", err)
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	// The login validator talks to maas-api and must verify the server in every
	// deployment mode. Redirects stay disabled: the request body is the user's
	// API key, and a redirect would re-send it to another origin.
	validatorClient, err := maasapi.NewHTTPClient(maasapi.ClientOptions{
		TLSOptions: maasapi.TLSOptions{
			CAFile:             cfg.MaaSAPITLS.CAFile,
			InsecureSkipVerify: cfg.MaaSAPITLS.InsecureSkipVerify,
		},
		FollowRedirects: false,
		UseEnvProxy:     true,
	})
	if err != nil {
		slog.Error("login validator TLS configuration invalid", "error", err)
		validatorClient = &http.Client{Timeout: 10 * time.Second}
	}
	validatorClient.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &AuthHandler{
		cfg:             cfg,
		secret:          secret,
		httpClient:      httpClient,
		validatorClient: validatorClient,
	}
}

func (h *AuthHandler) sign(data []byte) string {
	mac := hmac.New(sha256.New, h.secret)
	mac.Write(data)
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func (h *AuthHandler) verify(data []byte, sig string) bool {
	expected := h.sign(data)
	return hmac.Equal([]byte(expected), []byte(sig))
}

func (h *AuthHandler) setCookie(w http.ResponseWriter, username string, groups []string, as, method string) bool {
	payload := sessionPayload{
		Username: username,
		Groups:   groups,
		As:       as,
		Method:   method,
		Exp:      time.Now().Add(cookieMaxAge).Unix(),
	}
	data, err := json.Marshal(payload)
	if err != nil {
		slog.Error("session payload encoding failed", "username", username, "groups", len(groups), "error", err)
		return false
	}
	// Corporate directory group membership can exceed the browser's roughly
	// 4 KiB per-cookie limit. Compress every new payload; readCookie accepts
	// legacy uncompressed cookies until they expire.
	data, err = compressSessionPayload(data)
	if err != nil {
		slog.Error("session payload compression failed", "username", username, "groups", len(groups), "error", err)
		return false
	}
	compressed := true
	sig := h.sign(data)
	value := base64.RawURLEncoding.EncodeToString(data) + "." + sig
	size := len(cookieName) + 1 + len(value)
	if size >= sessionCookieWarnAt {
		slog.Warn("session cookie near browser size limit", "cookie", cookieName, "bytes", size,
			"username", username, "groups", len(groups), "compressed", compressed)
	}
	if size > sessionCookieLimit {
		slog.Error("session cookie exceeds browser size limit", "cookie", cookieName, "bytes", size,
			"username", username, "groups", len(groups), "compressed", compressed)
		return false
	}

	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   int(cookieMaxAge.Seconds()),
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	return true
}

func (h *AuthHandler) readCookie(r *http.Request) *sessionPayload {
	c, err := r.Cookie(cookieName)
	if err != nil {
		return nil
	}
	parts := strings.SplitN(c.Value, ".", 2)
	if len(parts) != 2 {
		return nil
	}
	data, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil
	}
	if !h.verify(data, parts[1]) {
		return nil
	}
	data, err = decompressSessionPayload(data)
	if err != nil {
		return nil
	}
	var payload sessionPayload
	if err := json.Unmarshal(data, &payload); err != nil {
		return nil
	}
	if time.Now().Unix() > payload.Exp {
		return nil
	}
	return &payload
}

func compressSessionPayload(data []byte) ([]byte, error) {
	var compressed bytes.Buffer
	writer := gzip.NewWriter(&compressed)
	if _, err := writer.Write(data); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return compressed.Bytes(), nil
}

func decompressSessionPayload(data []byte) ([]byte, error) {
	// Cookies issued before compression contain JSON directly.
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	decompressed, readErr := io.ReadAll(io.LimitReader(reader, sessionPayloadLimit+1))
	closeErr := reader.Close()
	if readErr != nil {
		return nil, readErr
	}
	if closeErr != nil {
		return nil, closeErr
	}
	if len(decompressed) > sessionPayloadLimit {
		return nil, fmt.Errorf("session payload exceeds %d bytes", sessionPayloadLimit)
	}
	return decompressed, nil
}

func (h *AuthHandler) HandleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet {
		data, err := fs.ReadFile(dashboard.FS, "login.html")
		if err != nil {
			http.Error(w, "login page not found", http.StatusInternalServerError)
			return
		}
		if !keyLoginDisabled(h.cfg, h.oidc) {
			data = bytes.Replace(data, []byte("<!-- KEY_LOGIN -->"), nil, 1)
			data = bytes.Replace(data, []byte("<!-- /KEY_LOGIN -->"), nil, 1)
		} else {
			// A key-derived session carries no IdP groups; hide the form so
			// users cannot bypass SSO and land in a broken key page.
			start := bytes.Index(data, []byte("<!-- KEY_LOGIN -->"))
			end := bytes.Index(data, []byte("<!-- /KEY_LOGIN -->"))
			if start >= 0 && end > start {
				data = append(data[:start], data[end+len("<!-- /KEY_LOGIN -->"):]...)
			}
		}
		if h.oidc != nil {
			data = bytes.Replace(data, []byte("<!-- OIDC_LOGIN -->"), []byte(`<a class="sso-button" href="/oauth/login">Sign in with Red Hat SSO</a>`), 1)
			data = bytes.Replace(data, []byte("<!-- SSO_UNAVAILABLE -->"), nil, 1)
		} else {
			data = bytes.Replace(data, []byte("<!-- OIDC_LOGIN -->"), nil, 1)
			if h.cfg.OIDC.Enabled {
				data = bytes.Replace(data, []byte("<!-- SSO_UNAVAILABLE -->"),
					[]byte(`<div class="error" style="border-color:#d29922;color:#d29922;background:rgba(210,153,34,.08)">SSO is temporarily unavailable; sign in with your API key.</div>`), 1)
			} else {
				data = bytes.Replace(data, []byte("<!-- SSO_UNAVAILABLE -->"), nil, 1)
			}
		}
		// Local/demo shortcuts only: the mock IdP picker is shown below the
		// production SSO link when explicitly enabled.
		if h.oidcTestLoginAllowed(r) {
			data = bytes.Replace(data, []byte("<!-- TEST_LOGIN -->"), testLoginPanel, 1)
		} else {
			data = bytes.Replace(data, []byte("<!-- TEST_LOGIN -->"), nil, 1)
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-cache")
		w.Write(data)
		return
	}

	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if keyLoginDisabled(h.cfg, h.oidc) {
		http.Error(w, "API-key login is disabled; sign in with SSO", http.StatusForbidden)
		return
	}

	// Login changes the browser's identity, so it needs CSRF protection even
	// before a session exists. Keep legacy deployments unchanged.
	if h.cfg.StandaloneManagement() && (h.cfg.ManagementPublicOrigin == "" ||
		r.Header.Get("Origin") != h.cfg.ManagementPublicOrigin || r.Header.Get("Sec-Fetch-Site") == "cross-site") {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return
	}
	if h.cfg.StandaloneManagement() {
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid login form", http.StatusBadRequest)
			return
		}
	} else {
		r.ParseForm()
	}
	apiKey := strings.TrimSpace(r.FormValue("api_key"))
	if apiKey == "" {
		http.Redirect(w, r, "/login?error=invalid", http.StatusFound)
		return
	}

	validateURL := strings.TrimSpace(h.cfg.MaaSValidateURL)
	if validateURL == "" {
		validateURL = strings.TrimSpace(os.Getenv("MAAS_VALIDATE_URL"))
	}
	if validateURL == "" {
		validateURL = "https://maas-api:8080/internal/v1/api-keys/validate"
	}
	if err := config.ValidateMaaSValidateURL(validateURL, h.cfg.MaaSValidateAllowHTTP); err != nil {
		slog.Error("login validator is misconfigured", "error", err)
		http.Error(w, "login is temporarily unavailable", http.StatusServiceUnavailable)
		return
	}

	body, _ := json.Marshal(map[string]string{"key": apiKey})
	req, err := http.NewRequestWithContext(r.Context(), http.MethodPost, validateURL, bytes.NewReader(body))
	if err != nil {
		slog.Error("failed to build validate request", "error", err)
		http.Redirect(w, r, "/login?error=invalid", http.StatusFound)
		return
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := h.validatorClient.Do(req)
	if err != nil {
		slog.Error("maas-api validate failed", "error", err)
		http.Redirect(w, r, "/login?error=invalid", http.StatusFound)
		return
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		http.Redirect(w, r, "/login?error=invalid", http.StatusFound)
		return
	}

	var result struct {
		Valid    bool     `json:"valid"`
		Username string   `json:"username"`
		Groups   []string `json:"groups"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil || !result.Valid || result.Username == "" {
		http.Redirect(w, r, "/login?error=invalid", http.StatusFound)
		return
	}

	slog.Info("user logged in", "username", result.Username)
	if !h.setCookie(w, result.Username, result.Groups, "", "api_key") {
		http.Error(w, "login session is too large; contact the administrator", http.StatusInternalServerError)
		return
	}
	http.Redirect(w, r, h.loginDestination(r, result.Username), http.StatusFound)
}

// keyLoginDisabled disables the API-key form only when SSO is configured and
// the operator has turned key login off. A deployment without OIDC keeps the
// key path as its only login method.
func keyLoginDisabled(cfg config.Config, oidc *oidcProvider) bool {
	return oidc != nil && !cfg.KeyLoginEnabled
}

// loginDestination is where a successful login lands. Admins land on the
// org-wide Usage page; a manager (someone with direct reports in
// partner_users) goes straight to their team view; everyone else lands on
// their personal My usage page (which also carries the API Keys tab). The
// legacy org directory is intentionally not consulted: partner_users is the
// single identity source. Fails closed to /dashboard.
func (h *AuthHandler) loginDestination(r *http.Request, username string) string {
	if h.orgStore == nil {
		return "/dashboard"
	}
	if IsPartnerAdminUsername(r.Context(), h.cfg, h.orgStore, username) {
		return "/dashboard"
	}
	// Manager routing is derived from the partner hierarchy only.
	if _, isManager, err := h.orgStore.PartnerManagerScope(r.Context(), username); err == nil && isManager {
		return "/manager"
	}
	return "/account"
}

// HandleImpersonate lets a super-admin open another user's view. With
// ?as=USER the target is stored in the signed session and the browser is
// sent to that user's account page; without it any active impersonation is
// cleared and the browser returns to the dashboard. The check uses the real
// session identity (not the swapped header), so it still works
// mid-impersonation. "View as" is an operator tool — regular admins get the
// org-wide usage view instead, not another person's personal page.
func (h *AuthHandler) HandleImpersonate(w http.ResponseWriter, r *http.Request) {
	session := h.readCookie(r)
	if session == nil {
		http.Redirect(w, r, "/login", http.StatusFound)
		return
	}
	isSuperAdmin := IsPartnerSuperAdminUsername(r.Context(), h.cfg, h.orgStore, session.Username)
	if !isSuperAdmin {
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	if !h.confirmSessionChange(w, r, "Change dashboard view") {
		return
	}

	target := strings.TrimSpace(r.URL.Query().Get("as"))
	if target == "" {
		if !h.setCookie(w, session.Username, session.Groups, "", session.Method) {
			http.Error(w, "session is too large; contact the administrator", http.StatusInternalServerError)
			return
		}
		http.Redirect(w, r, "/dashboard", http.StatusFound)
		return
	}

	if h.cfg.StandaloneManagement() {
		if h.orgStore == nil {
			http.Error(w, "account directory unavailable", 503)
			return
		}
		profile, err := h.orgStore.PartnerUserByMaaSUsername(r.Context(), target)
		switch {
		case errors.Is(err, storage.ErrPartnerUserNotFound):
			http.Error(w, "active target account required", 403)
			return
		case err != nil:
			// A directory outage is not a verdict about the target: answer
			// 503, like the current-user check in RequireAuth, instead of
			// presenting every target as inactive.
			http.Error(w, "account directory unavailable", 503)
			return
		case !profile.Active || profile.KeyRevocationPending:
			http.Error(w, "active target account required", 403)
			return
		}
		// The lookup above matches logins case-insensitively, but the
		// session value keys exact-match usage rows: store the directory's
		// spelling so the impersonated view resolves the same rows the
		// target's own session would. Mirrors the key-issuance subject
		// canonicalization.
		logins, err := h.orgStore.ListPartnerUsernames(r.Context(), profile.UserID)
		if err != nil {
			http.Error(w, "account directory unavailable", 503)
			return
		}
		canonical := ""
		for _, login := range logins {
			if strings.EqualFold(login, target) {
				canonical = login
				break
			}
		}
		if canonical == "" {
			http.Error(w, "active target account required", 403)
			return
		}
		target = canonical
	}
	slog.Info("admin viewing as user", "admin", session.Username, "as", target)
	if !h.setCookie(w, session.Username, session.Groups, target, session.Method) {
		http.Error(w, "session is too large; contact the administrator", http.StatusInternalServerError)
		return
	}
	// The upstream account page is always personal, including administrator
	// self-view; never route an impersonated session to organization usage.
	// ?to= lets the admin land on /manager instead, to see exactly what a
	// manager on their team sees. Strict allowlist — never an open redirect.
	dest := "/account"
	switch r.URL.Query().Get("to") {
	case "/manager", "manager":
		dest = "/manager"
	}
	http.Redirect(w, r, dest, http.StatusFound)
}

// Session-changing links remain navigable, but GET only renders a confirmation.
// A browser POST supplies Origin and cannot be triggered by cross-site navigation.
func (h *AuthHandler) confirmSessionChange(w http.ResponseWriter, r *http.Request, title string) bool {
	if !h.cfg.StandaloneManagement() {
		return true
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.Method == http.MethodGet {
		renderSessionConfirmation(w, r, title)
		return false
	}
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	if h.cfg.ManagementPublicOrigin == "" || r.Header.Get("Origin") != h.cfg.ManagementPublicOrigin || r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		http.Error(w, "same-origin request required", http.StatusForbidden)
		return false
	}
	return true
}

func (h *AuthHandler) HandleLogout(w http.ResponseWriter, r *http.Request) {
	if !h.confirmSessionChange(w, r, "Sign out") {
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
	if h.oidc != nil && h.oidc.endSessionURL != "" {
		if target, err := h.oidcLogoutURL(); err == nil {
			http.Redirect(w, r, target, http.StatusFound)
			return
		}
	}
	http.Redirect(w, r, "/login", http.StatusFound)
}

// oidcLogoutURL is the provider's RP-initiated logout endpoint. The return
// URI comes from configuration, not the request Host, so it cannot become an
// open redirect.
func (h *AuthHandler) oidcLogoutURL() (string, error) {
	target, err := url.Parse(h.oidc.endSessionURL)
	if err != nil {
		return "", err
	}
	query := target.Query()
	if h.cfg.OIDC.ClientID != "" {
		query.Set("client_id", h.cfg.OIDC.ClientID)
	}
	if redirect := strings.TrimSpace(h.cfg.OIDC.PostLogoutRedirectURL); redirect != "" {
		query.Set("post_logout_redirect_uri", redirect)
	}
	target.RawQuery = query.Encode()
	return target.String(), nil
}

// clearSessionCookie expires the browser session without contacting the IdP.
func (h *AuthHandler) clearSessionCookie(w http.ResponseWriter) {
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName,
		Value:    "",
		Path:     "/",
		MaxAge:   -1,
		HttpOnly: true,
		Secure:   h.cfg.SessionCookieSecure,
		SameSite: http.SameSiteLaxMode,
	})
}

// RequireAuth gates a handler behind a valid session cookie. On success it
// sets the identity headers so downstream handlers (Partner role checks,
// whoami, etc.) work unchanged.
func (h *AuthHandler) RequireAuth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		session := h.readCookie(r)
		if session == nil {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		// When SSO is configured, a key-derived or pre-method session has no
		// trustworthy group claims. Force one fresh SSO login so the new token
		// carries groups; the same rule retires all sessions created before
		// the login-method field existed. Enforce this only while the provider
		// is actually available: if InitOIDC failed, API-key login is the
		// documented degradation path and the reauth URL would 404.
		if h.cfg.OIDC.Enabled && h.oidc != nil {
			validMethod := session.Method == "oidc" ||
				(session.Method == "api_key" && h.cfg.KeyLoginEnabled)
			if !validMethod {
				h.clearSessionCookie(w)
				http.Redirect(w, r, "/oauth/login?reauth=1", http.StatusFound)
				return
			}
		}
		if h.cfg.StandaloneManagement() {
			if h.orgStore == nil {
				http.Error(w, "account directory unavailable", http.StatusServiceUnavailable)
				return
			}
			profile, err := h.orgStore.PartnerUserByMaaSUsername(r.Context(), session.Username)
			if errors.Is(err, storage.ErrPartnerUserNotFound) {
				http.Error(w, "account is not provisioned", http.StatusForbidden)
				return
			}
			if err != nil {
				http.Error(w, "account directory unavailable", http.StatusServiceUnavailable)
				return
			}
			if !profile.Active || profile.KeyRevocationPending {
				http.Error(w, "account is inactive", http.StatusForbidden)
				return
			}
		}
		// Never trust identity headers supplied by the client. Clear every
		// identity header this layer sets, then rebuild it from the signed
		// session. Without the deletes, a valid session with no groups could
		// smuggle a group through to the key-minting path.
		r.Header.Del(h.cfg.UserHeader)
		r.Header.Del(h.cfg.GroupsHeader)
		r.Header.Del(realUserHeader)
		r.Header.Del(authMethodHeader)
		r.Header.Set(h.cfg.UserHeader, session.Username)
		if session.Method != "" {
			r.Header.Set(authMethodHeader, session.Method)
		}
		if len(session.Groups) > 0 {
			groups, err := json.Marshal(session.Groups)
			if err != nil {
				http.Error(w, "invalid session groups", http.StatusInternalServerError)
				return
			}
			r.Header.Set(h.cfg.GroupsHeader, string(groups))
		}
		// Admin "view as" mode: swap the identity header to the target user
		// so every downstream handler (per-user scoping, Partner role checks) behaves
		// exactly as it would for that user. The real identity is preserved
		// in realUserHeader for the UI banner and the impersonate-clear
		// endpoint. Only super-admins can hold or activate this claim —
		// HandleImpersonate writes it for super-admins only, and the cookie
		// is HMAC-signed, so a signed-out admin cannot forge one.
		if session.As != "" && IsPartnerSuperAdminUsername(r.Context(), h.cfg, h.orgStore, session.Username) {
			if h.cfg.StandaloneManagement() && r.URL.Path != "/admin/impersonate" {
				profile, err := h.orgStore.PartnerUserByMaaSUsername(r.Context(), session.As)
				switch {
				case errors.Is(err, storage.ErrPartnerUserNotFound):
					http.Error(w, "target account unavailable; return to your administrator view", 403)
					return
				case err != nil:
					// An outage must not look like a verdict on the target;
					// retrying the page is the right recovery.
					http.Error(w, "account directory unavailable", 503)
					return
				case !profile.Active || profile.KeyRevocationPending:
					http.Error(w, "target account unavailable; return to your administrator view", 403)
					return
				}
				// Read-only means GET/HEAD only. OPTIONS is deliberately
				// excluded: browser preflights never carry the session
				// cookie, so an authenticated OPTIONS under impersonation is
				// a non-browser client and must not reach a downstream
				// handler with the impersonated identity.
				if r.Method != http.MethodGet && r.Method != http.MethodHead {
					http.Error(w, "impersonated views are read-only", 403)
					return
				}
			}
			r.Header.Set(realUserHeader, session.Username)
			r.Header.Set(h.cfg.UserHeader, session.As)
		}
		next(w, r)
	}
}

// AuthenticatedUser returns the username from the session cookie, or "".
func (h *AuthHandler) AuthenticatedUser(r *http.Request) string {
	if s := h.readCookie(r); s != nil {
		return s.Username
	}
	return ""
}
