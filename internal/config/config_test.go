package config

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// envList backs ADMIN_USERS / SUPERADMIN_USERS, which gate the admin and
// super-admin surfaces. The deployment sets one comma-separated and one
// space-separated, so both forms (and a mix) must parse into individual
// identities — a whole list collapsed into one entry silently denies access.
func unsetEnv(t *testing.T, key string) {
	t.Helper()
	value, set := os.LookupEnv(key)
	if err := os.Unsetenv(key); err != nil {
		t.Fatalf("unset %s: %v", key, err)
	}
	t.Cleanup(func() {
		if set {
			_ = os.Setenv(key, value)
		} else {
			_ = os.Unsetenv(key)
		}
	})
}

func TestKubernetesOverlayConfiguration(t *testing.T) {
	for _, key := range []string{"MODEL_CRD_GROUP", "PROVIDER_CRD_GROUP", "PIPELINE_CONFIGMAP", "ROUTING_OVERLAY_CONFIGMAPS"} {
		unsetEnv(t, key)
	}
	cfg := Load()
	if cfg.Kubernetes.Enabled() {
		t.Fatal("Kubernetes adapter must remain disabled when no source is configured")
	}
	if len(cfg.Kubernetes.RoutingOverlayConfigMaps) != 0 {
		t.Fatalf("overlay defaults must not enable the adapter implicitly: %v", cfg.Kubernetes.RoutingOverlayConfigMaps)
	}

	t.Setenv("MODEL_CRD_GROUP", "example.com")
	cfg = Load()
	wantDefault := []string{"praxis-routing-openai", "praxis-routing-unified"}
	if !reflect.DeepEqual(cfg.Kubernetes.RoutingOverlayConfigMaps, wantDefault) {
		t.Fatalf("overlay default = %v, want %v", cfg.Kubernetes.RoutingOverlayConfigMaps, wantDefault)
	}
	if !cfg.Kubernetes.Enabled() {
		t.Fatal("Kubernetes adapter must be enabled when a CRD source is configured")
	}

	unsetEnv(t, "MODEL_CRD_GROUP")
	t.Setenv("ROUTING_OVERLAY_CONFIGMAPS", "custom-a,custom-b")
	cfg = Load()
	wantCustom := []string{"custom-a", "custom-b"}
	if !reflect.DeepEqual(cfg.Kubernetes.RoutingOverlayConfigMaps, wantCustom) {
		t.Fatalf("explicit overlays = %v, want %v", cfg.Kubernetes.RoutingOverlayConfigMaps, wantCustom)
	}
	if !cfg.Kubernetes.Enabled() {
		t.Fatal("overlay-only configuration must enable the Kubernetes adapter")
	}

	t.Setenv("MODEL_CRD_GROUP", "example.com")
	t.Setenv("ROUTING_OVERLAY_CONFIGMAPS", "")
	cfg = Load()
	if !cfg.Kubernetes.Enabled() {
		t.Fatal("Kubernetes adapter must remain enabled for the CRD source")
	}
	if len(cfg.Kubernetes.RoutingOverlayConfigMaps) != 0 {
		t.Fatalf("explicitly empty overlay configuration must disable the overlay path: %v", cfg.Kubernetes.RoutingOverlayConfigMaps)
	}
}

func TestDeploymentModeAndMaaSTLSConfiguration(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "")
	t.Setenv("MAAS_API_CA_FILE", "")
	t.Setenv("MAAS_API_INSECURE_SKIP_VERIFY", "")
	cfg := Load()
	if cfg.DeploymentMode != DeploymentModeCluster || cfg.StandaloneManagement() {
		t.Fatal("cluster must be the default deployment mode")
	}
	if cfg.MaaSAPITLS.InsecureSkipVerify || !cfg.MaaSAPITLS.FollowRedirects || cfg.MaaSAPITLS.StrictKeyList {
		t.Fatal("cluster must verify maas-api TLS by default (skip-verify is an explicit opt-in)")
	}
	t.Setenv("MANAGEMENT_API_SECRET", "set-without-mode")
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "")
	cfg = Load()
	if err := cfg.Validate(); err == nil {
		t.Fatal("cluster mode must reject MANAGEMENT_API_SECRET so a standalone-style deployment that forgot DEPLOYMENT_MODE=standalone fails at startup")
	}

	t.Setenv("DEPLOYMENT_MODE", "standalone")
	t.Setenv("MANAGEMENT_API_SECRET", "")
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "")
	cfg = Load()
	if !cfg.StandaloneManagement() {
		t.Fatal("standalone deployment mode was not loaded")
	}
	if cfg.MaaSAPITLS.InsecureSkipVerify || cfg.MaaSAPITLS.FollowRedirects || !cfg.MaaSAPITLS.StrictKeyList {
		t.Fatal("standalone must use hardened MaaS transport defaults")
	}
	if err := cfg.Validate(); err == nil {
		t.Fatal("standalone login must require a public origin")
	}
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "https://app.example")
	cfg = Load()
	if err := cfg.Validate(); err == nil {
		t.Fatal("standalone management must require an API secret")
	}
	t.Setenv("MANAGEMENT_API_SECRET", "management-secret")
	cfg = Load()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid standalone configuration rejected: %v", err)
	}

	t.Setenv("MAAS_API_CA_FILE", "/tmp/maas-ca.pem")
	t.Setenv("MAAS_API_INSECURE_SKIP_VERIFY", "true")
	cfg = Load()
	if err := cfg.Validate(); err == nil {
		t.Fatal("MaaS CA bundle and insecure verification must be mutually exclusive")
	}

	t.Setenv("DEPLOYMENT_MODE", "invalid")
	cfg = Load()
	if err := cfg.Validate(); err == nil {
		t.Fatal("invalid deployment mode must fail startup")
	}
}

// An unreadable CA bundle must fail startup: without this check the key
// client would exit while the login validator silently degraded to system
// roots, so one misconfiguration produced two different behaviors.
func TestValidateRejectsUnreadableMaaSCAFile(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEPLOYMENT_MODE", "standalone")
	t.Setenv("MANAGEMENT_API_SECRET", "operator-test-secret")
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "https://gateway.example")
	t.Setenv("MAAS_API_CA_FILE", filepath.Join(dir, "absent.pem"))
	unsetEnv(t, "MAAS_API_INSECURE_SKIP_VERIFY")
	cfg := Load()
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "MAAS_API_CA_FILE") {
		t.Fatalf("got %v, want unreadable MAAS_API_CA_FILE rejection", err)
	}

	present := filepath.Join(dir, "present.pem")
	if err := os.WriteFile(present, []byte("-----BEGIN CERTIFICATE-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("MAAS_API_CA_FILE", present)
	if err := Load().Validate(); err != nil {
		t.Fatalf("readable CA file must pass configuration validation: %v", err)
	}
}

// A padded management secret would reject every bearer token while looking
// correctly configured: the middleware compares byte for byte, and clients
// never send the surrounding whitespace. Startup must say so instead.
func TestValidateRejectsPaddedManagementAPISecret(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "standalone")
	t.Setenv("MANAGEMENT_API_SECRET", "operator-test-secret\n")
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "https://gateway.example")
	unsetEnv(t, "MAAS_API_CA_FILE")
	unsetEnv(t, "MAAS_API_INSECURE_SKIP_VERIFY")
	if err := Load().Validate(); err == nil || !strings.Contains(err.Error(), "MANAGEMENT_API_SECRET") {
		t.Fatalf("got %v, want padded MANAGEMENT_API_SECRET rejection", err)
	}
	t.Setenv("MANAGEMENT_API_SECRET", "  operator-test-secret")
	if err := Load().Validate(); err == nil || !strings.Contains(err.Error(), "MANAGEMENT_API_SECRET") {
		t.Fatalf("got %v, want padded MANAGEMENT_API_SECRET rejection", err)
	}
	t.Setenv("MANAGEMENT_API_SECRET", "operator-test-secret")
	if err := Load().Validate(); err != nil {
		t.Fatalf("unpadded secret must pass configuration validation: %v", err)
	}
}

func TestValidateRejectsNonASCIIOriginHost(t *testing.T) {
	t.Setenv("DEPLOYMENT_MODE", "standalone")
	t.Setenv("MANAGEMENT_API_SECRET", "operator-test-secret")
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "https://bücher.example")
	unsetEnv(t, "MAAS_API_CA_FILE")
	unsetEnv(t, "MAAS_API_INSECURE_SKIP_VERIFY")
	if err := Load().Validate(); err == nil || !strings.Contains(err.Error(), "punycode") {
		t.Fatalf("got %v, want non-ASCII origin host rejection", err)
	}
	t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "https://xn--bcher-kva.example")
	if err := Load().Validate(); err != nil {
		t.Fatalf("punycode origin must pass configuration validation: %v", err)
	}
}

func TestEnvList_Separators(t *testing.T) {
	cases := map[string][]string{
		"a@x.com,b@x.com":            {"a@x.com", "b@x.com"},
		"a@x.com b@x.com":            {"a@x.com", "b@x.com"},
		"a@x.com, b@x.com   c@x.com": {"a@x.com", "b@x.com", "c@x.com"},
		"  ":                         nil,
		"":                           nil,
	}
	for raw, want := range cases {
		t.Setenv("TEST_ENV_LIST", raw)
		if got := envList("TEST_ENV_LIST"); !reflect.DeepEqual(got, want) {
			t.Errorf("envList(%q) = %v, want %v", raw, got, want)
		}
	}
}

// The same-origin CSRF checks compare the configured origin against the
// browser-serialized Origin header verbatim, so normalization must keep IPv6
// literals bracketed and drop only explicit default ports.
func TestNormalizePublicOrigin(t *testing.T) {
	cases := map[string]string{
		"":                           "",
		"  https://gw.example  ":     "https://gw.example",
		"https://gw.example/":        "https://gw.example",
		"http://gw.example:80":       "http://gw.example",
		"https://gw.example:443":     "https://gw.example",
		"https://gw.example:8443":    "https://gw.example:8443",
		"https://gw.example:0443":    "https://gw.example",
		"http://gw.example:0080":     "http://gw.example",
		"http://gw.example:08080":    "http://gw.example:8080",
		"https://[::1]:443":          "https://[::1]",
		"http://[2001:db8::1]:80":    "http://[2001:db8::1]",
		"https://[2001:db8::1]:8443": "https://[2001:db8::1]:8443",
		"HTTPS://GW.Example":         "https://gw.example",
		"https://[2001:DB8::1]:443":  "https://[2001:db8::1]",
		"https://[2001:0db8:0000:0000:0000:0000:0000:0001]": "https://[2001:db8::1]",
		"https://[2001:0DB8::1]:8443":                       "https://[2001:db8::1]:8443",
		// A non-ASCII host is left for Validate to reject — normalizing it
		// would percent-encode it into a form no browser ever sends.
		"https://bücher.example": "https://bücher.example",
	}
	for raw, want := range cases {
		if got := normalizePublicOrigin(raw); got != want {
			t.Errorf("normalizePublicOrigin(%q) = %q; want %q", raw, got, want)
		}
	}
}

// The read switch follows the cache-flag rule (PR #19 review, part B
// condition 1): deploying a build and enabling behavior are separate
// decisions, so the read default is OFF / 300s. Live writes follow the read
// default unless the deployment explicitly overrides them, which avoids the
// ingestion lock when the dashboard still serves raw events.
func TestRollupReadSwitchDefaults(t *testing.T) {
	t.Setenv("DASHBOARD_USE_ROLLUPS", "")
	t.Setenv("LIVE_ROLLUPS_ENABLED", "")
	t.Setenv("ROLLUP_REFRESH_SECONDS", "")
	cfg := Load()
	if cfg.DashboardUseRollups {
		t.Error("DashboardUseRollups must default OFF — rollup reads are enabled per deployment, not by shipping the code")
	}
	if cfg.LiveRollupsEnabled {
		t.Error("LiveRollupsEnabled must default OFF — synchronous rollup writes are enabled per deployment")
	}
	if cfg.RollupRefreshSeconds != 300 {
		t.Errorf("RollupRefreshSeconds default = %d, want 300 (bounds refresh and parity-check latency)", cfg.RollupRefreshSeconds)
	}
}

func TestRollupConfigurationMatrix(t *testing.T) {
	tests := []struct {
		name       string
		reads      string
		live       string
		wantReads  bool
		wantWrites bool
	}{
		{name: "raw reads and live writes off", reads: "false", live: "false", wantReads: false, wantWrites: false},
		{name: "raw reads and live writes on", reads: "false", live: "true", wantReads: false, wantWrites: true},
		{name: "rollup reads and live writes off", reads: "true", live: "false", wantReads: true, wantWrites: false},
		{name: "rollup reads and live writes on", reads: "true", live: "true", wantReads: true, wantWrites: true},
		{name: "rollup reads default to live writes", reads: "true", live: "", wantReads: true, wantWrites: true},
		{name: "raw reads default to live writes off", reads: "false", live: "", wantReads: false, wantWrites: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Setenv("DASHBOARD_USE_ROLLUPS", tt.reads)
			if tt.live == "" {
				t.Setenv("LIVE_ROLLUPS_ENABLED", "")
			} else {
				t.Setenv("LIVE_ROLLUPS_ENABLED", tt.live)
			}
			cfg := Load()
			if cfg.DashboardUseRollups != tt.wantReads {
				t.Errorf("DashboardUseRollups = %v, want %v", cfg.DashboardUseRollups, tt.wantReads)
			}
			if cfg.LiveRollupsEnabled != tt.wantWrites {
				t.Errorf("LiveRollupsEnabled = %v, want %v", cfg.LiveRollupsEnabled, tt.wantWrites)
			}
		})
	}
}

func TestQuotaEnforcementDefaultsEnabled(t *testing.T) {
	os.Unsetenv("QUOTA_ENFORCEMENT_ENABLED")
	if cfg := Load(); !cfg.QuotaEnforcementEnabled {
		t.Fatal("quota enforcement must default enabled for the safety net")
	}
	t.Setenv("QUOTA_ENFORCEMENT_ENABLED", "true")
	if cfg := Load(); !cfg.QuotaEnforcementEnabled {
		t.Fatal("explicit quota enforcement enablement was ignored")
	}
}

func TestPartnerAPISecretsLoadFromEnvironment(t *testing.T) {
	t.Setenv("USAGE_REPORT_API_SECRET", "usage")
	t.Setenv("MODEL_POLICY_API_SECRET", "policy")
	t.Setenv("USER_MANAGEMENT_API_SECRET", "users")
	t.Setenv("MODEL_CATALOG_API_SECRET", "catalog")
	cfg := Load()
	if cfg.UsageReportAPISecret != "usage" || cfg.ModelPolicyAPISecret != "policy" ||
		cfg.UserManagementAPISecret != "users" || cfg.ModelCatalogAPISecret != "catalog" {
		t.Fatalf("partner API secrets did not load from environment")
	}
}

func TestPartnerAPIAdditionalSecretsLoadFromEnvironment(t *testing.T) {
	t.Setenv("USAGE_REPORT_API_SECRET", "legacy-usage")
	t.Setenv("USAGE_REPORT_API_SECRET_AIR", "air-usage")
	t.Setenv("USAGE_REPORT_API_SECRET_AIBT", "aibt-usage")
	t.Setenv("MODEL_POLICY_API_SECRET", "legacy-policy")
	t.Setenv("MODEL_POLICY_API_SECRET_AIBT", "aibt-policy")
	t.Setenv("MODEL_CATALOG_API_SECRET", "legacy-catalog")
	t.Setenv("MODEL_CATALOG_API_SECRET_AIBT", "aibt-catalog")
	cfg := Load()
	wantUsage := []string{"legacy-usage", "air-usage", "aibt-usage"}
	wantPolicy := []string{"legacy-policy", "aibt-policy"}
	wantCatalog := []string{"legacy-catalog", "aibt-catalog"}
	if !reflect.DeepEqual(cfg.UsageReportAPISecrets, wantUsage) ||
		!reflect.DeepEqual(cfg.ModelPolicyAPISecrets, wantPolicy) ||
		!reflect.DeepEqual(cfg.ModelCatalogAPISecrets, wantCatalog) {
		t.Fatalf("additional partner API secrets loaded incorrectly: usage=%v policy=%v catalog=%v", cfg.UsageReportAPISecrets, cfg.ModelPolicyAPISecrets, cfg.ModelCatalogAPISecrets)
	}
}

func TestOIDCIsDisabledByDefaultAndLoadsConfiguration(t *testing.T) {
	for _, key := range []string{"OIDC_ENABLED", "OIDC_CLAIMS_DEBUG", "OIDC_DEVELOPMENT_MODE", "OIDC_TEST_LOGIN", "OIDC_ISSUER_URL", "OIDC_CLIENT_ID", "OIDC_CLIENT_SECRET", "OIDC_REDIRECT_URL", "OIDC_SCOPES"} {
		t.Setenv(key, "")
	}
	cfg := Load()
	if cfg.OIDC.Enabled || cfg.OIDC.EnabledAndConfigured() {
		t.Fatal("OIDC must be disabled and unconfigured by default")
	}
	t.Setenv("OIDC_ENABLED", "true")
	t.Setenv("OIDC_ISSUER_URL", "https://issuer.example")
	t.Setenv("OIDC_CLIENT_ID", "client")
	t.Setenv("OIDC_CLIENT_SECRET", "secret")
	t.Setenv("OIDC_REDIRECT_URL", "https://dashboard.example/oauth/callback")
	t.Setenv("OIDC_SCOPES", "openid profile email groups")
	t.Setenv("OIDC_DEVELOPMENT_MODE", "true")
	cfg = Load()
	if !cfg.OIDC.EnabledAndConfigured() {
		t.Fatal("complete OIDC configuration was not recognized")
	}
	if !reflect.DeepEqual(cfg.OIDC.Scopes, []string{"openid", "profile", "email", "groups"}) {
		t.Fatalf("OIDC scopes = %v", cfg.OIDC.Scopes)
	}
	if !cfg.OIDC.DevelopmentMode {
		t.Fatal("OIDC_DEVELOPMENT_MODE=true was not loaded")
	}
}

// DB pool envs control database/sql pool sizing. Unset values must fall
// back to the defaults that lift metering off the 5s gateway deadline
// under distinct-user bursts; set values must win.
func TestDBPoolEnv(t *testing.T) {
	os.Unsetenv("DB_MAX_OPEN_CONNS")
	os.Unsetenv("DB_MAX_IDLE_CONNS")
	os.Unsetenv("DB_CONN_MAX_LIFETIME_SECONDS")
	cfg := Load()
	if cfg.DBMaxOpenConns != 50 {
		t.Errorf("DBMaxOpenConns default = %d, want 50", cfg.DBMaxOpenConns)
	}
	if cfg.DBMaxIdleConns != 10 {
		t.Errorf("DBMaxIdleConns default = %d, want 10", cfg.DBMaxIdleConns)
	}
	if cfg.DBConnMaxLifetimeSeconds != 14400 {
		t.Errorf("DBConnMaxLifetimeSeconds default = %d, want 14400", cfg.DBConnMaxLifetimeSeconds)
	}
	t.Setenv("DB_MAX_OPEN_CONNS", "37")
	t.Setenv("DB_MAX_IDLE_CONNS", "9")
	t.Setenv("DB_CONN_MAX_LIFETIME_SECONDS", "3600")
	cfg = Load()
	if cfg.DBMaxOpenConns != 37 || cfg.DBMaxIdleConns != 9 || cfg.DBConnMaxLifetimeSeconds != 3600 {
		t.Errorf("DB pool env overrides not honored: %+v", cfg)
	}
}

func TestParseMeteringMode(t *testing.T) {
	cases := []struct {
		raw     string
		want    MeteringMode
		wantErr bool
	}{
		{"", ModeAll, false},
		{"all", ModeAll, false},
		{"API", ModeAPI, false},
		{" rollup ", ModeRollup, false},
		{"rolup", "", true},
		{"core", "", true},
	}
	for _, tc := range cases {
		got, err := ParseMeteringMode(tc.raw)
		if tc.wantErr {
			if err == nil {
				t.Errorf("ParseMeteringMode(%q) = %q, want error", tc.raw, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("ParseMeteringMode(%q) = %q, %v; want %q", tc.raw, got, err, tc.want)
		}
	}
}

func TestMeteringModeWorkloads(t *testing.T) {
	cases := []struct {
		mode        MeteringMode
		api         bool
		maintenance bool
	}{
		{ModeAll, true, true},
		{ModeAPI, true, false},
		{ModeRollup, false, true},
		{"", true, true},
	}
	for _, tc := range cases {
		if got := tc.mode.ServesAPIRoutes(); got != tc.api {
			t.Errorf("%q.ServesAPIRoutes() = %v, want %v", tc.mode, got, tc.api)
		}
		if got := tc.mode.RunsMaintenance(); got != tc.maintenance {
			t.Errorf("%q.RunsMaintenance() = %v, want %v", tc.mode, got, tc.maintenance)
		}
	}
}

func TestValidateRejectsInvalidMeteringMode(t *testing.T) {
	t.Setenv("METERING_MODE", "rolup")
	cfg := Load()
	if err := cfg.Validate(); err == nil {
		t.Fatal("Validate() accepted an invalid METERING_MODE")
	}
	if cfg.MeteringMode.ServesAPIRoutes() || cfg.MeteringMode.RunsMaintenance() {
		t.Errorf("invalid mode %q must not silently enable a workload", cfg.MeteringMode)
	}

	t.Setenv("METERING_MODE", "api")
	cfg = Load()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate() rejected api: %v", err)
	}
	if !cfg.MeteringMode.ServesAPIRoutes() || cfg.MeteringMode.RunsMaintenance() {
		t.Errorf("api mode workloads = api:%v maintenance:%v, want true/false",
			cfg.MeteringMode.ServesAPIRoutes(), cfg.MeteringMode.RunsMaintenance())
	}
}

func TestQosKeyAliasConfiguration(t *testing.T) {
	keys := []string{"QOS_KEY_ALIAS_PREMIUM", "QOS_KEY_ALIAS_MAIN", "QOS_KEY_ALIAS_RATELIMIT"}
	for _, key := range keys {
		unsetEnv(t, key)
	}
	cfg := Load()
	if cfg.QosKeyAliasPremium != "premium" || cfg.QosKeyAliasMain != "main" || cfg.QosKeyAliasRatelimit != "main" {
		t.Fatalf("alias defaults = %q/%q/%q, want premium/main/main",
			cfg.QosKeyAliasPremium, cfg.QosKeyAliasMain, cfg.QosKeyAliasRatelimit)
	}

	t.Setenv("QOS_KEY_ALIAS_PREMIUM", "premium-key")
	t.Setenv("QOS_KEY_ALIAS_MAIN", "main-key")
	t.Setenv("QOS_KEY_ALIAS_RATELIMIT", "ratelimit-key")
	cfg = Load()
	if cfg.QosKeyAliasPremium != "premium-key" || cfg.QosKeyAliasMain != "main-key" || cfg.QosKeyAliasRatelimit != "ratelimit-key" {
		t.Fatalf("alias overrides = %q/%q/%q, want premium-key/main-key/ratelimit-key",
			cfg.QosKeyAliasPremium, cfg.QosKeyAliasMain, cfg.QosKeyAliasRatelimit)
	}
}

func TestValidateRejectsInvalidModelAccessEnforcement(t *testing.T) {
	t.Setenv("MODEL_ACCESS_ENFORCEMENT", "enforc")
	if err := Load().Validate(); err == nil {
		t.Fatal("Validate() accepted an invalid MODEL_ACCESS_ENFORCEMENT")
	}
	for _, mode := range []string{"off", "observe", "enforce", "ENFORCE"} {
		t.Setenv("MODEL_ACCESS_ENFORCEMENT", mode)
		if err := Load().Validate(); err != nil {
			t.Fatalf("Validate() rejected %q: %v", mode, err)
		}
	}
}

// MONTHLY_TOKEN_QUOTA is the one setting where a non-positive value is
// meaningful: 0 disables the token gate instead of asking for a zero-token
// budget. It is loaded through envFloatAllowNonPositive for that reason; the
// positivity guard in envFloat stays for every other float setting.
func TestMonthlyTokenQuotaNonPositiveDisablesGate(t *testing.T) {
	for _, raw := range []string{"0", "0.0"} {
		t.Setenv("MONTHLY_TOKEN_QUOTA", raw)
		if got := Load().MonthlyTokenQuota; got != 0 {
			t.Fatalf("MONTHLY_TOKEN_QUOTA=%q loaded as %v, want 0 (unlimited)", raw, got)
		}
	}
	// Negatives are rejected for safety (typo shouldn't lift net) → fallback.
	for _, raw := range []string{"-1", "-0.5"} {
		t.Setenv("MONTHLY_TOKEN_QUOTA", raw)
		if got := Load().MonthlyTokenQuota; got != DefaultMonthlyTokenQuota {
			t.Fatalf("MONTHLY_TOKEN_QUOTA=%q loaded as %v, want default %v", raw, got, DefaultMonthlyTokenQuota)
		}
	}

	// An explicit large value must still survive verbatim: this is the knob
	// production actually sets.
	t.Setenv("MONTHLY_TOKEN_QUOTA", "2500000000000")
	if got, want := Load().MonthlyTokenQuota, float64(2_500_000_000_000); got != want {
		t.Fatalf("explicit quota = %v, want %v", got, want)
	}

	// Unset and unparsable values keep the documented default so a typo can
	// never silently lift the safety net.
	unsetEnv(t, "MONTHLY_TOKEN_QUOTA")
	if got := Load().MonthlyTokenQuota; got != DefaultMonthlyTokenQuota {
		t.Fatalf("unset quota = %v, want default %v", got, DefaultMonthlyTokenQuota)
	}
	for _, raw := range []string{"", "2.5T", "lots"} {
		t.Setenv("MONTHLY_TOKEN_QUOTA", raw)
		if got := Load().MonthlyTokenQuota; got != DefaultMonthlyTokenQuota {
			t.Fatalf("MONTHLY_TOKEN_QUOTA=%q loaded as %v, want default %v", raw, got, DefaultMonthlyTokenQuota)
		}
	}
}

// envFloat's positivity guard is load-bearing for the settings that still use
// it (QOS_CACHE_READ_WEIGHT today), so it is pinned here: the monthly quota
// deliberately opts out via envFloatAllowNonPositive, and the two must not
// drift into each other. Values are not trimmed, which is why a padded input
// falls back rather than parsing.
func TestEnvFloatRejectsNonPositive(t *testing.T) {
	const key = "PRICETAG_ENVFLOAT_PROBE"
	const fallback = 0.05
	cases := []struct {
		raw  string
		want float64
	}{
		{"0.5", 0.5},
		{"0", fallback},
		{"-1", fallback},
		{"", fallback},
		{"abc", fallback},
		{" 0.5 ", fallback},
	}
	for _, c := range cases {
		t.Setenv(key, c.raw)
		if got := envFloat(key, fallback); got != c.want {
			t.Errorf("envFloat(%q) = %v, want %v", c.raw, got, c.want)
		}
	}
	unsetEnv(t, key)
	if got := envFloat(key, fallback); got != fallback {
		t.Errorf("envFloat(unset) = %v, want fallback %v", got, fallback)
	}

	// Only 0 is special via this helper; negatives fall back (safety net).
	for _, c := range []struct {
		raw  string
		want float64
	}{
		{"0.5", 0.5},
		{"0", 0},
		{"-1", fallback},
		{"", fallback},
		{"abc", fallback},
		{" 0.5 ", fallback},
	} {
		t.Setenv(key, c.raw)
		if got := envFloatAllowNonPositive(key, fallback); got != c.want {
			t.Errorf("envFloatAllowNonPositive(%q) = %v, want %v", c.raw, got, c.want)
		}
	}
}

func TestKeyLoginDefaultsToSSOOnly(t *testing.T) {
	t.Setenv("OIDC_ENABLED", "true")
	t.Setenv("KEY_LOGIN_ENABLED", "")
	if Load().KeyLoginEnabled {
		t.Fatal("key login must default off when OIDC is enabled")
	}
	t.Setenv("OIDC_ENABLED", "false")
	if !Load().KeyLoginEnabled {
		t.Fatal("key login must default on when OIDC is disabled")
	}
	t.Setenv("OIDC_ENABLED", "true")
	t.Setenv("KEY_LOGIN_ENABLED", "true")
	if !Load().KeyLoginEnabled {
		t.Fatal("KEY_LOGIN_ENABLED=true must override the default")
	}
}

func TestM2MAuthAndLoginValidatorDefaults(t *testing.T) {
	t.Setenv("M2M_AUTH_REQUIRED", "")
	t.Setenv("M2M_SHARED_SECRET", "")
	t.Setenv("MAAS_VALIDATE_URL", "")
	t.Setenv("MAAS_VALIDATE_ALLOW_HTTP", "")
	cfg := Load()
	if !cfg.M2MAuthRequired {
		t.Fatal("M2M authentication must default to required")
	}
	if !strings.HasPrefix(cfg.MaaSValidateURL, "https://") {
		t.Fatalf("login validator must default to https, got %q", cfg.MaaSValidateURL)
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("default configuration must validate: %v", err)
	}

	// Plaintext to a non-loopback host is refused unless explicitly allowed.
	t.Setenv("MAAS_VALIDATE_URL", "http://maas-api:8080/internal/v1/api-keys/validate")
	cfg = Load()
	if err := cfg.Validate(); err == nil {
		t.Fatal("plaintext login validator must be rejected")
	}
	t.Setenv("MAAS_VALIDATE_ALLOW_HTTP", "true")
	cfg = Load()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("explicit development opt-in must allow plaintext: %v", err)
	}

	// A loopback validator is allowed for local development and tests.
	t.Setenv("MAAS_VALIDATE_ALLOW_HTTP", "")
	t.Setenv("MAAS_VALIDATE_URL", "http://127.0.0.1:8080/internal/v1/api-keys/validate")
	cfg = Load()
	if err := cfg.Validate(); err != nil {
		t.Fatalf("loopback validator must be allowed: %v", err)
	}

	// Explicitly disabling M2M auth remains possible for local development.
	t.Setenv("M2M_AUTH_REQUIRED", "false")
	cfg = Load()
	if cfg.M2MAuthRequired {
		t.Fatal("explicit M2M_AUTH_REQUIRED=false must be honoured")
	}
}

func TestModelCatalogSourceConfiguration(t *testing.T) {
	for _, tc := range []struct {
		name, source, mode, path, overlay, fallback string
		wantError                                   bool
	}{
		{name: "default Kubernetes even when file is present", mode: "standalone", path: "models.json"},
		{name: "explicit Kubernetes", source: "kubernetes", overlay: "overlay"},
		{name: "standalone file", source: "standalone-file", mode: "standalone", path: "models.json"},
		{name: "blank path", source: "standalone-file", mode: "standalone", path: " ", wantError: true},
		{name: "wrong mode", source: "standalone-file", mode: "cluster", path: "models.json", wantError: true},
		{name: "conflicting adapter", source: "standalone-file", mode: "standalone", path: "models.json", overlay: "overlay", wantError: true},
		{name: "conflicting fallback group", source: "standalone-file", mode: "standalone", path: "models.json", fallback: "group", wantError: true},
		{name: "unknown source", source: "other", wantError: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("MODEL_CATALOG_SOURCE", tc.source)
			t.Setenv("DEPLOYMENT_MODE", tc.mode)
			t.Setenv("GATEWAY_MODELS_FILE", tc.path)
			t.Setenv("ROUTING_OVERLAY_CONFIGMAPS", tc.overlay)
			t.Setenv("MODEL_CRD_FALLBACK_GROUP", tc.fallback)
			if tc.mode == "standalone" {
				t.Setenv("MANAGEMENT_API_SECRET", "synthetic-management")
				t.Setenv("MANAGEMENT_PUBLIC_ORIGIN", "https://gateway.example")
			} else {
				t.Setenv("MANAGEMENT_API_SECRET", "")
			}
			cfg := Load()
			if err := cfg.Validate(); (err != nil) != tc.wantError {
				t.Fatalf("Validate() = %v, want error %t", err, tc.wantError)
			}
		})
	}
}
