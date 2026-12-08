package handler

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/redhat-et/pricetag-metering/internal/config"
)

func TestStandaloneGlobalCatalogContract(t *testing.T) {
	path := filepath.Join(t.TempDir(), "models.json")
	cfg := config.Config{
		DeploymentMode:     config.DeploymentModeStandalone,
		ModelCatalogSource: config.ModelCatalogStandaloneFile,
		GatewayModelsFile:  path,
	}
	h := RequirePartnerAPIAuthAny([]string{"catalog-fixture"}, NewModelCatalogHandler(nil, cfg).Handle)
	request := func(token string, wantStatus int) string {
		t.Helper()
		recorder := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/models", nil)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		h(recorder, req)
		if recorder.Code != wantStatus || recorder.Header().Get("Cache-Control") != "no-store" {
			t.Fatalf("status/cache = %d/%q, want %d/no-store", recorder.Code, recorder.Header().Get("Cache-Control"), wantStatus)
		}
		return strings.TrimSpace(recorder.Body.String())
	}
	write := func(body string) {
		t.Helper()
		replacement := path + ".new"
		if err := os.WriteFile(replacement, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(replacement, path); err != nil {
			t.Fatal(err)
		}
	}
	rows, err := os.ReadFile("testdata/standalone-g3/models.json")
	if err != nil {
		t.Fatal(err)
	}
	expected, err := os.ReadFile("testdata/standalone-g3/helm-models.json")
	if err != nil {
		t.Fatal(err)
	}
	write(string(rows))
	var want modelCatalogResponse
	if err := json.Unmarshal(expected, &want); err != nil {
		t.Fatal(err)
	}
	wire, err := json.Marshal(want)
	if err != nil {
		t.Fatal(err)
	}
	if got := request("catalog-fixture", 200); got != string(wire) {
		t.Fatalf("G.3 contract mismatch: %s", got)
	}

	const row = `{"id":"custom/alias","model":"hidden-target","provider":"custom","secret":"synthetic-hidden"}`
	write("[" + row + "]")
	request("", 401)
	request("usage-fixture", 401)
	if got := request("catalog-fixture", 200); got != `{"object":"list","data":[{"id":"custom/alias","owned_by":"custom","provider_refs":[{"providerName":"custom","targetModel":"custom/alias","apiFormat":"","weight":1}]}]}` {
		t.Fatalf("compatibility response = %s", got)
	}

	// Read on every request, including Mini-style atomic replacements and restoration.
	write("[]")
	if got := request("catalog-fixture", 200); got != `{"object":"list","data":[]}` {
		t.Fatalf("empty catalog = %s", got)
	}
	write("[" + row + "]")
	request("catalog-fixture", 200)
	for _, test := range []struct{ name, json string }{
		{"duplicate", "[" + row + "," + row + "]"},
		{"malformed", "["},
		{"null", "null"},
		{"null row", "[null]"},
		{"wrong shape", "{}"},
		{"trailing JSON", "[] []"},
		{"bad encoding", "[{\"unknown\":\"\xff\"}]"},
		{"oversized", "[]" + strings.Repeat(" ", 1<<20)},
		{"missing ID", `[{"model":"target","provider":"custom"}]`},
		{"blank ID", "[" + strings.Replace(row, "custom/alias", " ", 1) + "]"},
		{"invalid ID", "[" + strings.Replace(row, "custom/alias", "bad id", 1) + "]"},
		{"invalid provider", "[" + strings.Replace(row, `"provider":"custom"`, `"provider":"https://internal.invalid"`, 1) + "]"},
	} {
		t.Run(test.name, func(t *testing.T) {
			write(test.json)
			if got := request("catalog-fixture", 503); got != "model catalog unavailable" {
				t.Fatalf("unavailable response = %q", got)
			}
		})
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	request("catalog-fixture", 503)
	if err := os.Mkdir(path, 0700); err != nil {
		t.Fatal(err)
	}
	request("catalog-fixture", 503)
}
