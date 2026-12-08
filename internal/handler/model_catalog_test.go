package handler

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/redhat-et/pricetag-metering/internal/config"
	"github.com/redhat-et/pricetag-metering/internal/k8s"
)

func TestModelCatalogRequiresGETAndConfiguredAdapter(t *testing.T) {
	h := NewModelCatalogHandler(nil, config.Config{})
	for _, method := range []string{http.MethodPost, http.MethodPut} {
		rec := httptest.NewRecorder()
		h.Handle(rec, httptest.NewRequest(method, "/api/v1/models", nil))
		if rec.Code != http.StatusMethodNotAllowed {
			t.Fatalf("%s status = %d, want 405", method, rec.Code)
		}
	}
	rec := httptest.NewRecorder()
	h.Handle(rec, httptest.NewRequest(http.MethodGet, "/api/v1/models", nil))
	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("GET without adapter status = %d, want 503", rec.Code)
	}
}

func TestKubernetesGlobalCatalogIgnoresReadableStandaloneFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "models.json")
	if err := os.WriteFile(path, []byte("[]"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := config.Config{
		DeploymentMode:    config.DeploymentModeStandalone,
		GatewayModelsFile: path,
		Kubernetes:        config.Kubernetes{ModelGroup: "example.test"},
	}
	h := NewModelCatalogHandler(nil, cfg)
	assertStatus := func(want int) *httptest.ResponseRecorder {
		t.Helper()
		rec := httptest.NewRecorder()
		h.Handle(rec, httptest.NewRequest(http.MethodGet, "/api/v1/models", nil))
		if rec.Code != want {
			t.Fatalf("got %d, want %d", rec.Code, want)
		}
		return rec
	}
	assertStatus(503)
	h.listModels = func(context.Context) ([]k8s.ModelInfo, error) {
		return nil, errors.New("synthetic Kubernetes lookup failure")
	}
	assertStatus(503)
	refs := []k8s.ProviderRef{
		{ProviderName: "primary", TargetModel: "target-1", APIFormat: "openai", Weight: 3},
		{ProviderName: "second", TargetModel: "target-2", APIFormat: "anthropic", Weight: 2},
	}
	h.listModels = func(context.Context) ([]k8s.ModelInfo, error) {
		return []k8s.ModelInfo{{Name: "alias", Provider: "owner", ProviderRefs: refs}}, nil
	}
	var response modelCatalogResponse
	if err := json.Unmarshal(assertStatus(200).Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if len(response.Data) != 1 || response.Data[0].ID != "alias" || response.Data[0].OwnedBy != "owner" ||
		len(response.Data[0].ProviderRefs) != 2 || response.Data[0].ProviderRefs[0] != refs[0] || response.Data[0].ProviderRefs[1] != refs[1] {
		t.Fatalf("Kubernetes metadata changed: %+v", response)
	}
}
