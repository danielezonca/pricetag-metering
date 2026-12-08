package handler

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"regexp"
	"strings"
	"unicode/utf8"

	"github.com/redhat-et/pricetag-metering/internal/k8s"
)

const maxGatewayCatalogBytes = 1 << 20

type gatewayModel struct {
	ID       string `json:"id"`
	Model    string `json:"model"`
	Provider string `json:"provider"`
}

func decodeGatewayModels(r io.Reader) ([]gatewayModel, error) {
	var models []gatewayModel
	decoder := json.NewDecoder(r)
	if decoder.Decode(&models) != nil || decoder.Decode(new(any)) != io.EOF {
		return nil, errors.New("invalid gateway catalog")
	}
	return models, nil
}

func (m gatewayModel) validAdminModel() bool {
	return strings.TrimSpace(m.ID) != "" && strings.TrimSpace(m.Model) != "" &&
		strings.TrimSpace(m.Provider) != "" && len(m.Model) <= 256
}

// Match Mini's model ID and logical provider rules at the input boundary.
var (
	gatewayModelID       = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._:/-]{0,199}$")
	gatewayProvider      = regexp.MustCompile("^[a-z][a-z0-9-]{0,31}$")
	errStandaloneCatalog = errors.New("standalone model catalog unavailable")
)

func listStandaloneModels(path string) ([]k8s.ModelInfo, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maxGatewayCatalogBytes {
		return nil, errStandaloneCatalog
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errStandaloneCatalog
	}
	defer file.Close()
	payload, err := io.ReadAll(io.LimitReader(file, maxGatewayCatalogBytes+1))
	if err != nil || len(payload) > maxGatewayCatalogBytes || !utf8.Valid(payload) {
		return nil, errStandaloneCatalog
	}
	configured, err := decodeGatewayModels(bytes.NewReader(payload))
	if err != nil || configured == nil {
		return nil, errStandaloneCatalog
	}
	models := make([]k8s.ModelInfo, 0, len(configured))
	seen := make(map[string]bool, len(configured))
	for _, m := range configured {
		if !gatewayModelID.MatchString(m.ID) || !gatewayModelID.MatchString(m.Model) ||
			!gatewayProvider.MatchString(m.Provider) || seen[m.ID] {
			return nil, errStandaloneCatalog
		}
		seen[m.ID] = true
		// Match Helm's configured catalog. The admin endpoint separately reports
		// the actual upstream target from the same file.
		models = append(models, k8s.ModelInfo{
			Name: m.ID, Provider: m.Provider,
			ProviderRefs: []k8s.ProviderRef{{ProviderName: m.Provider, TargetModel: m.ID, Weight: 1}},
		})
	}
	return models, nil
}
