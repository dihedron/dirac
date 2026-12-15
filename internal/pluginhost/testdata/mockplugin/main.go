package main

import (
	"context"
	"os"
	"strings"

	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

type mockScanner struct{}

func (m *mockScanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:                   "mock",
		Name:                 "diraq-scanner-mock",
		Version:              "0.1.0",
		Description:          "Mock scanner for pluginhost tests",
		Extensions:           []string{".mock"},
		RequiresContentMatch: true,
		Capabilities:         []string{"test"},
	}, nil
}

func (m *mockScanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	matched := strings.HasSuffix(req.GetRelativePath(), ".mock")
	return &scannerv1.MatchResponse{Matched: matched, Reason: "suffix check"}, nil
}

func (m *mockScanner) Scan(_ context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	body := string(req.GetContent())
	if strings.Contains(body, "CRASH_NOW") {
		os.Exit(42)
	}
	if strings.Contains(body, "CHECK_ENV") {
		var leaked []string
		for _, kv := range os.Environ() {
			for _, prefix := range []string{"AWS_", "VAULT_TOKEN=", "TF_VAR_"} {
				if strings.HasPrefix(kv, prefix) {
					leaked = append(leaked, kv)
				}
			}
		}
		return &scannerv1.ScanResponse{
			Assets: []*scannerv1.CryptoAsset{
				{
					LocalId:   "env-check",
					Name:      "ENV_REPORT",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Attributes: map[string]string{
						"diraq:leaked": strings.Join(leaked, ","),
					},
				},
			},
		}, nil
	}
	return &scannerv1.ScanResponse{
		Assets: []*scannerv1.CryptoAsset{
			{
				LocalId:   "a1",
				Name:      "AES-256-GCM",
				AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
				Properties: &scannerv1.CryptoAsset_Algorithm{
					Algorithm: &scannerv1.AlgorithmProperties{
						Primitive:              "ae",
						AlgorithmFamily:        "AES",
						ParameterSetIdentifier: "256",
						Mode:                   "gcm",
					},
				},
				Occurrences: []*scannerv1.Occurrence{
					{Location: req.GetRelativePath(), Line: 1, Symbol: "mock.asset"},
				},
				Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
			},
		},
	}, nil
}

func (m *mockScanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

func main() {
	pluginapi.Serve(&mockScanner{})
}
