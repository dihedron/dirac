package cbom_test

import (
	"fmt"
	"testing"

	"github.com/dihedron/diraq/internal/cbom"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

func benchmarkBuilder(b *testing.B, count int) {
	results := make([]cbom.ScannerResult, 0, count)
	for i := 0; i < count; i++ {
		results = append(results, cbom.ScannerResult{
			ScannerID:      "go-sources",
			ScannerName:    "diraq-scanner-go-sources",
			ScannerVersion: "0.1.0",
			Response: &scannerv1.ScanResponse{
				Assets: []*scannerv1.CryptoAsset{
					{
						LocalId:   fmt.Sprintf("a-%d", i),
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
							{Location: fmt.Sprintf("pkg/file%d.go", i%200), Line: uint32(i + 1), Symbol: "seal"},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
					},
				},
			},
		})
	}

	b.ResetTimer()
	for range b.N {
		builder := cbom.NewBuilder(cbom.Options{
			TargetName:    "bench-repo",
			DiraqVersion:  "0.1.0",
			FilesScanned:  count,
			Deterministic: true,
			Pretty:        false,
		})
		for _, r := range results {
			builder.AddResult(r)
		}
		if _, err := builder.EncodeJSON(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkBuilder1k(b *testing.B)  { benchmarkBuilder(b, 1_000) }
func BenchmarkBuilder10k(b *testing.B) { benchmarkBuilder(b, 10_000) }
func BenchmarkBuilder50k(b *testing.B) { benchmarkBuilder(b, 50_000) }
