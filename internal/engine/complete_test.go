package engine_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/dirac/internal/engine"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

func goScanner() *fakeScanner {
	return &fakeScanner{meta: &scannerv1.DescribeResponse{Id: "fake", Name: "fake", Extensions: []string{".go"}}}
}

func TestCancelledScanIsAnError(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a.go", "b.go", "c.go"} {
		writeFile(t, root, n, []byte("package p\n"))
	}
	ctx, cancel := context.WithCancel(context.Background())
	sc := goScanner()
	sc.scanFn = func(*scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
		cancel()
		return &scannerv1.ScanResponse{}, nil
	}
	res, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{sc}, Concurrency: 1, Logger: discardLogger()}).Run(ctx, []string{root})
	if !errors.Is(err, context.Canceled) || res != nil {
		t.Fatalf("Run = %v, %v; want context.Canceled and no result", res, err)
	}
}

func TestDeterministicWhateverTheFinishOrder(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"a.go", "b.go", "c.go", "d.go"} {
		writeFile(t, root, n, []byte("package p\n"))
	}
	run := func(slow string) []byte {
		sc := goScanner()
		sc.scanFn = func(req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
			p := req.GetRelativePath()
			if strings.HasPrefix(p, slow) {
				time.Sleep(20 * time.Millisecond)
			}
			// the same key everywhere: the first result merged names it
			return &scannerv1.ScanResponse{Assets: []*scannerv1.CryptoAsset{{
				LocalId:     "k",
				Name:        "key in " + p,
				AssetType:   scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
				Properties:  &scannerv1.CryptoAsset_Material{Material: &scannerv1.RelatedCryptoMaterialProperties{Type: "public-key", Id: "same"}},
				Occurrences: []*scannerv1.Occurrence{{Location: p}},
			}}}, nil
		}
		res, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{sc}, Concurrency: 4, Deterministic: true, Logger: discardLogger()}).Run(context.Background(), []string{root})
		if err != nil {
			t.Fatal(err)
		}
		return res.CBOM
	}
	if a, b := run("a"), run("d"); !bytes.Equal(a, b) {
		t.Errorf("output depends on the finish order:\n%s\n%s", a, b)
	}
}
