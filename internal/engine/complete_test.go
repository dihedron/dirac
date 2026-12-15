package engine_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/diraq/internal/engine"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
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

func TestFailuresAreCountedAndOnlyScannedFilesReported(t *testing.T) {
	root := t.TempDir()
	for _, n := range []string{"bad.go", "good.go", "nomatch.go", "x.txt", "y.txt"} {
		writeFile(t, root, n, []byte("package p\n"))
	}
	sc := goScanner()
	sc.meta.RequiresContentMatch = true
	sc.matchFn = func(req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
		if req.GetRelativePath() == "nomatch.go" {
			return nil, errors.New("match broke")
		}
		return &scannerv1.MatchResponse{Matched: true}, nil
	}
	sc.scanFn = func(req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
		resp := &scannerv1.ScanResponse{}
		if req.GetRelativePath() == "bad.go" {
			resp.Diagnostics = []*scannerv1.Diagnostic{{Severity: scannerv1.Severity_SEVERITY_ERROR, Code: "PARSE_ERROR", Message: "bad", Location: "bad.go"}}
		}
		return resp, nil
	}
	cfg := engine.Config{Scanners: []engine.ScannerClient{sc}, Logger: discardLogger()}
	res, err := engine.New(cfg).Run(context.Background(), []string{root})
	if err != nil {
		t.Fatal(err)
	}
	if res.FilesScanned != 2 || res.FilesErrored != 2 {
		t.Errorf("scanned %d, errored %d; want 2 and 2", res.FilesScanned, res.FilesErrored)
	}
	cfg.FailOnError = true
	if _, err := engine.New(cfg).Run(context.Background(), []string{root}); err == nil {
		t.Error("--fail-on-error accepted a scan with failures")
	}
}

func TestJSONMatchSeesTheWholeFile(t *testing.T) {
	root := t.TempDir()
	body := []byte(`{"pad":"` + strings.Repeat("a ", 9000) + `","lineage":"x"}`)
	writeFile(t, root, "big.tfstate", body)
	writeFile(t, root, "big.json", body)
	sc := &fakeScanner{meta: &scannerv1.DescribeResponse{Id: "fake", Name: "fake", Extensions: []string{".tfstate", ".json"}, RequiresContentMatch: true}}
	sc.matchFn = func(req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
		return &scannerv1.MatchResponse{Matched: bytes.Contains(req.GetHeaderSample(), []byte(`"lineage"`))}, nil
	}
	res, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{sc}, Logger: discardLogger()}).Run(context.Background(), []string{root})
	if err != nil || res.FilesScanned != 2 {
		t.Fatalf("scanned %+v, %v; want both files", res, err)
	}
}

func TestGlobRoutingIgnoresCaseAndSkipsOtherJSON(t *testing.T) {
	root := t.TempDir()
	planBody := []byte(`{"format_version":"1.2","planned_values":{}}`)
	writeFile(t, root, "plan.json", planBody)
	writeFile(t, root, "Main.TF.JSON", []byte(`{"resource":{}}`))
	writeFile(t, root, "package-lock.json", []byte(`{"lockfileVersion":3}`))

	hclMatchCalls := 0
	hcl := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:                   "terraform-hcl",
			Name:                 "diraq-scanner-terraform-hcl",
			Extensions:           []string{".tf", ".tfvars"},
			FilenameGlobs:        []string{"*.tf", "*.tfvars", "*.tf.json", "*.tfvars.json"},
			RequiresContentMatch: false,
		},
		matchFn: func(_ *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
			hclMatchCalls++
			return &scannerv1.MatchResponse{Matched: true}, nil
		},
	}

	var scannedPlan []byte
	plan := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:                   "terraform-plan",
			Name:                 "diraq-scanner-terraform-plan",
			Extensions:           []string{".json"},
			RequiresContentMatch: true,
		},
		matchFn: func(req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
			matched := bytes.Contains(req.GetHeaderSample(), []byte(`"planned_values"`))
			return &scannerv1.MatchResponse{Matched: matched}, nil
		},
		scanFn: func(req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
			scannedPlan = append([]byte(nil), req.GetContent()...)
			return &scannerv1.ScanResponse{}, nil
		},
	}

	res, err := engine.New(engine.Config{
		Scanners:    []engine.ScannerClient{hcl, plan},
		FailOnError: true,
		Logger:      discardLogger(),
	}).Run(context.Background(), []string{root})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if hclMatchCalls != 0 {
		t.Fatalf("hcl Match called %d times, want 0", hclMatchCalls)
	}
	if !slices.Equal(hcl.seenPaths, []string{"Main.TF.JSON"}) {
		t.Fatalf("hcl.seenPaths = %v, want [Main.TF.JSON]", hcl.seenPaths)
	}
	if !slices.Equal(plan.seenPaths, []string{"plan.json"}) {
		t.Fatalf("plan.seenPaths = %v, want [plan.json]", plan.seenPaths)
	}
	if !bytes.Equal(scannedPlan, planBody) {
		t.Fatalf("scanned plan bytes = %q, want %q", scannedPlan, planBody)
	}
	if res.FilesScanned != 2 {
		t.Fatalf("FilesScanned = %d, want 2", res.FilesScanned)
	}
}

func TestTargetsDoNotShareContext(t *testing.T) {
	// two projects of the same name, and a third one
	root := t.TempDir()
	writeFile(t, root, "one/infra/main.tf", []byte("a\n"))
	writeFile(t, root, "two/infra/variables.tf", []byte("b\n"))
	writeFile(t, root, "two/infra/main.tf", []byte("c\n"))
	sc := &fakeScanner{meta: &scannerv1.DescribeResponse{Id: "terraform-hcl", Name: "fake", Extensions: []string{".tf"}}}
	_, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{sc}, Logger: discardLogger()}).
		Run(context.Background(), []string{filepath.Join(root, "one", "infra"), filepath.Join(root, "two", "infra")})
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(sc.seenPaths)
	if want := []string{"infra-2/main.tf", "infra-2/variables.tf", "infra/main.tf"}; !slices.Equal(sc.seenPaths, want) {
		t.Errorf("paths %q, want %q", sc.seenPaths, want)
	}
	if got := sc.seenCtx["infra/main.tf"]; len(got) != 0 {
		t.Errorf("context of the first target came from the second: %q", got)
	}
}

func TestGoContextHoldsOnlyFilesWithConstants(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "a.go", []byte("package p\nfunc a() {}\n"))
	writeFile(t, root, "b.go", []byte("package p\nfunc b() {}\n"))
	writeFile(t, root, "c.go", []byte("package p\nconst bits = 2048\n"))
	sc := goScanner()
	sc.meta.Id = "go-sources"
	if _, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{sc}, Logger: discardLogger()}).Run(context.Background(), []string{root}); err != nil {
		t.Fatal(err)
	}
	if a, c := sc.seenCtx["a.go"], sc.seenCtx["c.go"]; !slices.Equal(a, []string{"c.go"}) || len(c) != 0 {
		t.Errorf("context of a.go %q, of c.go %q", a, c)
	}
}

// 1000 files of one package: the context sent with each must not grow with
// the number of files that declare no constant.
func BenchmarkGoFolder(b *testing.B) {
	root := b.TempDir()
	for i := range 1000 {
		p := filepath.Join(root, fmt.Sprintf("f%d.go", i))
		if err := os.WriteFile(p, []byte("package p\nfunc f() {}\n"), 0o600); err != nil {
			b.Fatal(err)
		}
	}
	sc := goScanner()
	sc.meta.Id = "go-sources"
	for b.Loop() {
		if _, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{sc}, Logger: discardLogger()}).Run(context.Background(), []string{root}); err != nil {
			b.Fatal(err)
		}
	}
}
