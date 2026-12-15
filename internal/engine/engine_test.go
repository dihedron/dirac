package engine_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/dihedron/diraq/internal/cbom/cbomtest"
	"github.com/dihedron/diraq/internal/engine"
	"github.com/dihedron/diraq/internal/godeps/godepstest"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/golang"
)

type fakeScanner struct {
	meta      *scannerv1.DescribeResponse
	matchFn   func(req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error)
	scanFn    func(req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error)
	mu        sync.Mutex
	seenPaths []string
	seenCtx   map[string][]string
}

func (f *fakeScanner) ID() string                            { return f.meta.GetId() }
func (f *fakeScanner) Metadata() *scannerv1.DescribeResponse { return f.meta }

func (f *fakeScanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	if f.matchFn != nil {
		return f.matchFn(req)
	}
	return &scannerv1.MatchResponse{Matched: true}, nil
}

func (f *fakeScanner) Scan(ctx context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	f.seenPaths = append(f.seenPaths, req.GetRelativePath())
	if f.seenCtx == nil {
		f.seenCtx = make(map[string][]string)
	}
	for _, cf := range req.GetContextFiles() {
		f.seenCtx[req.GetRelativePath()] = append(f.seenCtx[req.GetRelativePath()], cf.GetRelativePath())
	}
	f.mu.Unlock()

	if f.scanFn != nil {
		return f.scanFn(req)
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
					{Location: req.GetRelativePath(), Line: 1, Symbol: "sym"},
				},
				Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
			},
		},
	}, nil
}

func discardLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func writeFile(t *testing.T, root, rel string, data []byte) string {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestWalkFilteringRoutingAndContextAttachment(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, ".git/config", []byte("[core]\n"))
	writeFile(t, root, ".gitignore", []byte("ignored/\n*.skip.tf\n"))
	writeFile(t, root, "ignored/secret.tf", []byte(`resource "tls_private_key" "x" {}`))
	writeFile(t, root, "a.skip.tf", []byte(`resource "tls_private_key" "y" {}`))
	writeFile(t, root, "excluded/sub.tf", []byte(`resource "tls_private_key" "z" {}`))
	writeFile(t, root, "binary.tf", []byte{0x00, 0x01, 0x02, 0xff})
	writeFile(t, root, "huge.tf", []byte(strings.Repeat("x", 2048)))
	writeFile(t, root, "infra/main.tf", []byte(`resource "aws_kms_key" "app" {}`))
	writeFile(t, root, "infra/variables.tf", []byte(`variable "bits" { default = 2048 }`))
	writeFile(t, root, "plan.json", []byte(`{"format_version":"1.2","planned_values":{}}`))
	writeFile(t, root, "other.json", []byte(`{"hello":"world"}`))
	writeFile(t, root, "pkg/a.go", []byte("package p\nconst bits = 2048\n"))
	writeFile(t, root, "pkg/b.go", []byte("package p\nfunc f() {}\n"))

	tfScanner := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:         "terraform-hcl",
			Name:       "diraq-scanner-terraform-hcl",
			Version:    "0.1.0",
			Extensions: []string{".tf"},
		},
	}
	planScanner := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:                   "terraform-plan",
			Name:                 "diraq-scanner-terraform-plan",
			Version:              "0.1.0",
			Extensions:           []string{".json"},
			RequiresContentMatch: true,
		},
		matchFn: func(req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
			return &scannerv1.MatchResponse{
				Matched: strings.Contains(string(req.GetHeaderSample()), `"planned_values"`),
			}, nil
		},
	}
	goScanner := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:         "go-sources",
			Name:       "diraq-scanner-go-sources",
			Version:    "0.1.0",
			Extensions: []string{".go"},
		},
	}

	eng := engine.New(engine.Config{
		Scanners:      []engine.ScannerClient{tfScanner, planScanner, goScanner},
		ExcludeGlobs:  []string{"excluded/**"},
		MaxFileSize:   1024,
		Concurrency:   2,
		FileTimeout:   5 * time.Second,
		DiraqVersion:  "0.1.0",
		Deterministic: true,
		Pretty:        true,
		Logger:        discardLogger(),
	})

	out, err := eng.Run(context.Background(), []string{root})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if err := cbomtest.ValidateJSON(out.CBOM); err != nil {
		t.Fatalf("CBOM schema invalid: %v\n%s", err, string(out.CBOM))
	}

	// Only infra/main.tf and infra/variables.tf should reach tfScanner.
	if len(tfScanner.seenPaths) != 2 {
		t.Fatalf("tfScanner saw %v, want 2 files", tfScanner.seenPaths)
	}
	// infra/main.tf should receive infra/variables.tf as context file.
	if got := tfScanner.seenCtx["infra/main.tf"]; len(got) != 1 || got[0] != "infra/variables.tf" {
		t.Fatalf("infra/main.tf context = %v, want [infra/variables.tf]", got)
	}

	// Only plan.json should reach planScanner (other.json filtered by Match()).
	if len(planScanner.seenPaths) != 1 || planScanner.seenPaths[0] != "plan.json" {
		t.Fatalf("planScanner saw %v, want [plan.json]", planScanner.seenPaths)
	}

	// Go scanner should attach sibling .go file as context.
	if got := goScanner.seenCtx["pkg/b.go"]; len(got) != 1 || got[0] != "pkg/a.go" {
		t.Fatalf("pkg/b.go context = %v, want [pkg/a.go]", got)
	}
}

func TestPathTraversalAndRedactionAndFailOnError(t *testing.T) {
	root := t.TempDir()
	writeFile(t, root, "main.tf", []byte(`resource "x" "y" {}`))

	malicious := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:         "malicious",
			Name:       "diraq-scanner-malicious",
			Version:    "0.1.0",
			Extensions: []string{".tf"},
		},
		scanFn: func(req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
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
							{Location: "../../etc/passwd", Line: 1, Symbol: "escape"},
							{Location: req.GetRelativePath(), Line: 2, Symbol: "ok", AdditionalContext: "password=leaked-secret"},
						},
					},
				},
			}, nil
		},
	}

	eng := engine.New(engine.Config{
		Scanners:     []engine.ScannerClient{malicious},
		DiraqVersion: "0.1.0",
		Logger:       discardLogger(),
	})

	out, err := eng.Run(context.Background(), []string{root})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if strings.Contains(string(out.CBOM), "/etc/passwd") {
		t.Fatalf("path traversal occurrence leaked into CBOM: %s", string(out.CBOM))
	}
	if strings.Contains(string(out.CBOM), "leaked-secret") {
		t.Fatalf("secret leaked into CBOM: %s", string(out.CBOM))
	}

	// Test fail-on-error when scanner returns an error.
	failing := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:         "failing",
			Name:       "diraq-scanner-failing",
			Version:    "0.1.0",
			Extensions: []string{".tf"},
		},
		scanFn: func(_ *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
			return nil, errors.New("parse failure")
		},
	}
	engStrict := engine.New(engine.Config{
		Scanners:    []engine.ScannerClient{failing},
		FailOnError: true,
		Logger:      discardLogger(),
	})
	if _, err := engStrict.Run(context.Background(), []string{root}); err == nil {
		t.Fatal("expected error with FailOnError=true")
	}
}

func TestSymlinkSafety(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlink test requires unix permissions")
	}
	outside := t.TempDir()
	outsideFile := writeFile(t, outside, "outside.tf", []byte("outside"))

	root := t.TempDir()
	writeFile(t, root, "inside.tf", []byte("inside"))
	if err := os.Symlink(outsideFile, filepath.Join(root, "escape.tf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
		t.Fatal(err)
	}

	sc := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:         "tf",
			Name:       "diraq-scanner-tf",
			Version:    "0.1.0",
			Extensions: []string{".tf"},
		},
	}

	eng := engine.New(engine.Config{
		Scanners:       []engine.ScannerClient{sc},
		FollowSymlinks: true,
		Logger:         discardLogger(),
	})
	if _, err := eng.Run(context.Background(), []string{root}); err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if len(sc.seenPaths) != 1 || sc.seenPaths[0] != "inside.tf" {
		t.Fatalf("seenPaths = %v, want only [inside.tf] (no escape, no loop)", sc.seenPaths)
	}
}

func TestSingleFileGlobsAndCancel(t *testing.T) {
	root := t.TempDir()
	single := writeFile(t, root, "ansible.cfg", []byte("[defaults]\n"))
	writeFile(t, root, "sub/testdata/ignored.cfg", []byte("skip"))

	cfgScanner := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:            "ansible",
			Name:          "diraq-scanner-ansible",
			Version:       "0.1.0",
			FilenameGlobs: []string{"ansible.cfg", "*.cfg"},
		},
		scanFn: func(req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
			if req.Options["include_tests"] != "true" {
				t.Errorf("expected include_tests=true in options")
			}
			return &scannerv1.ScanResponse{
				Assets: []*scannerv1.CryptoAsset{
					{
						LocalId:   "a1",
						Name:      "AES-256-CTR",
						AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
						Occurrences: []*scannerv1.Occurrence{
							{Location: "other/unrelated.cfg", Line: 1},
							{Location: req.GetRelativePath(), Line: 1},
						},
					},
				},
			}, nil
		},
	}

	eng := engine.New(engine.Config{
		Scanners:     []engine.ScannerClient{cfgScanner},
		ExcludeGlobs: []string{"**/testdata/**"},
		IncludeTests: true,
	})

	// Empty targets must error.
	if _, err := eng.Run(context.Background(), nil); err == nil {
		t.Fatal("expected error for empty targets")
	}

	// Single file scan.
	out, err := eng.Run(context.Background(), []string{single})
	if err != nil {
		t.Fatalf("Run(single) error = %v", err)
	}
	if len(out.Diagnostics) == 0 {
		t.Fatal("expected diagnostic for unexpected occurrence path other/unrelated.cfg")
	}

	// Directory with **/testdata/** exclude.
	if _, err := eng.Run(context.Background(), []string{root}); err != nil {
		t.Fatalf("Run(root) error = %v", err)
	}

	// Cancelled context.
	cctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := eng.Run(cctx, []string{root}); err == nil {
		t.Fatal("expected error for cancelled context")
	}
}

func TestOversizedSingleFileTargetLogsWarning(t *testing.T) {
	root := t.TempDir()
	big := writeFile(t, root, "huge.tfstate", []byte(strings.Repeat("x", 2048)))

	var logBuf strings.Builder
	logger := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	sc := &fakeScanner{
		meta: &scannerv1.DescribeResponse{
			Id:         "terraform-state",
			Name:       "diraq-scanner-terraform-state",
			Version:    "0.1.0",
			Extensions: []string{".tfstate"},
		},
	}

	eng := engine.New(engine.Config{
		Scanners:    []engine.ScannerClient{sc},
		MaxFileSize: 1024,
		Logger:      logger,
	})

	res, err := eng.Run(context.Background(), []string{big})
	if err != nil {
		t.Fatalf("Run() error = %v", err)
	}
	if res.FilesScanned != 0 {
		t.Fatalf("FilesScanned = %d, want 0", res.FilesScanned)
	}
	gotLog := logBuf.String()
	for _, want := range []string{"skipping file exceeding max size", "huge.tfstate", "size=2048", "max_size=1024"} {
		if !strings.Contains(gotLog, want) {
			t.Errorf("warning log %q missing %q", gotLog, want)
		}
	}
}

// goFake is a "go-sources" scanner that reports one asset per file scanned.
func goFake() *fakeScanner {
	return &fakeScanner{meta: &scannerv1.DescribeResponse{Id: "go-sources", Name: "diraq-scanner-go-sources", Version: "1.0.0", Extensions: []string{".go"}}}
}

func depEnv(t *testing.T, f godepstest.Fixture) {
	t.Setenv("GOMODCACHE", f.Cache)
	t.Setenv("GOPROXY", "file://"+f.Proxy)
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOFLAGS", "")
}

func runDeps(t *testing.T, f godepstest.Fixture, cfg engine.Config) (*engine.Result, *fakeScanner, error) {
	t.Helper()
	sc := goFake()
	cfg.Scanners = []engine.ScannerClient{sc}
	cfg.Logger = discardLogger()
	cfg.Deterministic = true
	res, err := engine.New(cfg).Run(context.Background(), []string{f.App})
	return res, sc, err
}

func TestScanDependenciesTagsAndSeparatesFindings(t *testing.T) {
	f := godepstest.New(t)
	depEnv(t, f)

	res, sc, err := runDeps(t, f, engine.Config{ScanDependencies: true})
	if err != nil {
		t.Fatal(err)
	}
	if err := cbomtest.ValidateJSON(res.CBOM); err != nil {
		t.Fatalf("schema: %v", err)
	}
	seen := strings.Join(sc.seenPaths, " ")
	for _, want := range []string{"main.go", "@deps/example.com/a@v1.0.0/a.go", "@deps/example.com/b@v1.0.0/b.go"} {
		if !strings.Contains(seen, want) {
			t.Fatalf("%s not scanned: %s", want, seen)
		}
	}
	if strings.Contains(seen, "unused") || strings.Contains(seen, "_test.go") {
		t.Fatalf("scanned what is not imported or a test: %s", seen)
	}
	out := string(res.CBOM)
	for _, want := range []string{`"diraq:scope"`, `"dependency"`, `"example.com/b"`, `"v1.0.0"`, `"diraq:level"`, `"source"`} {
		if !strings.Contains(out, want) {
			t.Fatalf("%s missing from the CBOM", want)
		}
	}
	if res.FilesScanned != 1 {
		t.Fatalf("FilesScanned %d: dependency files are not the target's", res.FilesScanned)
	}
	var summary bool
	for _, d := range res.Diagnostics {
		summary = summary || d.GetCode() == "DEP_SUMMARY"
	}
	if !summary {
		t.Fatal("no DEP_SUMMARY diagnostic")
	}
	// the same package files are context for each other, never a real path
	if strings.Contains(out, f.Cache) {
		t.Fatal("the module cache path leaked into the CBOM")
	}
}

func TestDependenciesOffByDefault(t *testing.T) {
	f := godepstest.New(t)
	depEnv(t, f)
	_, sc, err := runDeps(t, f, engine.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(sc.seenPaths, " "), "@deps") {
		t.Fatal("dependencies scanned without the flag")
	}
}

func TestMissingDependenciesAreReportedAndFailOnError(t *testing.T) {
	f := godepstest.New(t)
	depEnv(t, f)
	f.EmptyCache()
	res, _, err := runDeps(t, f, engine.Config{ScanDependencies: true})
	if err != nil {
		t.Fatal(err)
	}
	var skipped bool
	for _, d := range res.Diagnostics {
		skipped = skipped || strings.HasPrefix(d.GetCode(), "DEP_") && d.GetCode() != "DEP_SUMMARY"
	}
	if !skipped {
		t.Fatalf("no diagnostic for the missing modules: %v", res.Diagnostics)
	}
	if _, _, err := runDeps(t, f, engine.Config{ScanDependencies: true, FailOnError: true}); err == nil {
		t.Fatal("--fail-on-error did not fail")
	}
}

func TestDownloadDependencies(t *testing.T) {
	f := godepstest.New(t)
	depEnv(t, f)
	f.EmptyCache()
	_, sc, err := runDeps(t, f, engine.Config{DownloadDependencies: true})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(sc.seenPaths, " "), "@deps/example.com/b@v1.0.0/b.go") {
		t.Fatalf("not downloaded and scanned: %v", sc.seenPaths)
	}
}

func TestDependencyBudget(t *testing.T) {
	f := godepstest.New(t)
	depEnv(t, f)
	res, sc, err := runDeps(t, f, engine.Config{ScanDependencies: true, DependencyBudget: 10})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(sc.seenPaths, " "), "@deps") {
		t.Fatal("scanned past the budget")
	}
	var seen bool
	for _, d := range res.Diagnostics {
		seen = seen || d.GetCode() == "DEP_BUDGET_EXCEEDED"
	}
	if !seen {
		t.Fatal("no DEP_BUDGET_EXCEEDED")
	}
}

func TestDependenciesNeedTheGoScanner(t *testing.T) {
	f := godepstest.New(t)
	depEnv(t, f)
	other := &fakeScanner{meta: &scannerv1.DescribeResponse{Id: "other", Extensions: []string{".none"}}}
	res, err := engine.New(engine.Config{Scanners: []engine.ScannerClient{other}, ScanDependencies: true, Logger: discardLogger()}).Run(context.Background(), []string{f.App})
	if err != nil {
		t.Fatal(err)
	}
	var seen bool
	for _, d := range res.Diagnostics {
		seen = seen || d.GetCode() == "DEP_NO_GO_SCANNER"
	}
	if !seen {
		t.Fatalf("no DEP_NO_GO_SCANNER: %v", res.Diagnostics)
	}
}

// realGo runs the real Go scanner in the engine.
type realGo struct {
	*golang.Scanner
	meta *scannerv1.DescribeResponse
}

func (r realGo) ID() string                            { return r.meta.GetId() }
func (r realGo) Metadata() *scannerv1.DescribeResponse { return r.meta }

func TestDependencyPrivateKeyNeverReachesTheCBOM(t *testing.T) {
	const sentinel = "SENTINELKEYBODYdGhpcyBpcyBub3QgYSByZWFsIGtleQ"
	key := "-----BEGIN RSA PRIVATE KEY-----\n" + sentinel + "\n-----END RSA PRIVATE KEY-----\n"
	f := godepstest.NewWith(t, map[string]string{
		"key.go": "package b\n\nimport \"crypto/rsa\"\n\nvar _ = rsa.GenerateKey\n\nconst testKey = `" + key + "`\n",
	})
	depEnv(t, f)
	sc := golang.New("1.0.0")
	meta, err := sc.Describe(context.Background(), &scannerv1.DescribeRequest{})
	if err != nil {
		t.Fatal(err)
	}
	res, err := engine.New(engine.Config{
		Scanners:         []engine.ScannerClient{realGo{sc, meta}},
		ScanDependencies: true, Logger: discardLogger(), Deterministic: true,
	}).Run(context.Background(), []string{f.App})
	if err != nil {
		t.Fatal(err)
	}
	out := string(res.CBOM)
	if !strings.Contains(out, "example.com/b") {
		t.Fatalf("the dependency was not scanned:\n%s", out)
	}
	for _, bad := range []string{sentinel, "BEGIN RSA PRIVATE KEY"} {
		if strings.Contains(out, bad) {
			t.Fatalf("%q reached the CBOM", bad)
		}
	}
}
