package godeps

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/dihedron/diraq/internal/godeps/godepstest"
)

func resolve(t *testing.T, f godepstest.Fixture, o Options) *Result {
	t.Helper()
	if o.Environ == nil {
		o.Environ = f.Env(o.Download)
	}
	o.Roots = append(o.Roots, f.App)
	r, err := NewResolver(context.Background(), o)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.Resolve(context.Background(), f.App, "go.mod")
	if err != nil {
		t.Fatal(err)
	}
	return res
}

func rels(res *Result) []string {
	var out []string
	for _, f := range res.Files {
		out = append(out, f.Rel)
	}
	return out
}

func TestResolveTransitiveFromCache(t *testing.T) {
	f := godepstest.New(t)
	res := resolve(t, f, Options{})
	want := []string{"@deps/example.com/a@v1.0.0/a.go", "@deps/example.com/b@v1.0.0/b.go"}
	if got := rels(res); strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("files %v, want %v (diagnostics %v)", got, want, res.Diagnostics)
	}
	if res.Skipped != 0 {
		t.Fatalf("skipped %d: %v", res.Skipped, res.Diagnostics)
	}
}

func TestMissingModuleIsADiagnostic(t *testing.T) {
	f := godepstest.New(t)
	f.EmptyCache()
	res := resolve(t, f, Options{})
	if len(res.Files) != 0 || res.Skipped == 0 || len(res.Diagnostics) == 0 {
		t.Fatalf("files %v skipped %d diagnostics %v", rels(res), res.Skipped, res.Diagnostics)
	}
}

func TestDownloadLeavesModuleFilesAlone(t *testing.T) {
	f := godepstest.New(t)
	f.EmptyCache()
	mod, _ := os.ReadFile(filepath.Join(f.App, "go.mod"))
	sum, _ := os.ReadFile(filepath.Join(f.App, "go.sum"))
	res := resolve(t, f, Options{Download: true})
	if len(res.Files) != 2 {
		t.Fatalf("files %v diagnostics %v", rels(res), res.Diagnostics)
	}
	mod2, _ := os.ReadFile(filepath.Join(f.App, "go.mod"))
	sum2, _ := os.ReadFile(filepath.Join(f.App, "go.sum"))
	if !bytes.Equal(mod, mod2) || !bytes.Equal(sum, sum2) {
		t.Fatal("go.mod or go.sum changed")
	}
}

func TestWrongHashIsRejected(t *testing.T) {
	f := godepstest.New(t)
	f.EmptyCache()
	sum, _ := os.ReadFile(filepath.Join(f.App, "go.sum"))
	bad := strings.ReplaceAll(string(sum), "h1:", "h1:AAAA")
	if err := os.WriteFile(filepath.Join(f.App, "go.sum"), []byte(bad), 0o644); err != nil {
		t.Fatal(err)
	}
	res := resolve(t, f, Options{Download: true})
	for _, file := range res.Files {
		if strings.Contains(file.Rel, "example.com/a") || strings.Contains(file.Rel, "example.com/b") {
			t.Fatalf("a module with a wrong hash was scanned: %v", rels(res))
		}
	}
	if res.Skipped == 0 {
		t.Fatalf("nothing reported: %v", res.Diagnostics)
	}
}

func TestToolchainDirectiveDoesNotDownload(t *testing.T) {
	f := godepstest.New(t)
	godepstest.WriteFiles(t, f.App, map[string]string{"go.mod": "module example.com/app\n\ngo 1.22\n\ntoolchain go9.99.0\n\nrequire example.com/a v1.0.0\n"})
	res := resolve(t, f, Options{})
	if len(res.Files) != 0 || res.Skipped == 0 {
		t.Fatalf("files %v diagnostics %v", rels(res), res.Diagnostics)
	}
}

func TestReplaceOutsideRootsIsSkipped(t *testing.T) {
	f := godepstest.New(t)
	outside := t.TempDir()
	godepstest.WriteFiles(t, outside, map[string]string{
		"go.mod": "module example.com/a\n\ngo 1.22\n",
		"a.go":   "package a\n\nfunc Sum(p []byte) [16]byte { return [16]byte{} }\n",
	})
	gm := "module example.com/app\n\ngo 1.22\n\nrequire example.com/a v1.0.0\n\nreplace example.com/a => " + filepath.ToSlash(outside) + "\n"
	godepstest.WriteFiles(t, f.App, map[string]string{"go.mod": gm})
	res := resolve(t, f, Options{})
	for _, file := range res.Files {
		if strings.Contains(file.Abs, outside) {
			t.Fatalf("file outside the roots: %v", file)
		}
	}
	var seen bool
	for _, d := range res.Diagnostics {
		seen = seen || d.Code == "DEP_OUTSIDE_ROOTS"
		if strings.Contains(d.Message+d.Location, outside) {
			t.Fatalf("real path in diagnostic: %v", d)
		}
	}
	if !seen {
		t.Fatalf("no DEP_OUTSIDE_ROOTS: %v", res.Diagnostics)
	}
}

func TestBudgetStopsTheScan(t *testing.T) {
	f := godepstest.New(t)
	res := resolve(t, f, Options{Budget: 10})
	var seen bool
	for _, d := range res.Diagnostics {
		seen = seen || d.Code == "DEP_BUDGET_EXCEEDED"
	}
	if !seen || len(res.Files) != 0 {
		t.Fatalf("files %v diagnostics %v", rels(res), res.Diagnostics)
	}
}

func TestFileLimit(t *testing.T) {
	f := godepstest.New(t)
	res := resolve(t, f, Options{MaxFileSize: 5})
	if len(res.Files) != 0 || res.Skipped == 0 {
		t.Fatalf("files %v", rels(res))
	}
}

func TestEnvIsClosed(t *testing.T) {
	host := []string{"PATH=/bin", "HOME=/h", "AWS_SECRET_ACCESS_KEY=x", "VAULT_TOKEN=x", "SSH_AUTH_SOCK=/s", "GOFLAGS=-exec=evil", "GOPROXY=https://p", "GOINSECURE=*", "GONOSUMDB=*", "GOTOOLCHAIN=auto"}
	for _, download := range []bool{false, true} {
		env := strings.Join(Env(host, download, false), "\n")
		for _, bad := range []string{"AWS_", "VAULT_", "SSH_AUTH", "-exec=evil", "GOINSECURE", "GONOSUMDB", "GOTOOLCHAIN=auto"} {
			if strings.Contains(env, bad) {
				t.Fatalf("download=%v: %q in env\n%s", download, bad, env)
			}
		}
		for _, need := range []string{"GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS=-mod=readonly", "CGO_ENABLED=0", "GOVCS=*:off"} {
			if !strings.Contains(env, need) {
				t.Fatalf("download=%v: %q missing\n%s", download, need, env)
			}
		}
		if got := strings.Contains(env, "GOPROXY=https://p"); got != download {
			t.Fatalf("download=%v: user proxy passed = %v", download, got)
		}
		if !download && !strings.Contains(env, "GOPROXY=off") {
			t.Fatal("GOPROXY=off missing without download")
		}
	}
	if !strings.Contains(strings.Join(Env(host, false, true), "\n"), "GOFLAGS=-mod=vendor") {
		t.Fatal("vendor mode")
	}
}

func TestVendorDirectory(t *testing.T) {
	f := godepstest.New(t)
	f.Go(t, f.App, "mod", "vendor")
	f.EmptyCache()
	res := resolve(t, f, Options{})
	if len(res.Files) != 2 {
		t.Fatalf("files %v diagnostics %v", rels(res), res.Diagnostics)
	}
}

func TestDecodePackages(t *testing.T) {
	pkgs, err := decodePackages(strings.NewReader(`{"ImportPath":"a"}{"ImportPath":"b"}`), 10)
	if err != nil || len(pkgs) != 2 {
		t.Fatalf("%v %v", pkgs, err)
	}
	if _, err := decodePackages(strings.NewReader(`{"ImportPath":"a"}{"ImportPath":"b"}`), 1); err == nil {
		t.Fatal("limit not enforced")
	}
	if _, err := decodePackages(strings.NewReader(`{"ImportPath":`), 10); err == nil {
		t.Fatal("truncated stream accepted")
	}
}

func FuzzDecodePackages(f *testing.F) {
	f.Add(`{"ImportPath":"a","GoFiles":["x.go"]}`)
	f.Add(`{`)
	f.Fuzz(func(t *testing.T, s string) {
		_, _ = decodePackages(strings.NewReader(s), 100)
	})
}

// BenchmarkResolve500Packages resolves the graph of an app that imports 500
// packages of one module from the module cache, and reads their files.
func BenchmarkResolve500Packages(b *testing.B) {
	f := godepstest.NewBig(b, 500)
	o := Options{Environ: f.Env(false), Roots: []string{f.App}}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		r, err := NewResolver(context.Background(), o) // a resolver keeps the budget of one scan
		if err != nil {
			b.Fatal(err)
		}
		res, err := r.Resolve(context.Background(), f.App, "go.mod")
		if err != nil {
			b.Fatal(err)
		}
		if len(res.Files) != 500 {
			b.Fatalf("%d files: %v", len(res.Files), res.Diagnostics)
		}
	}
}
