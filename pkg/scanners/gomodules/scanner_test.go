package gomodules

import (
	"context"
	"strings"
	"testing"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

func scan(t *testing.T, src string) *scannerv1.ScanResponse {
	t.Helper()
	resp, err := New("test").Scan(context.Background(), &scannerv1.ScanRequest{RelativePath: "app/go.mod", Content: []byte(src)})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	return resp
}

func byModule(resp *scannerv1.ScanResponse) map[string][]*scannerv1.CryptoAsset {
	out := map[string][]*scannerv1.CryptoAsset{}
	for _, a := range resp.Assets {
		m := a.Attributes["diraq:module"]
		out[m] = append(out[m], a)
	}
	return out
}

func TestKnownModulesOnly(t *testing.T) {
	resp := scan(t, `module example.com/app

go 1.22

require (
	golang.org/x/crypto v0.31.0
	github.com/cloudflare/circl v1.5.0 // indirect
	github.com/golang-jwt/jwt/v5 v5.2.1
	example.com/unrelated v1.0.0
)
`)
	got := byModule(resp)
	if len(got["example.com/unrelated"]) != 0 {
		t.Fatal("unknown module reported")
	}
	for _, m := range []string{"golang.org/x/crypto", "github.com/cloudflare/circl", "github.com/golang-jwt/jwt/v5"} {
		if len(got[m]) == 0 {
			t.Fatalf("no asset for %s", m)
		}
	}
	for _, a := range got["github.com/cloudflare/circl"] {
		if a.Attributes["diraq:direct"] != "false" {
			t.Fatalf("circl is indirect, got direct=%q", a.Attributes["diraq:direct"])
		}
	}
	for _, a := range got["golang.org/x/crypto"] {
		at := a.Attributes
		if at["diraq:direct"] != "true" || at["diraq:scope"] != "dependency" || at["diraq:level"] != "inventory" || at["diraq:module-version"] != "v0.31.0" {
			t.Fatalf("attributes: %v", at)
		}
		if a.Confidence != scannerv1.Confidence_CONFIDENCE_LOW {
			t.Fatalf("confidence %v", a.Confidence)
		}
		if len(a.Occurrences) != 1 || a.Occurrences[0].Location != "app/go.mod" || a.Occurrences[0].Line == 0 {
			t.Fatalf("occurrence: %v", a.Occurrences)
		}
	}
}

func TestOldGoDirectiveIsIncomplete(t *testing.T) {
	resp := scan(t, "module m\n\ngo 1.16\n\nrequire golang.org/x/crypto v0.1.0\n")
	var found bool
	for _, d := range resp.Diagnostics {
		if d.Code == "GO_MOD_INVENTORY_INCOMPLETE" && d.Severity == scannerv1.Severity_SEVERITY_INFO {
			found = true
		}
	}
	if !found {
		t.Fatalf("no incompleteness diagnostic: %v", resp.Diagnostics)
	}
	if r := scan(t, "module m\n\ngo 1.22\n"); len(r.Diagnostics) != 0 {
		t.Fatalf("unexpected diagnostics: %v", r.Diagnostics)
	}
}

func TestParseError(t *testing.T) {
	resp := scan(t, "module\nrequire (\n")
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Code != "GO_MOD_PARSE_ERROR" || resp.Diagnostics[0].Severity != scannerv1.Severity_SEVERITY_ERROR {
		t.Fatalf("diagnostics: %v", resp.Diagnostics)
	}
}

func TestMatchAndDescribe(t *testing.T) {
	s := New("")
	d, _ := s.Describe(context.Background(), nil)
	if d.Id != "go-modules" || len(d.FilenameGlobs) != 1 || d.FilenameGlobs[0] != "go.mod" || d.RequiresContentMatch {
		t.Fatalf("describe: %v", d)
	}
	for path, want := range map[string]bool{"go.mod": true, "a/GO.MOD": true, "go.sum": false} {
		m, _ := s.Match(context.Background(), &scannerv1.MatchRequest{RelativePath: path})
		if m.Matched != want {
			t.Fatalf("%s: %v", path, m.Matched)
		}
	}
	if h, _ := s.Health(context.Background(), nil); !h.Healthy {
		t.Fatal("unhealthy")
	}
}

func FuzzScan(f *testing.F) {
	f.Add("module m\ngo 1.22\nrequire golang.org/x/crypto v0.1.0\n")
	f.Add(strings.Repeat("require (\n", 3))
	f.Fuzz(func(t *testing.T, src string) {
		if _, err := New("t").Scan(context.Background(), &scannerv1.ScanRequest{RelativePath: "go.mod", Content: []byte(src)}); err != nil {
			t.Fatal(err)
		}
	})
}
