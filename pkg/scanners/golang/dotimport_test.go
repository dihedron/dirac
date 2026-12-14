package golang_test

import (
	"context"
	"testing"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/golang"
)

func TestDotImports(t *testing.T) {
	for src, want := range map[string]int{
		"package p\nimport . \"crypto/md5\"\nfunc f() { New() }\n":                   1,
		"package p\nimport . \"crypto/md5\"\nfunc New() {}\nfunc f() { New() }\n":    0,
		"package p\nimport . \"crypto/md5\"\nfunc f() { New := func() {}; New() }\n": 0,
		"package p\nimport . \"strings\"\nfunc f() { Repeat(\"a\", 2) }\n":           0,
	} {
		resp, err := golang.New("test").Scan(context.Background(), &scannerv1.ScanRequest{RelativePath: "a.go", Content: []byte(src)})
		if err != nil || len(resp.GetAssets()) != want {
			t.Errorf("%q: %d assets, %v; want %d", src, len(resp.GetAssets()), err, want)
		}
	}
}
