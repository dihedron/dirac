package integration_test

import (
	"context"
	"testing"

	"github.com/dihedron/diraq/internal/pluginhost"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/golang"
)

var benchGoSrc = []byte(`package sample
import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)
func doCrypto(k []byte) {
	b, _ := aes.NewCipher(k)
	_, _ = cipher.NewGCM(b)
	_, _ = rsa.GenerateKey(rand.Reader, 4096)
	_ = sha256.Sum256(k)
}
`)

func BenchmarkGoScannerDirect(b *testing.B) {
	sc := golang.New("0.1.0")
	req := &scannerv1.ScanRequest{RelativePath: "sample.go", Content: benchGoSrc}
	ctx := context.Background()
	b.SetBytes(int64(len(benchGoSrc)))
	b.ResetTimer()
	for range b.N {
		if _, err := sc.Scan(ctx, req); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkGoScannerOverGRPCPlugin(b *testing.B) {
	ctx := context.Background()
	mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{
		PluginDirs: []string{builtPluginDir},
		Allowlist:  []string{"go-sources"},
	})
	if err != nil {
		b.Fatal(err)
	}
	defer mgr.Close()

	p, ok := mgr.Get("go-sources")
	if !ok {
		b.Fatal("go plugin missing")
	}
	req := &scannerv1.ScanRequest{RelativePath: "sample.go", Content: benchGoSrc}
	b.SetBytes(int64(len(benchGoSrc)))
	b.ResetTimer()
	for range b.N {
		if _, err := p.Scan(ctx, req); err != nil {
			b.Fatal(err)
		}
	}
}
