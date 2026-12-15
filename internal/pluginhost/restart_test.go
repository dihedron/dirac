package pluginhost_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/dihedron/diraq/internal/pluginhost"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

// A crash seen with an expired per-file context must still restart the plugin,
// and a second report of the same crash must be ignored (audit finding 3).
func TestRestartAfterCrashWithExpiredContext(t *testing.T) {
	dir := t.TempDir()
	installMockPlugin(t, dir, "diraq-scanner-mock", true)

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{PluginDirs: []string{dir}, Logger: testLogger()})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer mgr.Close()
	p, ok := mgr.Get("mock")
	if !ok {
		t.Fatal("plugin mock not found in manager")
	}

	expired, expire := context.WithCancel(ctx)
	expire()
	if got := p.CrashForTest(expired, errors.New("crashed")); got != 1 {
		t.Fatalf("restarts = %d, want 1", got)
	}
	if _, err := p.Scan(ctx, &scannerv1.ScanRequest{RelativePath: "ok.mock", Content: []byte("normal")}); err != nil {
		t.Fatalf("Scan() after restart: %v", err)
	}
}
