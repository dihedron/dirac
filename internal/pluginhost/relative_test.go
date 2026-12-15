package pluginhost_test

import (
	"path/filepath"
	"testing"

	"github.com/dihedron/diraq/internal/pluginhost"
)

func TestRelativePluginDirGivesAbsolutePaths(t *testing.T) {
	dir := t.TempDir()
	installMockPlugin(t, dir, "diraq-scanner-mock", true)
	t.Chdir(dir)
	// without a folder part, exec would search PATH instead
	found, err := pluginhost.Discover(pluginhost.DiscoverOptions{PluginDirs: []string{"."}})
	if err != nil || len(found) != 1 || !filepath.IsAbs(found[0].Path) || found[0].Status != pluginhost.VerificationVerified {
		t.Fatalf("Discover = %+v, %v", found, err)
	}
}
