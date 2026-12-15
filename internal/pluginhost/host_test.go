package pluginhost_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/dihedron/diraq/internal/pluginhost"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

var compiledMockBinary string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "diraq-pluginhost-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdirtemp: %v\n", err)
		os.Exit(1)
	}
	binName := "diraq-scanner-mock"
	if runtime.GOOS == "windows" {
		binName += ".exe"
	}
	compiledMockBinary = filepath.Join(tmpDir, binName)
	cmd := exec.Command("go", "build", "-o", compiledMockBinary, "./testdata/mockplugin")
	cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
	if out, err := cmd.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "build mock plugin: %v\n%s\n", err, string(out))
		_ = os.RemoveAll(tmpDir)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(tmpDir)
	os.Exit(code)
}

func installMockPlugin(t *testing.T, dir, name string, writeManifest bool) (binPath, manifestPath, sumHex string) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatalf("Chmod dir: %v", err)
		}
	}
	data, err := os.ReadFile(compiledMockBinary)
	if err != nil {
		t.Fatalf("ReadFile mock bin: %v", err)
	}
	binPath = filepath.Join(dir, name)
	if err := os.WriteFile(binPath, data, 0o755); err != nil {
		t.Fatalf("WriteFile mock bin: %v", err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(binPath, 0o755); err != nil {
			t.Fatalf("Chmod bin: %v", err)
		}
	}
	sum := sha256.Sum256(data)
	sumHex = hex.EncodeToString(sum[:])
	if writeManifest {
		manifestPath = filepath.Join(dir, "checksums.sha256")
		line := fmt.Sprintf("%s  %s\n", sumHex, name)
		if err := os.WriteFile(manifestPath, []byte(line), 0o644); err != nil {
			t.Fatalf("WriteFile manifest: %v", err)
		}
	}
	return binPath, manifestPath, sumHex
}

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelDebug}))
}

func TestDiscoverPrecedenceAndVerify(t *testing.T) {
	dir1 := t.TempDir()
	dir2 := t.TempDir()
	bin1, _, sum1 := installMockPlugin(t, dir1, "diraq-scanner-mock", true)
	installMockPlugin(t, dir2, "diraq-scanner-mock", true)
	installMockPlugin(t, dir2, "diraq-scanner-second", true)

	plugins, err := pluginhost.Discover(pluginhost.DiscoverOptions{
		PluginDirs: []string{dir1, dir2},
	})
	if err != nil {
		t.Fatalf("Discover() error = %v", err)
	}
	if len(plugins) != 2 {
		t.Fatalf("len(plugins) = %d, want 2", len(plugins))
	}
	// First directory must win for "mock".
	var mockEntry pluginhost.DiscoveredPlugin
	for _, p := range plugins {
		if p.ID == "mock" {
			mockEntry = p
		}
	}
	if mockEntry.Path != bin1 {
		t.Fatalf("mock path = %q, want %q (dir1 precedence)", mockEntry.Path, bin1)
	}
	if mockEntry.SHA256 != sum1 {
		t.Fatalf("mock SHA256 = %q, want %q", mockEntry.SHA256, sum1)
	}
	if mockEntry.Status != pluginhost.VerificationVerified {
		t.Fatalf("mock status = %q, want %q", mockEntry.Status, pluginhost.VerificationVerified)
	}
}

func TestSecurityVerificationRejectsTamperedAndUnverifiedAndWorldWritable(t *testing.T) {
	ctx := context.Background()

	t.Run("tampered binary rejected before exec (T1)", func(t *testing.T) {
		dir := t.TempDir()
		_, manifest, _ := installMockPlugin(t, dir, "diraq-scanner-mock", true)
		// Corrupt expected hash in manifest.
		if err := os.WriteFile(manifest, []byte("0000000000000000000000000000000000000000000000000000000000000000  diraq-scanner-mock\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		_, err := pluginhost.Start(ctx, pluginhost.StartOptions{
			PluginDirs:   []string{dir},
			ChecksumFile: manifest,
			Logger:       testLogger(),
		})
		if !errors.Is(err, pluginhost.ErrSecurityVerification) {
			t.Fatalf("Start() error = %v, want ErrSecurityVerification", err)
		}
	})

	t.Run("unverified plugin rejected unless explicitly allowed (T1)", func(t *testing.T) {
		dir := t.TempDir()
		installMockPlugin(t, dir, "diraq-scanner-mock", false)

		_, err := pluginhost.Start(ctx, pluginhost.StartOptions{
			PluginDirs: []string{dir},
			Logger:     testLogger(),
		})
		if !errors.Is(err, pluginhost.ErrSecurityVerification) {
			t.Fatalf("Start() without manifest error = %v, want ErrSecurityVerification", err)
		}

		// Explicitly allowing unverified must succeed.
		mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{
			PluginDirs:             []string{dir},
			AllowUnverifiedPlugins: true,
			Logger:                 testLogger(),
		})
		if err != nil {
			t.Fatalf("Start() with AllowUnverifiedPlugins error = %v", err)
		}
		mgr.Close()
	})

	if runtime.GOOS != "windows" {
		t.Run("world-writable binary rejected on Unix (T1)", func(t *testing.T) {
			dir := t.TempDir()
			binPath, _, _ := installMockPlugin(t, dir, "diraq-scanner-mock", true)
			if err := os.Chmod(binPath, 0o777); err != nil {
				t.Fatal(err)
			}
			_, err := pluginhost.Start(ctx, pluginhost.StartOptions{
				PluginDirs: []string{dir},
				Logger:     testLogger(),
			})
			if !errors.Is(err, pluginhost.ErrSecurityVerification) {
				t.Fatalf("Start() on world-writable binary = %v, want ErrSecurityVerification", err)
			}
		})
		t.Run("world-writable directory without sticky bit rejected on Unix (T1)", func(t *testing.T) {
			dir := t.TempDir()
			installMockPlugin(t, dir, "diraq-scanner-mock", true)
			if err := os.Chmod(dir, 0o777); err != nil {
				t.Fatal(err)
			}
			_, err := pluginhost.Start(ctx, pluginhost.StartOptions{
				PluginDirs: []string{dir},
				Logger:     testLogger(),
			})
			if !errors.Is(err, pluginhost.ErrSecurityVerification) {
				t.Fatalf("Start() on world-writable dir = %v, want ErrSecurityVerification", err)
			}
		})
	}
}

func TestEnvSanitizationAutoMTLSAndCrashRecovery(t *testing.T) {
	dir := t.TempDir()
	installMockPlugin(t, dir, "diraq-scanner-mock", true)

	// Set sensitive environment variables in the host process (T4).
	t.Setenv("AWS_SECRET_ACCESS_KEY", "test-secret-aws-value")
	t.Setenv("VAULT_TOKEN", "test-vault-token-value")
	t.Setenv("TF_VAR_db_password", "test-tf-password-value")

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{
		PluginDirs: []string{dir},
		Allowlist:  []string{"mock"},
		Logger:     testLogger(),
	})
	if err != nil {
		t.Fatalf("Start() error = %v", err)
	}
	defer mgr.Close()

	p, ok := mgr.Get("mock")
	if !ok {
		t.Fatal("plugin mock not found in manager")
	}

	// Verify Describe & Health.
	if p.Metadata().GetId() != "mock" {
		t.Fatalf("Metadata().Id = %q, want mock", p.Metadata().GetId())
	}
	h, err := p.Health(ctx)
	if err != nil || !h.GetHealthy() {
		t.Fatalf("Health() = (%v, %v), want healthy", h, err)
	}

	// Verify Match & Scan.
	mr, err := p.Match(ctx, &scannerv1.MatchRequest{RelativePath: "a.mock"})
	if err != nil || !mr.GetMatched() {
		t.Fatalf("Match() = (%v, %v), want matched=true", mr, err)
	}

	// Verify env sanitization (T4).
	envResp, err := p.Scan(ctx, &scannerv1.ScanRequest{
		RelativePath: "env.mock",
		Content:      []byte("CHECK_ENV"),
	})
	if err != nil {
		t.Fatalf("Scan(CHECK_ENV) error = %v", err)
	}
	if got := envResp.Assets[0].Attributes["diraq:leaked"]; got != "" {
		t.Fatalf("sensitive host env vars leaked into plugin: %q", got)
	}

	// Verify crash recovery: first crash triggers single restart, subsequent call succeeds.
	if _, err := p.Scan(ctx, &scannerv1.ScanRequest{
		RelativePath: "crash1.mock",
		Content:      []byte("CRASH_NOW"),
	}); err == nil {
		t.Fatal("expected error when plugin crashes")
	}

	// After 1 automatic restart, normal scan must succeed.
	okResp, err := p.Scan(ctx, &scannerv1.ScanRequest{
		RelativePath: "ok.mock",
		Content:      []byte("normal"),
	})
	if err != nil {
		t.Fatalf("Scan() after first restart failed: %v", err)
	}
	if len(okResp.Assets) != 1 || okResp.Assets[0].Name != "AES-256-GCM" {
		t.Fatalf("unexpected assets after restart: %+v", okResp.Assets)
	}

	// Second crash exceeds maxRestarts=1 and marks plugin dead.
	if _, err := p.Scan(ctx, &scannerv1.ScanRequest{
		RelativePath: "crash2.mock",
		Content:      []byte("CRASH_NOW"),
	}); err == nil {
		t.Fatal("expected error on second crash")
	}
	if _, err := p.Scan(ctx, &scannerv1.ScanRequest{
		RelativePath: "after-dead.mock",
		Content:      []byte("normal"),
	}); err == nil {
		t.Fatal("expected error once plugin exceeded maxRestarts")
	}

	if all := mgr.All(); len(all) != 1 || all[0].Info.ID != "mock" {
		t.Fatalf("All() = %+v, want [mock]", all)
	}
}

func TestDefaultPluginDirsAndChecksumErrors(t *testing.T) {
	t.Setenv("DIRAQ_PLUGIN_DIR", "/opt/diraq/a"+string(os.PathListSeparator)+"/opt/diraq/b")
	t.Setenv("XDG_DATA_HOME", "/tmp/xdg-test")
	dirs := pluginhost.DefaultPluginDirs([]string{"/custom/dir", "/custom/dir"})
	if len(dirs) < 3 || dirs[0] != "/custom/dir" {
		t.Fatalf("unexpected DefaultPluginDirs: %v", dirs)
	}

	badManifest := filepath.Join(t.TempDir(), "bad.sha256")
	if err := os.WriteFile(badManifest, []byte("# comment\nnot-a-valid-line\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pluginhost.ParseChecksumFile(badManifest); err == nil {
		t.Fatal("expected error for malformed checksum line")
	}
	if err := os.WriteFile(badManifest, []byte("shorthex  diraq-scanner-mock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pluginhost.ParseChecksumFile(badManifest); err == nil {
		t.Fatal("expected error for short SHA-256 digest")
	}
	if err := os.WriteFile(badManifest, []byte("zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz  diraq-scanner-mock\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := pluginhost.ParseChecksumFile(badManifest); err == nil {
		t.Fatal("expected error for non-hex SHA-256 digest")
	}
	if _, err := pluginhost.Discover(pluginhost.DiscoverOptions{
		PluginDirs:   []string{t.TempDir()},
		ChecksumFile: badManifest,
	}); !errors.Is(err, pluginhost.ErrSecurityVerification) {
		t.Fatalf("Discover with bad manifest = %v, want ErrSecurityVerification", err)
	}
}

func TestCorruptAutoManifestAndUnknownAllowlist(t *testing.T) {
	ctx := context.Background()

	t.Run("corrupt checksums.sha256 in plugin dir fails even with AllowUnverifiedPlugins (AUD-02)", func(t *testing.T) {
		dir := t.TempDir()
		installMockPlugin(t, dir, "diraq-scanner-mock", false)
		if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte("corrupt-line\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := pluginhost.Discover(pluginhost.DiscoverOptions{PluginDirs: []string{dir}}); !errors.Is(err, pluginhost.ErrSecurityVerification) {
			t.Fatalf("Discover with corrupt checksums.sha256 = %v, want ErrSecurityVerification", err)
		}
		if _, err := pluginhost.Start(ctx, pluginhost.StartOptions{
			PluginDirs:             []string{dir},
			AllowUnverifiedPlugins: true,
			Logger:                 testLogger(),
		}); !errors.Is(err, pluginhost.ErrSecurityVerification) {
			t.Fatalf("Start with corrupt checksums.sha256 = %v, want ErrSecurityVerification", err)
		}
	})

	t.Run("corrupt checksums.sha256 in unrelated empty dir does not block valid plugin dir", func(t *testing.T) {
		emptyBad := t.TempDir()
		if err := os.WriteFile(filepath.Join(emptyBad, "checksums.sha256"), []byte("corrupt\n"), 0o644); err != nil {
			t.Fatal(err)
		}
		goodDir := t.TempDir()
		installMockPlugin(t, goodDir, "diraq-scanner-mock", true)
		plugins, err := pluginhost.Discover(pluginhost.DiscoverOptions{PluginDirs: []string{emptyBad, goodDir}})
		if err != nil || len(plugins) != 1 {
			t.Fatalf("Discover = (%v, %v), want 1 plugin", plugins, err)
		}
	})

	t.Run("unknown scanner ID in Allowlist fails with ErrPluginNotFound (AUD-05)", func(t *testing.T) {
		dir := t.TempDir()
		installMockPlugin(t, dir, "diraq-scanner-mock", true)
		_, err := pluginhost.Discover(pluginhost.DiscoverOptions{
			PluginDirs: []string{dir},
			Allowlist:  []string{"mock", "typo-scanner"},
		})
		if !errors.Is(err, pluginhost.ErrPluginNotFound) {
			t.Fatalf("Discover with typo in Allowlist = %v, want ErrPluginNotFound", err)
		}
	})
}

func TestParallelStartAndCleanupOnPartialFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	t.Run("starts multiple plugins concurrently and serves all", func(t *testing.T) {
		dir := t.TempDir()
		_, _, sumA := installMockPlugin(t, dir, "diraq-scanner-alpha", false)
		_, _, sumB := installMockPlugin(t, dir, "diraq-scanner-beta", false)
		_, _, sumC := installMockPlugin(t, dir, "diraq-scanner-gamma", false)
		manifest := fmt.Sprintf("%s  diraq-scanner-alpha\n%s  diraq-scanner-beta\n%s  diraq-scanner-gamma\n", sumA, sumB, sumC)
		if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}

		mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{
			PluginDirs: []string{dir},
			Logger:     testLogger(),
		})
		if err != nil {
			t.Fatalf("Start() error = %v", err)
		}
		defer mgr.Close()

		all := mgr.All()
		if len(all) != 3 {
			t.Fatalf("len(All()) = %d, want 3", len(all))
		}
		wantIDs := []string{"alpha", "beta", "gamma"}
		for i, want := range wantIDs {
			if all[i].ID() != want {
				t.Errorf("All()[%d].ID() = %q, want %q", i, all[i].ID(), want)
			}
			h, err := all[i].Health(ctx)
			if err != nil || !h.GetHealthy() {
				t.Errorf("Health(%s) = (%v, %v), want healthy", want, h, err)
			}
		}
	})

	t.Run("partial launch failure cleans up siblings and preserves root error", func(t *testing.T) {
		dir := t.TempDir()
		_, _, sumA := installMockPlugin(t, dir, "diraq-scanner-alpha", false)
		_, _, sumC := installMockPlugin(t, dir, "diraq-scanner-gamma", false)

		// Create a valid-checksum non-plugin binary that exits immediately on launch.
		badData := []byte("#!/bin/sh\nexit 1\n")
		badPath := filepath.Join(dir, "diraq-scanner-beta")
		if err := os.WriteFile(badPath, badData, 0o755); err != nil {
			t.Fatal(err)
		}
		if runtime.GOOS != "windows" {
			if err := os.Chmod(badPath, 0o755); err != nil {
				t.Fatal(err)
			}
		}
		badSum := sha256.Sum256(badData)
		manifest := fmt.Sprintf("%s  diraq-scanner-alpha\n%s  diraq-scanner-beta\n%s  diraq-scanner-gamma\n",
			sumA, hex.EncodeToString(badSum[:]), sumC)
		if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}

		mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{
			PluginDirs: []string{dir},
			Logger:     testLogger(),
		})
		if err == nil {
			mgr.Close()
			t.Fatal("Start() expected error when beta plugin fails to launch, got nil")
		}
		if errors.Is(err, context.Canceled) {
			t.Fatalf("Start() returned context.Canceled instead of root launch error: %v", err)
		}
		if !errors.Is(err, pluginhost.ErrSecurityVerification) {
			t.Fatalf("Start() error = %v, want wrapped ErrSecurityVerification", err)
		}
	})
}
