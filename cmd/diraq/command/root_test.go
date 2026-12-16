package command_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/dihedron/diraq/cmd/diraq/command"
	"github.com/dihedron/diraq/internal/cbom/cbomtest"
	"github.com/dihedron/diraq/internal/cli/clitest"
)

var testMockBin string

func TestMain(m *testing.M) {
	tmpDir, err := os.MkdirTemp("", "diraq-cli-test-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdirtemp: %v\n", err)
		os.Exit(1)
	}
	name := "diraq-scanner-mock"
	if runtime.GOOS == "windows" {
		name += ".exe"
	}
	testMockBin = filepath.Join(tmpDir, name)
	cmd := exec.Command("go", "build", "-o", testMockBin, "../../../internal/pluginhost/testdata/mockplugin")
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

func setupPluginDir(t *testing.T, withChecksum bool) string {
	t.Helper()
	dir := t.TempDir()
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	data, err := os.ReadFile(testMockBin)
	if err != nil {
		t.Fatal(err)
	}
	name := filepath.Base(testMockBin)
	dst := filepath.Join(dir, name)
	if err := os.WriteFile(dst, data, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(dst, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if withChecksum {
		sum := sha256.Sum256(data)
		manifest := fmt.Sprintf("%s  %s\n", hex.EncodeToString(sum[:]), name)
		if err := os.WriteFile(filepath.Join(dir, "checksums.sha256"), []byte(manifest), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestVersionCommand(t *testing.T) {
	compact := clitest.Run(command.Execute, "version")
	if compact.ExitCode != 0 {
		t.Fatalf("version exit = %d, stderr = %s", compact.ExitCode, compact.Stderr)
	}
	if !strings.HasPrefix(strings.TrimSpace(compact.Stdout), "diraq ") {
		t.Fatalf("unexpected compact version: %q", compact.Stdout)
	}

	verbose := clitest.Run(command.Execute, "version", "--verbose")
	if verbose.ExitCode != 0 {
		t.Fatalf("version --verbose exit = %d, stderr = %s", verbose.ExitCode, verbose.Stderr)
	}
	for _, want := range []string{"Name", "Version", "License", "Maintainer", "Compiler"} {
		if !strings.Contains(verbose.Stdout, want) {
			t.Errorf("verbose version missing %q:\n%s", want, verbose.Stdout)
		}
	}
}

func TestPluginCommands(t *testing.T) {
	pluginDir := setupPluginDir(t, true)

	// plugin list (table + json)
	listRes := clitest.Run(command.Execute, "plugin", "list", "--plugin-dir", pluginDir)
	if listRes.ExitCode != 0 || !strings.Contains(listRes.Stdout, "mock") || !strings.Contains(listRes.Stdout, "verified") {
		t.Fatalf("plugin list = (%d, %q, %q)", listRes.ExitCode, listRes.Stdout, listRes.Stderr)
	}

	listJSON := clitest.Run(command.Execute, "plugin", "list", "--plugin-dir", pluginDir, "--json")
	if listJSON.ExitCode != 0 {
		t.Fatalf("plugin list --json exit = %d, stderr = %s", listJSON.ExitCode, listJSON.Stderr)
	}
	var listed []map[string]any
	if err := json.Unmarshal([]byte(listJSON.Stdout), &listed); err != nil || len(listed) != 1 {
		t.Fatalf("invalid plugin list JSON: %v (%s)", err, listJSON.Stdout)
	}

	// plugin info
	infoRes := clitest.Run(command.Execute, "plugin", "info", "--plugin-dir", pluginDir, "mock")
	if infoRes.ExitCode != 0 || !strings.Contains(infoRes.Stdout, "diraq-scanner-mock") {
		t.Fatalf("plugin info = (%d, %q, %q)", infoRes.ExitCode, infoRes.Stdout, infoRes.Stderr)
	}

	infoJSON := clitest.Run(command.Execute, "plugin", "info", "--plugin-dir", pluginDir, "--json", "mock")
	if infoJSON.ExitCode != 0 || !strings.Contains(infoJSON.Stdout, `"id": "mock"`) {
		t.Fatalf("plugin info --json = (%d, %q, %q)", infoJSON.ExitCode, infoJSON.Stdout, infoJSON.Stderr)
	}

	// plugin verify (success)
	verOK := clitest.Run(command.Execute, "plugin", "verify", "--plugin-dir", pluginDir)
	if verOK.ExitCode != 0 || !strings.Contains(verOK.Stdout, "OK") {
		t.Fatalf("plugin verify = (%d, %q, %q)", verOK.ExitCode, verOK.Stdout, verOK.Stderr)
	}

	// plugin verify (failure -> exit code 3)
	unverifiedDir := setupPluginDir(t, false)
	verFail := clitest.Run(command.Execute, "plugin", "verify", "--plugin-dir", unverifiedDir)
	if verFail.ExitCode != 3 {
		t.Fatalf("plugin verify on unverified dir exit = %d, want 3 (stderr=%s)", verFail.ExitCode, verFail.Stderr)
	}
}

func TestScanCommandEndToEnd(t *testing.T) {
	pluginDir := setupPluginDir(t, true)
	targetDir := t.TempDir()
	if err := os.WriteFile(filepath.Join(targetDir, "sample.mock"), []byte("hello"), 0o644); err != nil {
		t.Fatal(err)
	}

	outFile := filepath.Join(t.TempDir(), "cbom.json")
	res := clitest.Run(command.Execute,
		"scan",
		"--plugin-dir", pluginDir,
		"--output", outFile,
		"--max-file-size", "16MiB",
		"--deterministic",
		targetDir,
	)
	if res.ExitCode != 0 {
		t.Fatalf("scan exit = %d, stderr = %s", res.ExitCode, res.Stderr)
	}

	raw, err := os.ReadFile(outFile)
	if err != nil {
		t.Fatalf("read output CBOM: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("output CBOM failed CycloneDX 1.7 validation: %v\n%s", err, string(raw))
	}
	if !strings.Contains(string(raw), "AES-256-GCM") {
		t.Fatalf("output CBOM missing expected AES-256-GCM:\n%s", string(raw))
	}

	// Scan to stdout ("-").
	stdoutRes := clitest.Run(command.Execute,
		"scan",
		"--plugin-dir", pluginDir,
		"--output", "-",
		"--deterministic",
		targetDir,
	)
	if stdoutRes.ExitCode != 0 {
		t.Fatalf("scan stdout exit = %d, stderr = %s", stdoutRes.ExitCode, stdoutRes.Stderr)
	}
	if err := cbomtest.ValidateJSON([]byte(stdoutRes.Stdout)); err != nil {
		t.Fatalf("stdout CBOM invalid: %v", err)
	}

	// Security failure exit code 3 on unverified plugins.
	unverifiedDir := setupPluginDir(t, false)
	secFail := clitest.Run(command.Execute, "scan", "--plugin-dir", unverifiedDir, targetDir)
	if secFail.ExitCode != 3 {
		t.Fatalf("scan unverified exit = %d, want 3 (stderr=%s)", secFail.ExitCode, secFail.Stderr)
	}

	// Invalid usage exit code 2.
	badArgs := clitest.Run(command.Execute, "scan", "--unknown-flag")
	if badArgs.ExitCode != 2 {
		t.Fatalf("unknown flag exit = %d, want 2", badArgs.ExitCode)
	}

	// Help flag exits 0.
	helpRes := clitest.Run(command.Execute, "--help")
	if helpRes.ExitCode != 0 || !strings.Contains(helpRes.Stdout, "diraq") {
		t.Fatalf("--help = (%d, %q)", helpRes.ExitCode, helpRes.Stdout)
	}

	// Invalid log level and invalid max-file-size exit 2.
	badLog := clitest.Run(command.Execute, "--log-level", "invalid", "version")
	if badLog.ExitCode != 2 {
		t.Fatalf("bad log level exit = %d, want 2", badLog.ExitCode)
	}
	badSize := clitest.Run(command.Execute, "scan", "--plugin-dir", pluginDir, "--max-file-size", "not-a-size", targetDir)
	if badSize.ExitCode != 2 {
		t.Fatalf("bad max-file-size exit = %d, want 2", badSize.ExitCode)
	}
	badBudget := clitest.Run(command.Execute, "scan", "--plugin-dir", pluginDir, "--dependency-budget", "lots", targetDir)
	if badBudget.ExitCode != 2 || !strings.Contains(badBudget.Stderr, "--dependency-budget") {
		t.Fatalf("bad dependency-budget = (%d, %q), want exit 2 naming the flag", badBudget.ExitCode, badBudget.Stderr)
	}
	overflowSize := clitest.Run(command.Execute, "scan", "--plugin-dir", pluginDir, "--max-file-size", "9000000000GiB", targetDir)
	if overflowSize.ExitCode != 2 {
		t.Fatalf("overflow max-file-size exit = %d, want 2 (stderr=%s)", overflowSize.ExitCode, overflowSize.Stderr)
	}
	tooLargeSize := clitest.Run(command.Execute, "scan", "--plugin-dir", pluginDir, "--max-file-size", "300MiB", targetDir)
	if tooLargeSize.ExitCode != 2 || !strings.Contains(tooLargeSize.Stderr, "200MiB") {
		t.Fatalf("300MiB max-file-size = (%d, %q), want exit 2 mentioning 200MiB", tooLargeSize.ExitCode, tooLargeSize.Stderr)
	}
	maxBoundary := clitest.Run(command.Execute, "scan", "--plugin-dir", pluginDir, "--max-file-size", "200MiB", targetDir)
	if maxBoundary.ExitCode != 0 {
		t.Fatalf("200MiB boundary max-file-size exit = %d, want 0 (stderr=%s)", maxBoundary.ExitCode, maxBoundary.Stderr)
	}

	// Scan with --scanners, --compact, --log-format=json.
	compactRes := clitest.Run(command.Execute, "--log-format", "json", "scan", "--plugin-dir", pluginDir, "--scanners", "mock", "--compact", targetDir)
	if compactRes.ExitCode != 0 {
		t.Fatalf("compact scan exit = %d, stderr = %s", compactRes.ExitCode, compactRes.Stderr)
	}

	// Unknown scanner ID in --scanners exits 2 (AUD-05).
	typoScanner := clitest.Run(command.Execute, "scan", "--plugin-dir", pluginDir, "--scanners", "mock,typo-scanner", targetDir)
	if typoScanner.ExitCode != 2 || !strings.Contains(typoScanner.Stderr, "typo-scanner") {
		t.Fatalf("typo --scanners = (%d, %q), want exit 2 mentioning typo-scanner", typoScanner.ExitCode, typoScanner.Stderr)
	}

	// Corrupt checksums.sha256 exits 3 even with --allow-unverified-plugins (AUD-02).
	corruptDir := setupPluginDir(t, false)
	if err := os.WriteFile(filepath.Join(corruptDir, "checksums.sha256"), []byte("not-a-valid-manifest\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	corruptRes := clitest.Run(command.Execute, "scan", "--plugin-dir", corruptDir, "--allow-unverified-plugins", targetDir)
	if corruptRes.ExitCode != 3 {
		t.Fatalf("corrupt manifest scan exit = %d, want 3 (stderr=%s)", corruptRes.ExitCode, corruptRes.Stderr)
	}

	// Missing plugin returns runtime exit code 1.
	missingRes := clitest.Run(command.Execute, "plugin", "info", "--plugin-dir", pluginDir, "nonexistent")
	if missingRes.ExitCode != 1 {
		t.Fatalf("plugin info nonexistent exit = %d, want 1", missingRes.ExitCode)
	}
	emptyDir := t.TempDir()
	noPluginScan := clitest.Run(command.Execute, "scan", "--plugin-dir", emptyDir, targetDir)
	if noPluginScan.ExitCode != 1 {
		t.Fatalf("scan with no plugins exit = %d, want 1", noPluginScan.ExitCode)
	}
}
