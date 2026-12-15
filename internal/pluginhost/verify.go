package pluginhost

import (
	"bufio"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

const binaryPrefix = "diraq-scanner-"

// ErrSecurityVerification is returned when a plugin fails checksum, permission,
// or trust verification (mapped to CLI exit code 3).
var ErrSecurityVerification = errors.New("plugin security verification failed")

// ErrPluginNotFound is returned when one or more explicitly requested scanner
// plugin IDs cannot be found in the configured plugin directories.
var ErrPluginNotFound = errors.New("scanner plugin not found")

// VerificationStatus reports the trust status of a discovered plugin binary.
type VerificationStatus string

const (
	VerificationVerified   VerificationStatus = "verified"
	VerificationUnverified VerificationStatus = "unverified"
	VerificationFailed     VerificationStatus = "failed"
)

var validPluginID = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,62}$`)

// DiscoveredPlugin describes a scanner binary found on disk.
type DiscoveredPlugin struct {
	ID             string             `json:"id"`
	BinaryName     string             `json:"binary_name"`
	Path           string             `json:"path"`
	SHA256         string             `json:"sha256"`
	ExpectedSHA256 string             `json:"expected_sha256,omitempty"`
	Status         VerificationStatus `json:"status"`
	Reason         string             `json:"reason,omitempty"`
}

// DiscoverOptions controls where plugin binaries and checksum manifests are searched.
type DiscoverOptions struct {
	PluginDirs   []string
	ChecksumFile string
	Allowlist    []string
}

// DefaultPluginDirs returns the standard plugin search directories in precedence order.
func DefaultPluginDirs(explicit []string) []string {
	var dirs []string
	seen := make(map[string]struct{})
	add := func(d string) {
		if d == "" {
			return
		}
		clean := filepath.Clean(d)
		if _, dup := seen[clean]; dup {
			return
		}
		seen[clean] = struct{}{}
		dirs = append(dirs, clean)
	}

	for _, d := range explicit {
		add(d)
	}
	if env := os.Getenv("DIRAQ_PLUGIN_DIR"); env != "" {
		for _, d := range filepath.SplitList(env) {
			add(d)
		}
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		add(filepath.Join(exeDir, "plugins"))
		add(exeDir)
		// where the deb, rpm and apk packages put the plugins
		add(filepath.Join(exeDir, "..", "lib", "diraq", "plugins"))
	}
	if xdg := os.Getenv("XDG_DATA_HOME"); xdg != "" {
		add(filepath.Join(xdg, "diraq", "plugins"))
	} else if home, err := os.UserHomeDir(); err == nil && home != "" {
		add(filepath.Join(home, ".local", "share", "diraq", "plugins"))
	}
	return dirs
}

// Discover scans plugin directories in precedence order and computes SHA-256
// digests and verification status for each discovered plugin binary.
func Discover(opts DiscoverOptions) ([]DiscoveredPlugin, error) {
	dirs := opts.PluginDirs
	if len(dirs) == 0 {
		dirs = DefaultPluginDirs(nil)
	}

	var globalChecksums map[string]string
	if opts.ChecksumFile != "" {
		var err error
		globalChecksums, err = ParseChecksumFile(opts.ChecksumFile)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", ErrSecurityVerification, err)
		}
	}

	allow := make(map[string]struct{}, len(opts.Allowlist))
	for _, id := range opts.Allowlist {
		id = strings.TrimSpace(id)
		if id != "" {
			allow[id] = struct{}{}
		}
	}

	foundByID := make(map[string]DiscoveredPlugin)
	for _, dir := range dirs {
		// a plugin path with no folder part would be looked up in PATH
		dir, err := filepath.Abs(dir)
		if err != nil {
			return nil, fmt.Errorf("resolve plugin dir: %w", err)
		}
		entries, err := os.ReadDir(dir)
		if err != nil {
			if os.IsNotExist(err) {
				continue
			}
			return nil, fmt.Errorf("read plugin dir %s: %w", dir, err)
		}

		dirChecksums := globalChecksums
		loadedDirManifest := dirChecksums != nil

		dirIDs := make(map[string]string)
		for _, entry := range entries {
			if entry.IsDir() {
				continue
			}
			id, ok := parsePluginID(entry.Name())
			if !ok {
				continue
			}
			if prev, dup := dirIDs[id]; dup {
				return nil, fmt.Errorf("duplicate plugin ID %q in %s (%s and %s)", id, dir, prev, entry.Name())
			}
			dirIDs[id] = entry.Name()

			if !loadedDirManifest {
				loadedDirManifest = true
				candidate := filepath.Join(dir, "checksums.sha256")
				loaded, err := ParseChecksumFile(candidate)
				if err == nil {
					dirChecksums = loaded
				} else if !errors.Is(err, os.ErrNotExist) {
					return nil, fmt.Errorf("%w: %w", ErrSecurityVerification, err)
				}
			}

			if len(allow) > 0 {
				if _, wanted := allow[id]; !wanted {
					continue
				}
			}
			if _, exists := foundByID[id]; exists {
				// Higher-precedence directory already provided this plugin ID.
				continue
			}

			fullPath := filepath.Join(dir, entry.Name())
			dp := DiscoveredPlugin{
				ID:         id,
				BinaryName: entry.Name(),
				Path:       fullPath,
			}

			if err := checkPermissions(dir, fullPath); err != nil {
				dp.Status = VerificationFailed
				dp.Reason = err.Error()
				foundByID[id] = dp
				continue
			}

			sum, err := hashFileSHA256(fullPath)
			if err != nil {
				dp.Status = VerificationFailed
				dp.Reason = err.Error()
				foundByID[id] = dp
				continue
			}
			dp.SHA256 = sum

			if dirChecksums != nil {
				expected, hasEntry := dirChecksums[entry.Name()]
				if !hasEntry {
					expected, hasEntry = dirChecksums[filepath.Clean(fullPath)]
				}
				if !hasEntry {
					dp.Status = VerificationFailed
					dp.Reason = fmt.Sprintf("plugin %s missing from checksum manifest", entry.Name())
				} else if !strings.EqualFold(sum, expected) {
					dp.ExpectedSHA256 = expected
					dp.Status = VerificationFailed
					dp.Reason = fmt.Sprintf("SHA-256 mismatch: got %s, want %s", sum, expected)
				} else {
					dp.ExpectedSHA256 = expected
					dp.Status = VerificationVerified
				}
			} else {
				dp.Status = VerificationUnverified
				dp.Reason = "no checksum manifest found"
			}

			foundByID[id] = dp
		}
	}

	if len(allow) > 0 {
		var missing []string
		for id := range allow {
			if _, ok := foundByID[id]; !ok {
				missing = append(missing, id)
			}
		}
		if len(missing) > 0 {
			sort.Strings(missing)
			return nil, fmt.Errorf("%w: %s", ErrPluginNotFound, strings.Join(missing, ", "))
		}
	}

	result := make([]DiscoveredPlugin, 0, len(foundByID))
	for _, dp := range foundByID {
		result = append(result, dp)
	}
	sort.Slice(result, func(i, j int) bool { return result[i].ID < result[j].ID })
	return result, nil
}

// ParseChecksumFile parses a standard `sha256sum` manifest (`<hex>  <filename>`).
func ParseChecksumFile(path string) (map[string]string, error) {
	f, err := os.Open(path) //nolint:gosec // operator-chosen manifest or plugin path
	if err != nil {
		return nil, fmt.Errorf("open checksum manifest %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	sums := make(map[string]string)
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			return nil, fmt.Errorf("invalid checksum line %d in %s", lineNo, path)
		}
		digest := strings.ToLower(fields[0])
		if len(digest) != 64 {
			return nil, fmt.Errorf("invalid SHA-256 digest length on line %d in %s", lineNo, path)
		}
		if _, err := hex.DecodeString(digest); err != nil {
			return nil, fmt.Errorf("invalid hex digest on line %d in %s: %w", lineNo, path, err)
		}
		name := strings.TrimPrefix(fields[1], "*")
		name = filepath.Base(name)
		sums[name] = digest
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read checksum manifest %s: %w", path, err)
	}
	return sums, nil
}

func parsePluginID(filename string) (string, bool) {
	name := filename
	if runtime.GOOS == "windows" {
		if !strings.HasSuffix(strings.ToLower(name), ".exe") {
			return "", false
		}
		name = name[:len(name)-4]
	}
	if !strings.HasPrefix(name, binaryPrefix) {
		return "", false
	}
	id := strings.TrimPrefix(name, binaryPrefix)
	if !validPluginID.MatchString(id) {
		return "", false
	}
	return id, true
}

func checkPermissions(dir, binPath string) error {
	info, err := os.Stat(binPath)
	if err != nil {
		return fmt.Errorf("stat plugin %s: %w", binPath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("plugin path %s is a directory", binPath)
	}
	if runtime.GOOS == "windows" {
		return nil
	}
	mode := info.Mode()
	if mode&0o111 == 0 {
		return fmt.Errorf("plugin %s is not executable", binPath)
	}
	if mode&0o002 != 0 {
		return fmt.Errorf("plugin %s is world-writable (mode %o)", binPath, mode.Perm())
	}
	dirInfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("stat plugin dir %s: %w", dir, err)
	}
	dirMode := dirInfo.Mode()
	if dirMode&0o002 != 0 && dirMode&os.ModeSticky == 0 {
		return fmt.Errorf("plugin directory %s is world-writable without sticky bit", dir)
	}
	return nil
}

func hashFileSHA256(path string) (string, error) {
	f, err := os.Open(path) //nolint:gosec // operator-chosen manifest or plugin path
	if err != nil {
		return "", fmt.Errorf("open plugin %s: %w", path, err)
	}
	defer func() { _ = f.Close() }()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", fmt.Errorf("hash plugin %s: %w", path, err)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// SanitizedEnv constructs a minimal allowlisted environment for plugin
// subprocesses so host cloud credentials and secrets never leak (Threat T4).
func SanitizedEnv() []string {
	allow := []string{"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TZ"}
	env := make([]string, 0, len(allow))
	for _, k := range allow {
		if v, ok := os.LookupEnv(k); ok {
			env = append(env, k+"="+v)
		}
	}
	return env
}
