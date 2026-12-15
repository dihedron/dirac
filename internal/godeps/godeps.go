// Package godeps finds the Go source of the dependencies a module really
// imports, transitively, from the vendor directory, the local module cache or,
// when allowed, after downloading it. Everything that comes from the module
// being scanned is untrusted, and so is every downloaded module: the go tool
// runs with a closed environment, builds nothing and never leaves the module
// proxy (spec .specs/diraq-go-dependencies.md, threats G1 to G9).
package godeps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

// maxPackages bounds the packages read from one module graph.
const maxPackages = 20000

// maxStderr bounds the go tool's error output kept for a diagnostic.
const maxStderr = 8 << 10

// Options configures a Resolver.
type Options struct {
	// Download lets go fetch the modules missing from the local cache.
	Download bool
	// Roots are the real directories dependency source may come from, besides
	// the module cache (the scan targets).
	Roots []string
	// Environ is the host environment the go tool's one is built from.
	Environ []string
	// MaxFileSize is the largest dependency file read, in bytes.
	MaxFileSize int64
	// Budget is the total size of dependency source read, in bytes.
	Budget int64
	Logger *slog.Logger
}

// File is a dependency source file to scan.
type File struct {
	// Abs is the real path of the file.
	Abs string
	// Rel is the virtual path used in the CBOM: @deps/<module>@<version>/...
	Rel string
	// Size in bytes.
	Size    int64
	Module  string
	Version string
}

// Result is what one module's dependencies came to.
type Result struct {
	Files       []File
	Diagnostics []*scannerv1.Diagnostic
	// Skipped counts the modules and packages that could not be scanned.
	Skipped int
}

// Resolver resolves module graphs, sharing the budget and the set of
// directories already taken.
type Resolver struct {
	opts      Options
	goBin     string
	modCache  string
	remaining int64
	seen      map[string]struct{}
	exhausted bool
}

// NewResolver finds the go tool and the module cache.
func NewResolver(ctx context.Context, opts Options) (*Resolver, error) {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	goBin, err := exec.LookPath("go")
	if err != nil {
		return nil, fmt.Errorf("dependency scanning needs the go tool: %w", err)
	}
	r := &Resolver{opts: opts, goBin: goBin, remaining: opts.Budget, seen: map[string]struct{}{}}
	out, err := r.run(ctx, "", false, "env", "GOMODCACHE")
	if err != nil {
		return nil, fmt.Errorf("find the module cache: %w", err)
	}
	r.modCache = strings.TrimSpace(string(out))
	if real, err := filepath.EvalSymlinks(r.modCache); err == nil {
		r.modCache = real
	}
	return r, nil
}

// Env builds the environment of the go tool from the host's: nothing outside
// the allowlist goes through, and the settings that could run code, change the
// toolchain or reach hosts named by the module are forced (G1, G2, G4).
func Env(host []string, download, vendor bool) []string {
	allow := map[string]bool{
		"PATH": true, "HOME": true, "TMPDIR": true, "TEMP": true, "TMP": true, "LANG": true, "TZ": true,
		"SYSTEMROOT": true, "USERPROFILE": true,
		"GOMODCACHE": true, "GOPATH": true, "GOCACHE": true,
		"GOPROXY": true, "GOSUMDB": true, "GOPRIVATE": true, "GONOPROXY": true,
		"HTTP_PROXY": true, "HTTPS_PROXY": true, "NO_PROXY": true,
		"http_proxy": true, "https_proxy": true, "no_proxy": true,
	}
	var env []string
	for _, kv := range host {
		k, _, ok := strings.Cut(kv, "=")
		if !ok || !allow[k] {
			continue
		}
		if k == "GOPROXY" && !download {
			continue
		}
		env = append(env, kv)
	}
	mod := "-mod=readonly"
	if vendor {
		mod = "-mod=vendor"
	}
	env = append(env, "GOTOOLCHAIN=local", "GOWORK=off", "GOFLAGS="+mod, "CGO_ENABLED=0", "GOVCS=*:off")
	if !download {
		env = append(env, "GOPROXY=off")
	}
	return env
}

func (r *Resolver) run(ctx context.Context, dir string, vendor bool, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, r.goBin, args...) //nolint:gosec // the go tool found by LookPath; the arguments are constants of this package
	cmd.Dir = dir
	cmd.Env = Env(r.opts.Environ, r.opts.Download, vendor)
	var stdout bytes.Buffer
	var stderr limited
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("go %s: %w: %s", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

// limited keeps the head of what is written to it.
type limited struct{ b bytes.Buffer }

func (l *limited) Write(p []byte) (int, error) {
	if room := maxStderr - l.b.Len(); room > 0 {
		l.b.Write(p[:min(room, len(p))])
	}
	return len(p), nil
}
func (l *limited) String() string { return l.b.String() }

type goPackage struct {
	ImportPath string
	Dir        string
	GoFiles    []string
	Standard   bool
	Module     *struct {
		Path    string
		Version string
		Main    bool
	}
	Error *struct{ Err string }
}

// decodePackages reads a go list -json stream, up to max packages.
func decodePackages(r io.Reader, limit int) ([]goPackage, error) {
	dec := json.NewDecoder(r)
	var pkgs []goPackage
	for {
		var p goPackage
		if err := dec.Decode(&p); err != nil {
			if errors.Is(err, io.EOF) {
				return pkgs, nil
			}
			return pkgs, fmt.Errorf("decode go list output: %w", err)
		}
		if len(pkgs) >= limit {
			return pkgs, fmt.Errorf("more than %d packages", limit)
		}
		pkgs = append(pkgs, p)
	}
}

func diag(sev scannerv1.Severity, code, loc, format string, args ...any) *scannerv1.Diagnostic {
	return &scannerv1.Diagnostic{Severity: sev, Code: code, Location: loc, Message: fmt.Sprintf(format, args...)}
}

// Resolve returns the dependency source reachable from the packages of the
// module in moduleDir (its go.mod directory), and what could not be had.
func (r *Resolver) Resolve(ctx context.Context, moduleDir, moduleRel string) (*Result, error) {
	res := &Result{}
	_, err := os.Stat(filepath.Join(moduleDir, "vendor", "modules.txt"))
	vendor := err == nil

	if r.opts.Download && !vendor {
		if _, err := r.run(ctx, moduleDir, false, "mod", "download"); err != nil {
			if ctx.Err() != nil {
				return nil, ctx.Err()
			}
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_DOWNLOAD_FAILED", moduleRel, "%v", err))
		}
	}

	out, err := r.run(ctx, moduleDir, vendor, "list", "-e", "-deps", "-test=false", "-buildvcs=false",
		"-json=ImportPath,Dir,GoFiles,Standard,Module,Error", "./...")
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		res.Skipped++
		res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_RESOLVE_FAILED", moduleRel, "%v", err))
		return res, nil
	}
	pkgs, err := decodePackages(bytes.NewReader(out), maxPackages)
	if err != nil {
		res.Skipped++
		res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_RESOLVE_FAILED", moduleRel, "%v", err))
	}

	roots := append([]string{r.modCache}, r.opts.Roots...)
	for _, p := range pkgs {
		if p.Standard || (p.Module != nil && p.Module.Main) {
			continue
		}
		if p.Error != nil || p.Dir == "" {
			msg := "no source"
			if p.Error != nil {
				msg = p.Error.Err
			}
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_PACKAGE_UNAVAILABLE", p.ImportPath, "%s", msg))
			continue
		}
		dir, err := filepath.EvalSymlinks(p.Dir)
		if err != nil || !within(dir, roots) {
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_OUTSIDE_ROOTS", p.ImportPath, "package of %s is outside the module cache and the scan roots: skipped", p.ImportPath))
			continue
		}
		if _, dup := r.seen[dir]; dup {
			continue
		}
		r.seen[dir] = struct{}{}
		r.addFiles(res, p, dir)
		if r.exhausted {
			break
		}
	}
	sort.Slice(res.Files, func(i, j int) bool { return res.Files[i].Rel < res.Files[j].Rel })
	return res, nil
}

// within tells whether dir is inside one of the roots.
func within(dir string, roots []string) bool {
	for _, root := range roots {
		if root == "" {
			continue
		}
		if rel, err := filepath.Rel(root, dir); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return true
		}
	}
	return false
}

func (r *Resolver) addFiles(res *Result, p goPackage, dir string) {
	mod, ver := p.ImportPath, ""
	if p.Module != nil {
		mod, ver = p.Module.Path, p.Module.Version
	}
	sub := strings.Trim(strings.TrimPrefix(p.ImportPath, mod), "/")
	base := "@deps/" + mod
	if ver != "" {
		base += "@" + ver
	}
	for _, name := range p.GoFiles {
		rel := path.Clean(path.Join(base, sub, name))
		if strings.Contains(rel, "..") || strings.ContainsAny(rel, `\`) || strings.HasSuffix(name, "_test.go") {
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_UNSAFE_PATH", p.ImportPath, "unsafe file name %q: skipped", name))
			continue
		}
		abs := filepath.Join(dir, name)
		info, err := os.Lstat(abs)
		if err != nil || !info.Mode().IsRegular() {
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_FILE_UNREADABLE", rel, "not a regular readable file: skipped"))
			continue
		}
		if r.opts.MaxFileSize > 0 && info.Size() > r.opts.MaxFileSize {
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_FILE_TOO_LARGE", rel, "%d bytes exceed the file limit: skipped", info.Size()))
			continue
		}
		if r.opts.Budget > 0 && info.Size() > r.remaining {
			r.exhausted = true
			res.Skipped++
			res.Diagnostics = append(res.Diagnostics, diag(scannerv1.Severity_SEVERITY_WARNING, "DEP_BUDGET_EXCEEDED", rel, "the dependency budget of %d bytes is spent: the remaining dependencies are not scanned", r.opts.Budget))
			return
		}
		r.remaining -= info.Size()
		res.Files = append(res.Files, File{Abs: abs, Rel: rel, Size: info.Size(), Module: mod, Version: ver})
	}
}
