// Package engine orchestrates safe directory walking, two-stage file routing,
// sibling context attachment, concurrent plugin dispatch, defense-in-depth
// redaction, and CycloneDX 1.7 CBOM assembly.
package engine

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/dihedron/diraq/internal/cbom"
	"github.com/dihedron/diraq/internal/godeps"
	"github.com/dihedron/diraq/internal/pluginhost"
	"github.com/dihedron/diraq/internal/redaction"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

const (
	goContextBudgetBytes = 2 * 1024 * 1024
	tfContextBudgetBytes = 1 * 1024 * 1024
)

// ScannerClient is the minimal plugin interface required by Engine.
type ScannerClient interface {
	ID() string
	Metadata() *scannerv1.DescribeResponse
	Match(ctx context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error)
	Scan(ctx context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error)
}

// WrapManager returns the running plugins of a pluginhost.Manager as ScannerClients.
func WrapManager(mgr *pluginhost.Manager) []ScannerClient {
	all := mgr.All()
	out := make([]ScannerClient, 0, len(all))
	for _, p := range all {
		out = append(out, p)
	}
	return out
}

// Config configures a scan Engine run.
type Config struct {
	Scanners       []ScannerClient
	ExcludeGlobs   []string
	NoGitIgnore    bool
	IncludeTests   bool
	FollowSymlinks bool
	MaxFileSize    int64
	Concurrency    int
	FileTimeout    time.Duration
	FailOnError    bool
	DiraqVersion   string
	Deterministic  bool
	Pretty         bool
	// ScanDependencies also scans the source of the Go packages the scanned
	// modules import, transitively, from vendor/ or the local module cache.
	ScanDependencies bool
	// DownloadDependencies lets the go tool fetch missing modules; it implies
	// ScanDependencies.
	DownloadDependencies bool
	// DependencyBudget caps the dependency source read, in bytes (0: 256 MiB).
	DependencyBudget int64
	Logger           *slog.Logger
}

// defaultDependencyBudget is the dependency source read when none is set.
const defaultDependencyBudget = 256 << 20

// Result summarizes a completed scan run.
type Result struct {
	CBOM         []byte
	FilesScanned int
	FilesErrored int
	Diagnostics  []*scannerv1.Diagnostic
}

// Engine coordinates file discovery, plugin routing, and CBOM generation.
type Engine struct {
	cfg Config
	// Go files known to declare no constant, by absolute path
	noConst sync.Map
}

// New constructs a new scan Engine.
func New(cfg Config) *Engine {
	if cfg.MaxFileSize <= 0 {
		cfg.MaxFileSize = defaultMaxSize
	}
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = runtime.NumCPU()
		if cfg.Concurrency < 1 {
			cfg.Concurrency = 1
		}
	}
	if cfg.DownloadDependencies {
		cfg.ScanDependencies = true
	}
	if cfg.DependencyBudget <= 0 {
		cfg.DependencyBudget = defaultDependencyBudget
	}
	if cfg.FileTimeout <= 0 {
		cfg.FileTimeout = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Engine{cfg: cfg}
}

type scanJob struct {
	file    discoveredFile
	scanner ScannerClient
}

type scanOutcome struct {
	result      cbom.ScannerResult
	diagnostics []*scannerv1.Diagnostic
	err         error
}

// Run walks all targets, routes files to matching scanners, scrubs outputs,
// and returns the encoded CycloneDX 1.7 CBOM.
func (e *Engine) Run(ctx context.Context, targets []string) (*Result, error) {
	if len(targets) == 0 {
		return nil, fmt.Errorf("engine: at least one target path is required")
	}

	files, targetName, err := walkTargets(targets, walkOptions{
		excludeGlobs:   e.cfg.ExcludeGlobs,
		noGitIgnore:    e.cfg.NoGitIgnore,
		followSymlinks: e.cfg.FollowSymlinks,
		maxFileSize:    e.cfg.MaxFileSize,
		logger:         e.cfg.Logger,
	})
	if err != nil {
		return nil, err
	}

	// Index files by directory for bounded sibling context attachment.
	dirIndex := make(map[string][]discoveredFile)
	for _, f := range files {
		dir := path.Dir(f.relPath)
		dirIndex[dir] = append(dirIndex[dir], f)
	}

	// Route candidate files across scanners (two-stage: extension/glob then Match).
	var jobs []scanJob
	// files that could not be matched, read, parsed or scanned
	errored := make(map[string]struct{})
	var firstErr error
	fail := func(f discoveredFile, err error) {
		errored[f.absPath] = struct{}{}
		if firstErr == nil {
			firstErr = err
		}
	}
	// the source of the dependencies of the Go modules found, by virtual path
	var (
		deps      map[string]godeps.File
		depDiags  []*scannerv1.Diagnostic
		depSkips  int
		depJobs   []scanJob
		depModule = map[string]struct{}{}
	)
	if e.cfg.ScanDependencies {
		var depFiles []discoveredFile
		deps, depFiles, depDiags, depSkips, err = e.resolveDependencies(ctx, files)
		if err != nil {
			return nil, err
		}
		for _, df := range depFiles {
			dir := path.Dir(df.relPath)
			dirIndex[dir] = append(dirIndex[dir], df)
			depModule[deps[df.relPath].Module+"@"+deps[df.relPath].Version] = struct{}{}
		}
		if gs := scannerByID(e.cfg.Scanners, "go-sources"); gs != nil {
			for _, df := range depFiles {
				depJobs = append(depJobs, scanJob{file: df, scanner: gs})
			}
		} else if len(depFiles) > 0 {
			depDiags = append(depDiags, &scannerv1.Diagnostic{
				Severity: scannerv1.Severity_SEVERITY_WARNING,
				Code:     "DEP_NO_GO_SCANNER",
				Message:  "the go-sources scanner is not enabled: the source of dependencies is not scanned",
			})
			depSkips++
		}
	}
	for _, f := range files {
		if err := ctx.Err(); err != nil {
			return nil, fmt.Errorf("scan cancelled during routing: %w", err)
		}
		candidates := matchingCandidates(f.relPath, e.cfg.Scanners)
		if len(candidates) == 0 {
			continue
		}
		header, err := readHeaderSample(f.absPath)
		if err != nil {
			e.cfg.Logger.Error("read file header", "path", f.relPath, "error", err)
			fail(f, fmt.Errorf("read %s: %w", f.relPath, err))
			continue
		}
		if isLikelyBinary(header) {
			continue
		}
		// Filter candidates by plugin-declared max size and determine whether
		// any candidate needs content matching before reading full files.
		var eligible []ScannerClient
		needsContentMatch := false
		for _, sc := range candidates {
			meta := sc.Metadata()
			if meta != nil && meta.GetMaxFileSizeBytes() > 0 && uint64(f.size) > meta.GetMaxFileSizeBytes() {
				continue
			}
			eligible = append(eligible, sc)
			if meta != nil && meta.GetRequiresContentMatch() {
				needsContentMatch = true
			}
		}
		if len(eligible) == 0 {
			continue
		}

		// the keys that identify a Terraform plan or state can come after any
		// amount of other JSON, so those files are matched on all their content
		sample := header
		if needsContentMatch {
			if name := strings.ToLower(path.Base(f.relPath)); path.Ext(name) == ".json" || strings.Contains(name, ".tfstate") {
				if sample, err = os.ReadFile(f.absPath); err != nil {
					e.cfg.Logger.Error("read file to match", "path", f.relPath, "error", err)
					fail(f, fmt.Errorf("read %s: %w", f.relPath, err))
					continue
				}
			}
		}
		for _, sc := range eligible {
			meta := sc.Metadata()
			if meta != nil && meta.GetRequiresContentMatch() {
				mctx, cancel := context.WithTimeout(ctx, e.cfg.FileTimeout)
				mresp, err := sc.Match(mctx, &scannerv1.MatchRequest{
					RelativePath:   f.relPath,
					HeaderSample:   sample,
					TotalSizeBytes: uint64(f.size),
				})
				cancel()
				if err != nil {
					e.cfg.Logger.Error("plugin match error", "plugin_id", sc.ID(), "path", f.relPath, "error", err)
					fail(f, fmt.Errorf("match %s: %w", f.relPath, err))
					continue
				}
				if !mresp.GetMatched() {
					continue
				}
			}
			jobs = append(jobs, scanJob{file: f, scanner: sc})
		}
	}

	jobs = append(jobs, depJobs...)

	// Execute scan jobs concurrently with a bounded worker pool. Each outcome
	// goes to its job's slot, so the merge order does not depend on which
	// plugin call finishes first.
	jobCh := make(chan int)
	outcomes := make([]scanOutcome, len(jobs))

	var wg sync.WaitGroup
	for range min(e.cfg.Concurrency, len(jobs)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobCh {
				outcomes[i] = e.executeJob(ctx, jobs[i], dirIndex, deps)
			}
		}()
	}

feed:
	for i := range jobs {
		select {
		case <-ctx.Done():
			break feed
		case jobCh <- i:
		}
	}
	close(jobCh)
	wg.Wait()

	// a cancelled or timed out scan has files it never looked at: a CBOM of
	// the rest would pass for a complete inventory
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("scan incomplete: %w", err)
	}

	scanned := make(map[string]struct{})
	nDepScanned := 0
	var (
		results  []cbom.ScannerResult
		allDiags []*scannerv1.Diagnostic
	)
	for i, out := range outcomes {
		f := jobs[i].file
		if _, isDep := deps[f.relPath]; isDep {
			nDepScanned++
		} else {
			scanned[f.absPath] = struct{}{}
		}
		if out.err != nil {
			fail(f, out.err)
			continue
		}
		results = append(results, out.result)
		for _, d := range out.diagnostics {
			level := slog.LevelWarn
			if d.GetSeverity() == scannerv1.Severity_SEVERITY_ERROR {
				level = slog.LevelError
				fail(f, fmt.Errorf("%s: %s: %s", f.relPath, d.GetCode(), d.GetMessage()))
			}
			e.cfg.Logger.Log(ctx, level, d.GetMessage(), "plugin_id", jobs[i].scanner.ID(), "path", f.relPath, "code", d.GetCode(), "line", d.GetLine())
		}
		allDiags = append(allDiags, out.diagnostics...)
	}

	if e.cfg.ScanDependencies {
		for _, d := range depDiags {
			e.cfg.Logger.Warn(d.GetMessage(), "code", d.GetCode(), "path", d.GetLocation())
		}
		allDiags = append(allDiags, depDiags...)
		allDiags = append(allDiags, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_INFO,
			Code:     "DEP_SUMMARY",
			Message:  fmt.Sprintf("dependencies: %d file(s) of %d module(s) scanned, %d module(s) or package(s) skipped", nDepScanned, len(depModule), depSkips),
		})
		if e.cfg.FailOnError && depSkips > 0 && firstErr == nil {
			firstErr = fmt.Errorf("%d dependency module(s) or package(s) could not be scanned", depSkips)
		}
	}
	if e.cfg.FailOnError && (len(errored) > 0 || depSkips > 0) {
		return nil, fmt.Errorf("scan failed on %d file(s) and %d dependency item(s): %w", len(errored), depSkips, firstErr)
	}

	builder := cbom.NewBuilder(cbom.Options{
		TargetName:    targetName,
		DiraqVersion:  e.cfg.DiraqVersion,
		FilesScanned:  len(scanned),
		FilesErrored:  len(errored),
		Deterministic: e.cfg.Deterministic,
		Pretty:        e.cfg.Pretty,
	})
	for _, r := range results {
		builder.AddResult(r)
	}

	raw, err := builder.EncodeJSON()
	if err != nil {
		return nil, err
	}

	return &Result{
		CBOM:         raw,
		FilesScanned: len(scanned),
		FilesErrored: len(errored),
		Diagnostics:  allDiags,
	}, nil
}

func (e *Engine) executeJob(ctx context.Context, job scanJob, dirIndex map[string][]discoveredFile, deps map[string]godeps.File) scanOutcome {
	content, err := os.ReadFile(job.file.absPath)
	if err != nil {
		e.cfg.Logger.Error("read target file", "path", job.file.relPath, "error", err)
		return scanOutcome{err: fmt.Errorf("read %s: %w", job.file.relPath, err)}
	}

	ctxFiles := e.buildContextFiles(job.file, job.scanner.ID(), dirIndex)
	allowedPaths := map[string]struct{}{job.file.relPath: {}}
	for _, cf := range ctxFiles {
		allowedPaths[cf.RelativePath] = struct{}{}
	}

	opts := map[string]string{}
	if e.cfg.IncludeTests {
		opts["include_tests"] = "true"
	}

	sctx, cancel := context.WithTimeout(ctx, e.cfg.FileTimeout)
	defer cancel()

	resp, err := job.scanner.Scan(sctx, &scannerv1.ScanRequest{
		RelativePath: job.file.relPath,
		Content:      content,
		Options:      opts,
		ContextFiles: ctxFiles,
	})
	if err != nil {
		e.cfg.Logger.Error("plugin scan failed", "plugin_id", job.scanner.ID(), "path", job.file.relPath, "error", err)
		return scanOutcome{err: err}
	}

	// Defense-in-depth scrubbing (Threat T2) and path validation (Threat T6).
	redaction.ScrubResponse(resp)
	if dep, ok := deps[job.file.relPath]; ok {
		tagDependency(resp, dep)
	}
	extraDiags := sanitizeLocations(resp, allowedPaths, job.scanner.ID())

	meta := job.scanner.Metadata()
	scannerName := "diraq-scanner-" + job.scanner.ID()
	scannerVersion := "0.0.0"
	if meta != nil {
		if meta.GetName() != "" {
			scannerName = meta.GetName()
		}
		if meta.GetVersion() != "" {
			scannerVersion = meta.GetVersion()
		}
	}

	diags := append([]*scannerv1.Diagnostic(nil), resp.GetDiagnostics()...)
	diags = append(diags, extraDiags...)

	return scanOutcome{
		result: cbom.ScannerResult{
			ScannerID:      job.scanner.ID(),
			ScannerName:    scannerName,
			ScannerVersion: scannerVersion,
			Response:       resp,
		},
		diagnostics: diags,
	}
}

func matchingCandidates(relPath string, scanners []ScannerClient) []ScannerClient {
	ext := strings.ToLower(path.Ext(relPath))
	base := path.Base(relPath)
	// globs ignore case, like extensions: Main.TF.JSON is still Terraform
	lowerBase, lowerPath := strings.ToLower(base), strings.ToLower(relPath)
	var out []ScannerClient
	for _, sc := range scanners {
		meta := sc.Metadata()
		if meta == nil {
			continue
		}
		matched := false
		for _, e := range meta.GetExtensions() {
			if strings.ToLower(e) == ext {
				matched = true
				break
			}
		}
		if !matched {
			for _, g := range meta.GetFilenameGlobs() {
				g = strings.ToLower(g)
				if ok, _ := path.Match(g, lowerBase); ok {
					matched = true
					break
				}
				if ok, _ := path.Match(g, lowerPath); ok {
					matched = true
					break
				}
			}
		}
		if matched {
			out = append(out, sc)
		}
	}
	return out
}

func (e *Engine) buildContextFiles(target discoveredFile, scannerID string, dirIndex map[string][]discoveredFile) []*scannerv1.ContextFile {
	siblings := dirIndex[path.Dir(target.relPath)]
	if len(siblings) <= 1 {
		return nil
	}

	var budget int64
	var want func(rel string) bool
	switch scannerID {
	case "go-sources":
		budget = goContextBudgetBytes
		want = func(rel string) bool {
			return strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")
		}
	case "terraform-hcl":
		budget = tfContextBudgetBytes
		want = func(rel string) bool {
			base := strings.ToLower(path.Base(rel))
			return base == "variables.tf" || base == "locals.tf" || strings.HasSuffix(base, ".auto.tfvars") || strings.HasSuffix(base, ".auto.tfvars.json")
		}
	default:
		return nil
	}

	var (
		out  []*scannerv1.ContextFile
		used int64
	)
	for _, sib := range siblings {
		if sib.relPath == target.relPath || !want(sib.relPath) {
			continue
		}
		// the Go scanner takes only constants from its siblings: sending the
		// others made a folder of n files cost n² reads and parses
		if _, skip := e.noConst.Load(sib.absPath); skip && scannerID == "go-sources" {
			continue
		}
		if used+sib.size > budget {
			break
		}
		data, err := os.ReadFile(sib.absPath)
		if err != nil {
			continue
		}
		if scannerID == "go-sources" && !bytes.Contains(data, []byte("const")) {
			e.noConst.Store(sib.absPath, true)
			continue
		}
		used += int64(len(data))
		out = append(out, &scannerv1.ContextFile{
			RelativePath: sib.relPath,
			Content:      data,
		})
	}
	return out
}

// sanitizeLocations strips any Occurrence.Location that escapes the workspace
// or points outside the scanned file and its attached context (Threat T6).
func sanitizeLocations(resp *scannerv1.ScanResponse, allowed map[string]struct{}, scannerID string) []*scannerv1.Diagnostic {
	if resp == nil {
		return nil
	}
	var diags []*scannerv1.Diagnostic
	for _, asset := range resp.Assets {
		if asset == nil {
			continue
		}
		clean := make([]*scannerv1.Occurrence, 0, len(asset.Occurrences))
		for _, occ := range asset.Occurrences {
			if occ == nil {
				continue
			}
			loc := filepath.ToSlash(path.Clean(occ.Location))
			if loc == "." || strings.HasPrefix(loc, "/") || strings.HasPrefix(loc, "..") {
				diags = append(diags, &scannerv1.Diagnostic{
					Severity: scannerv1.Severity_SEVERITY_WARNING,
					Code:     "INVALID_OCCURRENCE_PATH",
					Message:  fmt.Sprintf("scanner %s returned unsafe location %q; dropped", scannerID, occ.Location),
				})
				continue
			}
			if _, ok := allowed[loc]; !ok {
				diags = append(diags, &scannerv1.Diagnostic{
					Severity: scannerv1.Severity_SEVERITY_WARNING,
					Code:     "UNEXPECTED_OCCURRENCE_PATH",
					Message:  fmt.Sprintf("scanner %s returned location %q outside scanned file; dropped", scannerID, occ.Location),
				})
				continue
			}
			occ.Location = loc
			clean = append(clean, occ)
		}
		asset.Occurrences = clean
	}
	return diags
}

func scannerByID(scanners []ScannerClient, id string) ScannerClient {
	for _, sc := range scanners {
		if sc.ID() == id {
			return sc
		}
	}
	return nil
}

// tagDependency marks what was found in a dependency, so that it is never
// taken for a finding in the code that was scanned.
func tagDependency(resp *scannerv1.ScanResponse, dep godeps.File) {
	for _, a := range resp.GetAssets() {
		if a == nil {
			continue
		}
		if a.Attributes == nil {
			a.Attributes = map[string]string{}
		}
		a.Attributes["diraq:scope"] = "dependency"
		a.Attributes["diraq:module"] = dep.Module
		a.Attributes["diraq:level"] = "source"
		if dep.Version != "" {
			a.Attributes["diraq:module-version"] = dep.Version
		}
	}
}

// resolveDependencies finds the dependency source of every go.mod among the
// files and returns it as files with virtual paths, apart from what the walk
// already found (vendor/).
func (e *Engine) resolveDependencies(ctx context.Context, files []discoveredFile) (map[string]godeps.File, []discoveredFile, []*scannerv1.Diagnostic, int, error) {
	var (
		mods  []discoveredFile
		roots []string
		known = map[string]struct{}{}
		seen  = map[string]struct{}{}
	)
	for _, f := range files {
		known[f.absPath] = struct{}{}
		if _, ok := seen[f.root]; !ok && f.root != "" {
			seen[f.root] = struct{}{}
			roots = append(roots, f.root)
		}
		if path.Base(f.relPath) == "go.mod" {
			mods = append(mods, f)
		}
	}
	if len(mods) == 0 {
		return nil, nil, nil, 0, nil
	}
	r, err := godeps.NewResolver(ctx, godeps.Options{
		Download:    e.cfg.DownloadDependencies,
		Roots:       roots,
		Environ:     os.Environ(),
		MaxFileSize: e.cfg.MaxFileSize,
		Budget:      e.cfg.DependencyBudget,
		Logger:      e.cfg.Logger,
	})
	if err != nil {
		return nil, nil, nil, 0, err
	}
	var (
		deps  = map[string]godeps.File{}
		out   []discoveredFile
		diags []*scannerv1.Diagnostic
		skips int
	)
	for _, m := range mods {
		res, err := r.Resolve(ctx, filepath.Dir(m.absPath), m.relPath)
		if err != nil {
			return nil, nil, nil, 0, fmt.Errorf("resolve dependencies of %s: %w", m.relPath, err)
		}
		diags = append(diags, res.Diagnostics...)
		skips += res.Skipped
		for _, f := range res.Files {
			if _, dup := known[f.Abs]; dup {
				continue
			}
			if _, dup := deps[f.Rel]; dup {
				continue
			}
			deps[f.Rel] = f
			out = append(out, discoveredFile{absPath: f.Abs, relPath: f.Rel, size: f.Size})
		}
	}
	return deps, out, diags, skips, nil
}
