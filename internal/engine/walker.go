package engine

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

const (
	headerSniffBytes = 8 * 1024
	defaultMaxSize   = 16 * 1024 * 1024
)

type discoveredFile struct {
	root    string
	absPath string
	relPath string // forward-slash relative path
	size    int64
}

type walkOptions struct {
	excludeGlobs   []string
	noGitIgnore    bool
	followSymlinks bool
	maxFileSize    int64
	logger         *slog.Logger
}

func walkTargets(targets []string, opts walkOptions) ([]discoveredFile, string, error) {
	if opts.maxFileSize <= 0 {
		opts.maxFileSize = defaultMaxSize
	}
	var all []discoveredFile
	targetName := "dirac-target"
	if len(targets) == 1 {
		if abs, err := filepath.Abs(targets[0]); err == nil {
			targetName = filepath.Base(abs)
		}
	}

	for _, rawTarget := range targets {
		absTarget, err := filepath.Abs(rawTarget)
		if err != nil {
			return nil, "", fmt.Errorf("resolve target %s: %w", rawTarget, err)
		}
		realRoot, err := filepath.EvalSymlinks(absTarget)
		if err != nil {
			return nil, "", fmt.Errorf("stat target %s: %w", rawTarget, err)
		}
		info, err := os.Stat(realRoot)
		if err != nil {
			return nil, "", fmt.Errorf("stat target %s: %w", rawTarget, err)
		}
		if !info.IsDir() {
			if info.Size() > opts.maxFileSize {
				opts.logger.Warn("skipping file exceeding max size", "path", rawTarget, "size", info.Size(), "max_size", opts.maxFileSize)
				continue
			}
			all = append(all, discoveredFile{
				root:    filepath.Dir(realRoot),
				absPath: realRoot,
				relPath: filepath.Base(realRoot),
				size:    info.Size(),
			})
			continue
		}

		var ignorePatterns []string
		if !opts.noGitIgnore {
			ignorePatterns = loadGitIgnore(filepath.Join(realRoot, ".gitignore"))
		}

		visitedDirs := map[string]struct{}{realRoot: {}}
		if err := walkDir(realRoot, realRoot, "", ignorePatterns, visitedDirs, opts, &all); err != nil {
			return nil, "", err
		}
	}

	if len(targets) > 1 {
		prefixByRoot(all)
	}

	sort.Slice(all, func(i, j int) bool {
		if all[i].relPath != all[j].relPath {
			return all[i].relPath < all[j].relPath
		}
		return all[i].absPath < all[j].absPath
	})
	return all, targetName, nil
}

// prefixByRoot starts each path with the name of the directory its target is
// in (with -2, -3... when names repeat), so that with several targets a finding
// names its project and files of one never serve as context of another.
func prefixByRoot(files []discoveredFile) {
	prefixes := make(map[string]string)
	taken := make(map[string]bool)
	for i, f := range files {
		prefix, ok := prefixes[f.root]
		if !ok {
			name := filepath.Base(f.root)
			prefix = name
			for n := 2; taken[prefix]; n++ {
				prefix = fmt.Sprintf("%s-%d", name, n)
			}
			prefixes[f.root], taken[prefix] = prefix, true
		}
		files[i].relPath = prefix + "/" + f.relPath
	}
}

func walkDir(realRoot, curDir, relDir string, ignorePatterns []string, visited map[string]struct{}, opts walkOptions, out *[]discoveredFile) error {
	entries, err := os.ReadDir(curDir)
	if err != nil {
		return fmt.Errorf("read dir %s: %w", curDir, err)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, entry := range entries {
		name := entry.Name()
		if name == ".git" {
			continue
		}
		rel := name
		if relDir != "" {
			rel = relDir + "/" + name
		}
		abs := filepath.Join(curDir, name)
		isDir := entry.IsDir()

		// Handle symlinks safely (Threat T3).
		if entry.Type()&fs.ModeSymlink != 0 {
			if !opts.followSymlinks {
				continue
			}
			resolved, err := filepath.EvalSymlinks(abs)
			if err != nil {
				opts.logger.Warn("skipping broken symlink", "path", rel, "error", err)
				continue
			}
			if !isWithinRoot(realRoot, resolved) {
				opts.logger.Warn("skipping symlink escaping target root", "path", rel)
				continue
			}
			st, err := os.Stat(resolved)
			if err != nil {
				continue
			}
			if st.IsDir() {
				if _, seen := visited[resolved]; seen {
					opts.logger.Warn("skipping symlink cycle", "path", rel)
					continue
				}
				visited[resolved] = struct{}{}
				if matchesAnyGlob(rel, true, opts.excludeGlobs, ignorePatterns) {
					continue
				}
				if err := walkDir(realRoot, resolved, rel, ignorePatterns, visited, opts, out); err != nil {
					return err
				}
				continue
			}
			isDir = false
			abs = resolved
		}

		if matchesAnyGlob(rel, isDir, opts.excludeGlobs, ignorePatterns) {
			continue
		}

		if isDir {
			visited[abs] = struct{}{}
			if err := walkDir(realRoot, abs, rel, ignorePatterns, visited, opts, out); err != nil {
				return err
			}
			continue
		}

		info, err := os.Stat(abs)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if info.Size() > opts.maxFileSize {
			opts.logger.Info("skipping file exceeding max size", "path", rel, "size", info.Size(), "max_size", opts.maxFileSize)
			continue
		}

		*out = append(*out, discoveredFile{
			root:    realRoot,
			absPath: abs,
			relPath: rel,
			size:    info.Size(),
		})
	}
	return nil
}

func isWithinRoot(root, candidate string) bool {
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func loadGitIgnore(p string) []string {
	f, err := os.Open(p) //nolint:gosec // scanning the named files is the job
	if err != nil {
		return nil
	}
	defer func() { _ = f.Close() }()

	var patterns []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		patterns = append(patterns, line)
	}
	return patterns
}

func matchesAnyGlob(rel string, isDir bool, excludeGlobs, gitIgnore []string) bool {
	for _, pat := range excludeGlobs {
		if matchPattern(pat, rel, isDir) {
			return true
		}
	}
	return gitIgnored(rel, isDir, gitIgnore)
}

// gitIgnored applies the lines of the target's .gitignore: the last one that
// matches wins, "!" takes a path back in, and a pattern holding a "/" before
// its end is relative to the target. As in git, nothing below an ignored
// directory can be taken back, because the walk does not enter it. .gitignore
// files of subdirectories are not read.
func gitIgnored(rel string, isDir bool, patterns []string) bool {
	ignored := false
	for _, line := range patterns {
		pat, negated := strings.CutPrefix(line, "!")
		pat, dirOnly := strings.CutSuffix(pat, "/")
		if pat == "" || (dirOnly && !isDir) {
			continue
		}
		anchored := strings.Contains(pat, "/") && !strings.HasPrefix(pat, "**/") && !strings.HasSuffix(pat, "/**")
		var matched bool
		if anchored {
			matched, _ = path.Match(strings.TrimPrefix(pat, "/"), rel)
		} else {
			matched = matchPattern(pat, rel, isDir)
		}
		if matched {
			ignored = !negated
		}
	}
	return ignored
}

func matchPattern(pattern, rel string, isDir bool) bool {
	pat := strings.TrimSpace(pattern)
	if pat == "" {
		return false
	}
	dirOnly := strings.HasSuffix(pat, "/")
	pat = strings.TrimSuffix(pat, "/")
	pat = strings.TrimPrefix(pat, "/")
	if dirOnly && !isDir {
		// Also match descendants inside ignored directory.
		if rel == pat || strings.HasPrefix(rel, pat+"/") {
			return true
		}
		return false
	}

	// Handle simple ** prefix or suffix globs (e.g. "excluded/**", "**/testdata/**").
	if strings.HasSuffix(pat, "/**") {
		prefix := strings.TrimSuffix(pat, "/**")
		if rel == prefix || strings.HasPrefix(rel, prefix+"/") {
			return true
		}
	}
	if strings.HasPrefix(pat, "**/") {
		sub := strings.TrimPrefix(pat, "**/")
		if matchPattern(sub, rel, isDir) {
			return true
		}
		parts := strings.Split(rel, "/")
		for i := 1; i < len(parts); i++ {
			if matchPattern(sub, strings.Join(parts[i:], "/"), isDir) {
				return true
			}
		}
	}

	if ok, _ := path.Match(pat, rel); ok {
		return true
	}
	if !strings.Contains(pat, "/") {
		if ok, _ := path.Match(pat, path.Base(rel)); ok {
			return true
		}
	}
	return false
}

// isLikelyBinary inspects up to 8 KiB for NUL bytes or invalid UTF-8 sequences.
func isLikelyBinary(sample []byte) bool {
	if len(sample) == 0 {
		return false
	}
	if bytes.IndexByte(sample, 0) >= 0 {
		return true
	}
	// Trim up to 3 trailing bytes in case the sample cut mid-rune.
	check := sample
	if len(check) == headerSniffBytes {
		for i := 0; i < 3 && len(check) > 0 && !utf8.Valid(check); i++ {
			check = check[:len(check)-1]
		}
	}
	return !utf8.Valid(check)
}

func readHeaderSample(absPath string) ([]byte, error) {
	f, err := os.Open(absPath) //nolint:gosec // scanning the named files is the job
	if err != nil {
		return nil, fmt.Errorf("open %s: %w", absPath, err)
	}
	defer func() { _ = f.Close() }()

	buf := make([]byte, headerSniffBytes)
	n, err := f.Read(buf)
	if err != nil && err != io.EOF {
		return nil, fmt.Errorf("read header %s: %w", absPath, err)
	}
	return buf[:n], nil
}
