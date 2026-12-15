// Package scan implements the `diraq scan` command.
package scan

import (
	"context"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"time"

	"github.com/dihedron/diraq/internal/command"
	"github.com/dihedron/diraq/internal/engine"
	"github.com/dihedron/diraq/internal/pluginhost"
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
)

// maxScanFileSize reserves 4 MiB below pluginapi.MaxMessageSize (64 MiB) for
// Protobuf framing and attached sibling context files (up to 2 MiB).
const maxScanFileSize = pluginapi.MaxMessageSize - 4*1024*1024

// Command implements `diraq scan [flags] <target>...`.
type Command struct {
	Output                 string        `short:"o" long:"output" env:"DIRAQ_OUTPUT" default:"-" description:"Output file path for CycloneDX 1.7 JSON ('-' for stdout)"`
	PluginDirs             []string      `long:"plugin-dir" description:"Directory containing diraq-scanner-* binaries (repeatable)"`
	ChecksumFile           string        `long:"plugin-checksums" env:"DIRAQ_PLUGIN_CHECKSUMS" description:"Path to SHA-256 checksum manifest"`
	AllowUnverifiedPlugins bool          `long:"allow-unverified-plugins" description:"Permit running plugins without checksum verification"`
	Scanners               string        `long:"scanners" env:"DIRAQ_SCANNERS" description:"Comma-separated allowlist of scanner IDs"`
	Exclude                []string      `long:"exclude" description:"Glob pattern to exclude (repeatable)"`
	NoGitIgnore            bool          `long:"no-gitignore" description:"Do not honor .gitignore files"`
	IncludeTests           bool          `long:"include-tests" description:"Include test source files (e.g. *_test.go)"`
	FollowSymlinks         bool          `long:"follow-symlinks" description:"Follow symlinks within target root"`
	MaxFileSize            string        `long:"max-file-size" default:"16MiB" description:"Maximum file size per scanned file (at most 60MiB)"`
	Concurrency            int           `long:"concurrency" description:"Maximum concurrent file scans (default NumCPU)"`
	FileTimeout            time.Duration `long:"file-timeout" default:"30s" description:"Per-file scan RPC timeout"`
	Timeout                time.Duration `long:"timeout" default:"10m" description:"Overall scan timeout"`
	FailOnError            bool          `long:"fail-on-error" description:"Exit non-zero if any file fails to parse or scan"`
	ScanDependencies       bool          `long:"scan-dependencies" env:"DIRAQ_SCAN_DEPENDENCIES" description:"Also scan the source of the Go packages the scanned modules import, transitively (vendor/ or the local module cache)"`
	DownloadDependencies   bool          `long:"download-dependencies" env:"DIRAQ_DOWNLOAD_DEPENDENCIES" description:"Also download the Go modules missing from the module cache (implies --scan-dependencies; needs the go tool and network)"`
	DependencyBudget       string        `long:"dependency-budget" default:"256MiB" description:"Maximum total size of dependency source read per scan"`
	Compact                bool          `long:"compact" description:"Emit compact (non-indented) JSON"`
	Deterministic          bool          `long:"deterministic" description:"Omit volatile timestamp and use deterministic serialNumber"`
	Args                   struct {
		Targets []string `positional-arg-name:"target" required:"true"`
	} `positional-args:"yes"`

	RT *command.Runtime `no-flag:"true"`
}

// Execute runs `diraq scan`.
func (c *Command) Execute(_ []string) error {
	maxBytes, err := command.ParseByteSize(c.MaxFileSize)
	if err != nil {
		return command.WrapExit(command.ExitUsage, err)
	}
	if maxBytes > maxScanFileSize {
		return command.WrapExit(command.ExitUsage, fmt.Errorf("--max-file-size %s exceeds maximum supported limit of 60MiB (gRPC message ceiling is 64MiB)", c.MaxFileSize))
	}

	budget, err := command.ParseByteSize(c.DependencyBudget)
	if err != nil {
		return command.WrapExit(command.ExitUsage, fmt.Errorf("--dependency-budget: %w", err))
	}

	var allowlist []string
	if strings.TrimSpace(c.Scanners) != "" {
		for _, part := range strings.Split(c.Scanners, ",") {
			if p := strings.TrimSpace(part); p != "" {
				allowlist = append(allowlist, p)
			}
		}
	}

	ctx := c.RT.Ctx
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}

	mgr, err := pluginhost.Start(ctx, pluginhost.StartOptions{
		PluginDirs:             c.PluginDirs,
		ChecksumFile:           c.ChecksumFile,
		Allowlist:              allowlist,
		AllowUnverifiedPlugins: c.AllowUnverifiedPlugins,
		Logger:                 c.RT.Logger,
	})
	if err != nil {
		if errors.Is(err, pluginhost.ErrPluginNotFound) {
			return command.WrapExit(command.ExitUsage, err)
		}
		return err
	}
	defer mgr.Close()

	scanners := engine.WrapManager(mgr)
	if len(scanners) == 0 {
		return command.WrapExit(command.ExitRuntime, fmt.Errorf("no scanner plugins found"))
	}

	concurrency := c.Concurrency
	if concurrency <= 0 {
		concurrency = runtime.NumCPU()
	}

	eng := engine.New(engine.Config{
		Scanners:       scanners,
		ExcludeGlobs:   c.Exclude,
		NoGitIgnore:    c.NoGitIgnore,
		IncludeTests:   c.IncludeTests,
		FollowSymlinks: c.FollowSymlinks,
		MaxFileSize:    maxBytes,
		Concurrency:    concurrency,
		FileTimeout:    c.FileTimeout,
		FailOnError:    c.FailOnError,
		DiraqVersion:   metadata.Version,
		Deterministic:  c.Deterministic,
		Pretty:         !c.Compact,
		Logger:         c.RT.Logger,

		ScanDependencies:     c.ScanDependencies,
		DownloadDependencies: c.DownloadDependencies,
		DependencyBudget:     budget,
	})

	res, err := eng.Run(ctx, c.Args.Targets)
	if err != nil {
		return err
	}

	if c.Output == "" || c.Output == "-" {
		_, err = c.RT.Stdout.Write(res.CBOM)
		return err
	}
	return command.WriteFileAtomic(c.Output, res.CBOM)
}
