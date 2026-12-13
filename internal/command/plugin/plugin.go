// Package plugin implements the `dirac plugin <list|info|verify>` commands.
package plugin

import (
	"encoding/json"
	"fmt"
	"strings"
	"text/tabwriter"

	"github.com/dihedron/dirac/internal/command"
	"github.com/dihedron/dirac/internal/pluginhost"
)

// Command groups plugin management subcommands (`dirac plugin <verb>`).
type Command struct {
	List   ListCommand   `command:"list" description:"List discovered scanner plugins"`
	Info   InfoCommand   `command:"info" description:"Show metadata and capabilities for a scanner plugin"`
	Verify VerifyCommand `command:"verify" description:"Verify plugin permissions, SHA-256 checksums, and health"`
}

// BindRuntime attaches the shared CLI runtime to all plugin subcommands.
func (c *Command) BindRuntime(rt *command.Runtime) {
	c.List.RT = rt
	c.Info.RT = rt
	c.Verify.RT = rt
}

// ListCommand implements `dirac plugin list`.
type ListCommand struct {
	PluginDirs   []string `long:"plugin-dir" description:"Directory containing dirac-scanner-* binaries (repeatable)"`
	ChecksumFile string   `long:"plugin-checksums" description:"Path to SHA-256 checksum manifest"`
	JSON         bool     `long:"json" description:"Emit output in JSON format"`

	RT *command.Runtime `no-flag:"true"`
}

// Execute runs `dirac plugin list`.
func (c *ListCommand) Execute(_ []string) error {
	plugins, err := pluginhost.Discover(pluginhost.DiscoverOptions{
		PluginDirs:   c.PluginDirs,
		ChecksumFile: c.ChecksumFile,
	})
	if err != nil {
		return err
	}
	if c.JSON {
		enc := json.NewEncoder(c.RT.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(plugins)
	}
	tw := tabwriter.NewWriter(c.RT.Stdout, 0, 4, 2, ' ', 0)
	_, _ = fmt.Fprintln(tw, "ID\tSTATUS\tPATH\tSHA256")
	for _, p := range plugins {
		shortSum := p.SHA256
		if len(shortSum) > 12 {
			shortSum = shortSum[:12]
		}
		_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", p.ID, p.Status, p.Path, shortSum)
	}
	return tw.Flush()
}

// InfoCommand implements `dirac plugin info <id>`.
type InfoCommand struct {
	PluginDirs             []string `long:"plugin-dir" description:"Directory containing dirac-scanner-* binaries (repeatable)"`
	ChecksumFile           string   `long:"plugin-checksums" description:"Path to SHA-256 checksum manifest"`
	AllowUnverifiedPlugins bool     `long:"allow-unverified-plugins" description:"Permit launching an unverified plugin to query metadata"`
	JSON                   bool     `long:"json" description:"Emit output in JSON format"`
	Args                   struct {
		ID string `positional-arg-name:"plugin-id" required:"true"`
	} `positional-args:"yes"`

	RT *command.Runtime `no-flag:"true"`
}

type pluginInfoView struct {
	ID                   string                        `json:"id"`
	Name                 string                        `json:"name"`
	Version              string                        `json:"version"`
	Description          string                        `json:"description"`
	Path                 string                        `json:"path"`
	SHA256               string                        `json:"sha256"`
	Status               pluginhost.VerificationStatus `json:"status"`
	Extensions           []string                      `json:"extensions,omitempty"`
	FilenameGlobs        []string                      `json:"filename_globs,omitempty"`
	RequiresContentMatch bool                          `json:"requires_content_match"`
	Capabilities         []string                      `json:"capabilities,omitempty"`
}

// Execute runs `dirac plugin info <id>`.
func (c *InfoCommand) Execute(_ []string) error {
	mgr, err := pluginhost.Start(c.RT.Ctx, pluginhost.StartOptions{
		PluginDirs:             c.PluginDirs,
		ChecksumFile:           c.ChecksumFile,
		Allowlist:              []string{c.Args.ID},
		AllowUnverifiedPlugins: c.AllowUnverifiedPlugins,
		Logger:                 c.RT.Logger,
	})
	if err != nil {
		return err
	}
	defer mgr.Close()

	p, ok := mgr.Get(c.Args.ID)
	if !ok {
		return command.WrapExit(command.ExitRuntime, fmt.Errorf("plugin %q not found", c.Args.ID))
	}
	meta := p.Metadata()
	view := pluginInfoView{
		ID:                   p.Info.ID,
		Name:                 meta.GetName(),
		Version:              meta.GetVersion(),
		Description:          meta.GetDescription(),
		Path:                 p.Info.Path,
		SHA256:               p.Info.SHA256,
		Status:               p.Info.Status,
		Extensions:           meta.GetExtensions(),
		FilenameGlobs:        meta.GetFilenameGlobs(),
		RequiresContentMatch: meta.GetRequiresContentMatch(),
		Capabilities:         meta.GetCapabilities(),
	}

	if c.JSON {
		enc := json.NewEncoder(c.RT.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(view)
	}
	_, err = fmt.Fprintf(
		c.RT.Stdout,
		"ID:            %s\nName:          %s\nVersion:       %s\nDescription:   %s\nPath:          %s\nSHA-256:       %s\nStatus:        %s\nExtensions:    %s\nGlobs:         %s\nContent Match: %t\nCapabilities:  %s\n",
		view.ID,
		view.Name,
		view.Version,
		view.Description,
		view.Path,
		view.SHA256,
		view.Status,
		strings.Join(view.Extensions, ", "),
		strings.Join(view.FilenameGlobs, ", "),
		view.RequiresContentMatch,
		strings.Join(view.Capabilities, ", "),
	)
	return err
}

// VerifyCommand implements `dirac plugin verify [<id>]`.
type VerifyCommand struct {
	PluginDirs   []string `long:"plugin-dir" description:"Directory containing dirac-scanner-* binaries (repeatable)"`
	ChecksumFile string   `long:"plugin-checksums" description:"Path to SHA-256 checksum manifest"`
	Args         struct {
		ID string `positional-arg-name:"plugin-id"`
	} `positional-args:"yes"`

	RT *command.Runtime `no-flag:"true"`
}

// Execute runs `dirac plugin verify [<id>]`.
func (c *VerifyCommand) Execute(_ []string) error {
	var allow []string
	if c.Args.ID != "" {
		allow = []string{c.Args.ID}
	}

	mgr, err := pluginhost.Start(c.RT.Ctx, pluginhost.StartOptions{
		PluginDirs:             c.PluginDirs,
		ChecksumFile:           c.ChecksumFile,
		Allowlist:              allow,
		AllowUnverifiedPlugins: false,
		Logger:                 c.RT.Logger,
	})
	if err != nil {
		return err
	}
	defer mgr.Close()

	all := mgr.All()
	if len(all) == 0 {
		return command.WrapExit(command.ExitRuntime, fmt.Errorf("no matching plugins found to verify"))
	}

	for _, p := range all {
		health, err := p.Health(c.RT.Ctx)
		if err != nil || !health.GetHealthy() {
			return command.WrapExit(command.ExitSecurity, fmt.Errorf("%w: health check failed for %s: %v", pluginhost.ErrSecurityVerification, p.Info.ID, err))
		}
		_, _ = fmt.Fprintf(c.RT.Stdout, "%s\tOK\t%s\n", p.Info.ID, p.Info.SHA256)
	}
	return nil
}
