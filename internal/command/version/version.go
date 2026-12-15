// Package version implements the `diraq version` command.
package version

import (
	"github.com/dihedron/diraq/internal/command"
	"github.com/dihedron/diraq/pkg/metadata"
)

// Command implements `diraq version`.
type Command struct {
	Verbose bool `short:"v" long:"verbose" description:"Show detailed version, build, license, and environment information"`

	RT *command.Runtime `no-flag:"true"`
}

// Execute runs `diraq version`.
func (c *Command) Execute(_ []string) error {
	if c.Verbose {
		metadata.PrintFull(c.RT.Stdout)
	} else {
		metadata.Print(c.RT.Stdout)
	}
	return nil
}
