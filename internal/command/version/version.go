// Package version implements the `dirac version` command.
package version

import (
	"github.com/dihedron/dirac/internal/command"
	"github.com/dihedron/dirac/pkg/metadata"
)

// Command implements `dirac version`.
type Command struct {
	Verbose bool `short:"v" long:"verbose" description:"Show detailed version, build, license, and environment information"`

	RT *command.Runtime `no-flag:"true"`
}

// Execute runs `dirac version`.
func (c *Command) Execute(_ []string) error {
	if c.Verbose {
		metadata.PrintFull(c.RT.Stdout)
	} else {
		metadata.Print(c.RT.Stdout)
	}
	return nil
}
