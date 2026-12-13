// Package version implements the `dirac version` command.
package version

import (
	"fmt"

	"github.com/dihedron/dirac/internal/buildinfo"
	"github.com/dihedron/dirac/internal/command"
)

// Command implements `dirac version`.
type Command struct {
	Verbose bool `short:"v" long:"verbose" description:"Show detailed version, build, license, and environment information"`

	RT *command.Runtime `no-flag:"true"`
}

// Execute runs `dirac version`.
func (c *Command) Execute(_ []string) error {
	if c.Verbose {
		_, err := fmt.Fprint(c.RT.Stdout, buildinfo.Verbose())
		return err
	}
	_, err := fmt.Fprintln(c.RT.Stdout, buildinfo.Compact())
	return err
}
