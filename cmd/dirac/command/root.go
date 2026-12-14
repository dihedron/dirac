// Package command wires Dirac's root go-flags parser and subcommands.
package command

import (
	"context"
	"errors"
	"fmt"
	"io"

	cmdrt "github.com/dihedron/dirac/internal/command"
	"github.com/dihedron/dirac/internal/command/completion"
	"github.com/dihedron/dirac/internal/command/plugin"
	"github.com/dihedron/dirac/internal/command/scan"
	"github.com/dihedron/dirac/internal/command/version"
	"github.com/dihedron/dirac/internal/pluginhost"
	"github.com/jessevdk/go-flags"
)

// RootOptions defines global flags and top-level subcommands.
type RootOptions struct {
	LogLevel  string `long:"log-level" env:"DIRAC_LOG_LEVEL" default:"warn" description:"Log level (debug, info, warn, error)"`
	LogFormat string `long:"log-format" env:"DIRAC_LOG_FORMAT" default:"text" description:"Log format (text, json)"`
	Quiet     bool   `short:"q" long:"quiet" description:"Suppress non-error stderr output"`

	Completion completion.Completion `command:"completion" description:"Print the completion script of a shell"`

	Version version.Command `command:"version" description:"Display application version information"`
	Plugin  plugin.Command  `command:"plugin" description:"Inspect and verify scanner plugins"`
	Scan    scan.Command    `command:"scan" description:"Scan target files or directories and generate a CycloneDX 1.7 CBOM"`
}

// Execute parses args, runs the requested command, and returns the CLI exit code.
func Execute(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	rt := &cmdrt.Runtime{
		Ctx:    ctx,
		Stdout: stdout,
		Stderr: stderr,
	}

	var opts RootOptions
	opts.Version.RT = rt
	opts.Completion.RT = rt
	opts.Plugin.BindRuntime(rt)
	opts.Scan.RT = rt

	parser := flags.NewParser(&opts, flags.HelpFlag|flags.PassDoubleDash)
	parser.Name = "dirac"
	opts.Completion.SetParser(parser)
	parser.CommandHandler = func(cmd flags.Commander, cmdArgs []string) error {
		logger, err := cmdrt.NewLogger(stderr, opts.LogLevel, opts.LogFormat, opts.Quiet)
		if err != nil {
			return err
		}
		rt.Logger = logger
		return cmd.Execute(cmdArgs)
	}

	_, err := parser.ParseArgs(args)
	if err == nil {
		return cmdrt.ExitOK
	}

	var fe *flags.Error
	if errors.As(err, &fe) {
		if fe.Type == flags.ErrHelp {
			_, _ = fmt.Fprintln(stdout, fe.Message)
			return cmdrt.ExitOK
		}
		_, _ = fmt.Fprintln(stderr, fe.Message)
		return cmdrt.ExitUsage
	}

	var ee *cmdrt.ExitError
	if errors.As(err, &ee) {
		_, _ = fmt.Fprintf(stderr, "error: %v\n", ee.Err)
		return ee.Code
	}

	if errors.Is(err, pluginhost.ErrSecurityVerification) {
		_, _ = fmt.Fprintf(stderr, "security error: %v\n", err)
		return cmdrt.ExitSecurity
	}

	_, _ = fmt.Fprintf(stderr, "error: %v\n", err)
	return cmdrt.ExitRuntime
}
