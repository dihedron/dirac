// Package clitest provides a test harness for executing Diraq CLI commands
// in-process while capturing stdout, stderr, and exit codes.
package clitest

import (
	"bytes"
	"context"
	"io"
)

// Runner executes a CLI invocation and returns its exit code.
type Runner func(ctx context.Context, args []string, stdout, stderr io.Writer) int

// Result captures the outcome of a CLI test invocation.
type Result struct {
	ExitCode int
	Stdout   string
	Stderr   string
}

// Run executes runner with the given arguments and captures its streams.
func Run(runner Runner, args ...string) Result {
	var outBuf, errBuf bytes.Buffer
	code := runner(context.Background(), args, &outBuf, &errBuf)
	return Result{
		ExitCode: code,
		Stdout:   outBuf.String(),
		Stderr:   errBuf.String(),
	}
}
