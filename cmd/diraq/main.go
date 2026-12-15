package main

import (
	"context"
	"os"
	"os/signal"
	"syscall"

	"github.com/dihedron/diraq/cmd/diraq/command"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	os.Exit(command.Execute(ctx, os.Args[1:], os.Stdout, os.Stderr))
}
