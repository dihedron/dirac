package pluginhost

import (
	"bytes"
	"log/slog"
	"testing"

	"github.com/hashicorp/go-hclog"
)

func TestSlogBridge(t *testing.T) {
	var buf bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug}))

	b := newSlogBridge(logger, "mock")
	b.SetLevel(hclog.Trace)
	if b.GetLevel() != hclog.Trace {
		t.Fatalf("GetLevel() = %v, want Trace", b.GetLevel())
	}
	if !b.IsTrace() || !b.IsDebug() || !b.IsInfo() || !b.IsWarn() || !b.IsError() {
		t.Fatal("expected all level predicates true at Trace")
	}
	if b.Name() != "mock" {
		t.Fatalf("Name() = %q, want mock", b.Name())
	}
	if b.ImpliedArgs() != nil {
		t.Fatal("expected nil ImpliedArgs")
	}

	b.Trace("t")
	b.Debug("d")
	b.Info("i", "k", "v")
	b.Warn("w")
	b.Error("e")
	_ = b.With("x", 1)
	sub := b.Named("sub")
	if sub.Name() != "mock.sub" {
		t.Fatalf("Named().Name() = %q, want mock.sub", sub.Name())
	}
	reset := sub.ResetNamed("other")
	if reset.Name() != "other" {
		t.Fatalf("ResetNamed().Name() = %q, want other", reset.Name())
	}
	if b.StandardLogger(nil) == nil || b.StandardWriter(nil) == nil {
		t.Fatal("expected non-nil StandardLogger and StandardWriter")
	}

	// Nil logger safety.
	nilB := newSlogBridge(nil, "nil")
	nilB.Info("safe")
}
