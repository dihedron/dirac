package command_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/dihedron/dirac/internal/command"
)

func TestParseByteSize(t *testing.T) {
	tests := []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"16MiB", 16 * 1024 * 1024, false},
		{"2GiB", 2 * 1024 * 1024 * 1024, false},
		{"512KiB", 512 * 1024, false},
		{"10MB", 10_000_000, false},
		{"5KB", 5_000, false},
		{"1GB", 1_000_000_000, false},
		{"128B", 128, false},
		{"4096", 4096, false},
		{"", 0, true},
		{"-10", 0, true},
		{"0MiB", 0, true},
		{"abc", 0, true},
		{"9000000000GiB", 0, true},
		{"9223372036854775807KiB", 0, true},
	}
	for _, tc := range tests {
		got, err := command.ParseByteSize(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseByteSize(%q) err=%v, wantErr=%v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseByteSize(%q) = %d, want %d", tc.in, got, tc.want)
		}
	}
}

func TestNewLoggerAndExitError(t *testing.T) {
	var buf bytes.Buffer
	for _, lvl := range []string{"debug", "info", "warn", "error", ""} {
		if _, err := command.NewLogger(&buf, lvl, "text", false); err != nil {
			t.Fatalf("NewLogger(%q, text) error = %v", lvl, err)
		}
	}
	if _, err := command.NewLogger(&buf, "info", "json", false); err != nil {
		t.Fatalf("NewLogger(info, json) error = %v", err)
	}
	if _, err := command.NewLogger(&buf, "info", "text", true); err != nil {
		t.Fatalf("NewLogger(quiet) error = %v", err)
	}
	if _, err := command.NewLogger(&buf, "bogus", "text", false); err == nil {
		t.Fatal("expected error for invalid log level")
	}
	if _, err := command.NewLogger(&buf, "info", "xml", false); err == nil {
		t.Fatal("expected error for invalid log format")
	}

	if command.WrapExit(command.ExitUsage, nil) != nil {
		t.Fatal("WrapExit(nil) must return nil")
	}
	base := errors.New("bad")
	wrapped := command.WrapExit(command.ExitUsage, base)
	if !errors.Is(wrapped, base) || wrapped.Error() != "bad" {
		t.Fatalf("unexpected WrapExit: %v", wrapped)
	}
	empty := &command.ExitError{Code: 2}
	if empty.Error() != "exit code 2" {
		t.Fatalf("empty ExitError.Error() = %q", empty.Error())
	}
}

func TestWriteFileAtomic(t *testing.T) {
	dst := filepath.Join(t.TempDir(), "sub", "cbom.json")
	payload := []byte(`{"bomFormat":"CycloneDX"}`)
	if err := command.WriteFileAtomic(dst, payload); err != nil {
		t.Fatalf("WriteFileAtomic: %v", err)
	}
	got, err := os.ReadFile(dst)
	if err != nil {
		t.Fatalf("ReadFile: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("got %q, want %q", got, payload)
	}
}
