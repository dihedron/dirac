package buildinfo

import (
	"strings"
	"testing"
)

func TestBuildInfo(t *testing.T) {
	orig := Version
	t.Cleanup(func() { Version = orig })

	Version = "0.0.0"
	if IsRelease() {
		t.Fatal("expected 0.0.0 not to be a release build")
	}
	if got := Compact(); got != "dirac 0.0.0" {
		t.Fatalf("Compact() = %q, want %q", got, "dirac 0.0.0")
	}

	Version = "0.1.0-dirty"
	if IsRelease() {
		t.Fatal("expected dirty version not to be a release build")
	}

	Version = "0.1.0"
	if !IsRelease() {
		t.Fatal("expected 0.1.0 to be a release build")
	}

	v := Verbose()
	for _, want := range []string{"Application:", "Version:", "Commit:", "Built:", "Go:", "Platform:", "License:", "Author:", "Packaging:"} {
		if !strings.Contains(v, want) {
			t.Errorf("Verbose() missing %q:\n%s", want, v)
		}
	}
}
