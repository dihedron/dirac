package metadata

import (
	"bytes"
	"strings"
	"testing"
)

func TestPrint(t *testing.T) {
	var out bytes.Buffer
	Print(&out)
	if got := out.String(); strings.Count(got, "\n") != 1 || !strings.HasPrefix(got, "dirac v0.0.0 ") {
		t.Errorf("Print wrote %q", got)
	}
	out.Reset()
	PrintFull(&out)
	for _, want := range []string{"Name", "Version", "License", "Maintainer", "Build Commit", "Compiler", "GoReleaser Version"} {
		if !strings.Contains(out.String(), want) {
			t.Errorf("PrintFull lacks %q:\n%s", want, out.String())
		}
	}
}
