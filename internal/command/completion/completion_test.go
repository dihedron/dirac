package completion_test

import (
	"strings"
	"testing"

	"github.com/dihedron/diraq/cmd/diraq/command"
	"github.com/dihedron/diraq/internal/cli/clitest"
)

func TestCompletion(t *testing.T) {
	for _, shell := range []string{"bash", "fish", "powershell", "zsh"} {
		res := clitest.Run(command.Execute, "completion", shell)
		if res.ExitCode != 0 || !strings.Contains(res.Stdout, "plugin") || !strings.Contains(res.Stdout, "diraq") {
			t.Errorf("%s: exit %d, stderr %q", shell, res.ExitCode, res.Stderr)
		}
	}
	if res := clitest.Run(command.Execute, "completion", "tcsh"); res.ExitCode == 0 {
		t.Error("unknown shell accepted")
	}
}
