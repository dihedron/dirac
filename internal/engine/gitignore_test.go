package engine

import "testing"

func TestGitIgnored(t *testing.T) {
	cases := []struct {
		patterns []string
		rel      string
		dir      bool
		want     bool
	}{
		{[]string{"*", "!*.tf"}, "main.tf", false, false},
		{[]string{"*", "!*.tf"}, "a.txt", false, true},
		{[]string{"*", "!*/", "!*.tf"}, "sub", true, false},
		{[]string{"!*.tf", "*"}, "main.tf", false, true}, // the last match wins
		{[]string{"/bin"}, "bin", true, true},
		{[]string{"/bin"}, "cmd/bin", true, false},
		{[]string{"a/b"}, "x/a/b", false, false},
		{[]string{"bin"}, "cmd/bin", true, true},
		{[]string{"bin/"}, "bin", false, false}, // a file, not a directory
		{[]string{"bin/"}, "cmd/bin", true, true},
		{[]string{"**/testdata/**"}, "a/testdata/x", false, true},
	}
	for _, c := range cases {
		if got := gitIgnored(c.rel, c.dir, c.patterns); got != c.want {
			t.Errorf("gitIgnored(%q, %v, %q) = %v", c.rel, c.dir, c.patterns, got)
		}
	}
}

func FuzzGitIgnored(f *testing.F) {
	f.Add("!a/**", "a/b")
	f.Add("**/[", "x")
	f.Fuzz(func(_ *testing.T, pattern, rel string) {
		gitIgnored(rel, false, []string{pattern})
	})
}
