// Package godepstest builds offline Go module fixtures for tests: a module
// proxy read through file://, a module cache and an app importing
// example.com/a, which imports example.com/b.
package godepstest

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/mod/module"
	"golang.org/x/mod/zip"
)

// fixture builds a module proxy (a directory read through file://), an app
// importing example.com/a, which imports example.com/b, a module cache and the app
type Fixture struct {
	Proxy, Cache, App string
}

func WriteFiles(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, content := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func publish(t *testing.T, proxy, path, ver string, files map[string]string) {
	t.Helper()
	src := t.TempDir()
	WriteFiles(t, src, files)
	dir := filepath.Join(proxy, path, "@v")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, ver+".zip"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if err := zip.CreateFromDir(f, module.Version{Path: path, Version: ver}, src); err != nil {
		t.Fatal(err)
	}
	WriteFiles(t, dir, map[string]string{
		ver + ".info": `{"Version":"` + ver + `"}`,
		ver + ".mod":  files["go.mod"],
		"list":        ver + "\n",
	})
}

func (f Fixture) Go(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), "GOPROXY=file://"+f.Proxy, "GOSUMDB=off", "GOMODCACHE="+f.Cache, "GOFLAGS=-mod=mod", "GOTOOLCHAIN=local", "GOWORK=off")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("go %v: %v\n%s", args, err, out)
	}
}

func New(t *testing.T) Fixture {
	t.Helper()
	f := Fixture{Proxy: t.TempDir(), Cache: t.TempDir(), App: t.TempDir()}
	// the module cache is read-only: open it up before TempDir removes it
	t.Cleanup(func() { _ = exec.Command("chmod", "-R", "u+w", f.Cache).Run() })
	publish(t, f.Proxy, "example.com/b", "v1.0.0", map[string]string{
		"go.mod":        "module example.com/b\n\ngo 1.22\n",
		"b.go":          "package b\n\nimport \"crypto/md5\"\n\nfunc Sum(p []byte) [16]byte { return md5.Sum(p) }\n",
		"b_test.go":     "package b\n",
		"unused/u.go":   "package unused\n\nimport \"crypto/sha1\"\n\nvar _ = sha1.New\n",
		"ignored/x.txt": "x",
	})
	publish(t, f.Proxy, "example.com/a", "v1.0.0", map[string]string{
		"go.mod": "module example.com/a\n\ngo 1.22\n\nrequire example.com/b v1.0.0\n",
		"a.go":   "package a\n\nimport \"example.com/b\"\n\nfunc Sum(p []byte) [16]byte { return b.Sum(p) }\n",
	})
	WriteFiles(t, f.App, map[string]string{
		"go.mod":  "module example.com/app\n\ngo 1.22\n\nrequire example.com/a v1.0.0\n",
		"main.go": "package main\n\nimport \"example.com/a\"\n\nfunc main() { _ = a.Sum(nil) }\n",
	})
	f.Go(t, f.App, "mod", "tidy") // writes go.sum and fills the cache
	return f
}

func (f Fixture) EmptyCache() {
	_ = exec.Command("chmod", "-R", "u+w", f.Cache).Run()
	_ = os.RemoveAll(f.Cache)
	_ = os.MkdirAll(f.Cache, 0o755)
}

func (f Fixture) Env(proxy bool) []string {
	env := []string{"PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"), "GOMODCACHE=" + f.Cache, "GOSUMDB=off",
		"AWS_SECRET_ACCESS_KEY=x", "VAULT_TOKEN=x", "SSH_AUTH_SOCK=/x"}
	if proxy {
		env = append(env, "GOPROXY=file://"+f.Proxy)
	}
	return env
}
