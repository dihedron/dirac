package buildinfo

import (
	"fmt"
	"runtime"
	"strings"
)

// Build-time metadata stamped via -ldflags.
var (
	Name        = "dirac"
	Version     = "0.0.0"
	Commit      = "unknown"
	Date        = "unknown"
	License     = "Apache-2.0"
	Author      = "dihedron"
	Environment = "source"
)

// IsRelease reports whether the binary was built with a stamped release version.
func IsRelease() bool {
	return Version != "" && Version != "0.0.0" && !strings.HasSuffix(Version, "-dirty")
}

// Compact returns the one-line version string.
func Compact() string {
	return fmt.Sprintf("%s %s", Name, Version)
}

// Verbose returns the multi-line detailed build and packaging metadata.
func Verbose() string {
	return fmt.Sprintf(
		"Application: %s\nVersion:     %s\nCommit:      %s\nBuilt:       %s\nGo:          %s\nPlatform:    %s/%s\nLicense:     %s\nAuthor:      %s\nPackaging:   %s\n",
		Name,
		Version,
		Commit,
		Date,
		runtime.Version(),
		runtime.GOOS,
		runtime.GOARCH,
		License,
		Author,
		Environment,
	)
}
