package main

import (
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/scanners/gomodules"
)

func main() {
	pluginapi.Serve(gomodules.New(metadata.Version))
}
