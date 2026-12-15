package main

import (
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/scanners/terraformstate"
)

func main() {
	pluginapi.Serve(terraformstate.New(metadata.Version))
}
