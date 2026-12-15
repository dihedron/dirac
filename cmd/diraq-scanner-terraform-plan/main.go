package main

import (
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/scanners/terraformplan"
)

func main() {
	pluginapi.Serve(terraformplan.New(metadata.Version))
}
