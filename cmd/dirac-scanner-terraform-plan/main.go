package main

import (
	"github.com/dihedron/dirac/pkg/metadata"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/terraformplan"
)

func main() {
	pluginapi.Serve(terraformplan.New(metadata.Version))
}
