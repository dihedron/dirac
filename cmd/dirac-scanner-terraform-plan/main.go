package main

import (
	"github.com/dihedron/dirac/internal/buildinfo"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/terraformplan"
)

func main() {
	pluginapi.Serve(terraformplan.New(buildinfo.Version))
}
