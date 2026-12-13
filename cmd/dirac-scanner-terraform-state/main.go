package main

import (
	"github.com/dihedron/dirac/internal/buildinfo"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/terraformstate"
)

func main() {
	pluginapi.Serve(terraformstate.New(buildinfo.Version))
}
