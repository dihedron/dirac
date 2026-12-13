package main

import (
	"github.com/dihedron/dirac/internal/buildinfo"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/terraformhcl"
)

func main() {
	pluginapi.Serve(terraformhcl.New(buildinfo.Version))
}
