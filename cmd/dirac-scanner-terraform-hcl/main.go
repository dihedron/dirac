package main

import (
	"github.com/dihedron/dirac/pkg/metadata"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/terraformhcl"
)

func main() {
	pluginapi.Serve(terraformhcl.New(metadata.Version))
}
