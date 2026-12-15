package main

import (
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/scanners/terraformhcl"
)

func main() {
	pluginapi.Serve(terraformhcl.New(metadata.Version))
}
