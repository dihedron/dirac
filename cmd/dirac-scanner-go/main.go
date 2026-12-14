package main

import (
	"github.com/dihedron/dirac/pkg/metadata"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/golang"
)

func main() {
	pluginapi.Serve(golang.New(metadata.Version))
}
