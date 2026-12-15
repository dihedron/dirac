package main

import (
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/scanners/golang"
)

func main() {
	pluginapi.Serve(golang.New(metadata.Version))
}
