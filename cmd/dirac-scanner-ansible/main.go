package main

import (
	"github.com/dihedron/dirac/pkg/metadata"
	"github.com/dihedron/dirac/pkg/pluginapi"
	"github.com/dihedron/dirac/pkg/scanners/ansible"
)

func main() {
	pluginapi.Serve(ansible.New(metadata.Version))
}
