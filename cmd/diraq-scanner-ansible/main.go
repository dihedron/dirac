package main

import (
	"github.com/dihedron/diraq/pkg/metadata"
	"github.com/dihedron/diraq/pkg/pluginapi"
	"github.com/dihedron/diraq/pkg/scanners/ansible"
)

func main() {
	pluginapi.Serve(ansible.New(metadata.Version))
}
