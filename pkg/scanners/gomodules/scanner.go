// Package gomodules implements the go.mod scanner: it lists the well known
// cryptographic modules a Go module requires, without network access or the
// go tool. Whether the code uses them is for the source scan of dependencies.
package gomodules

import (
	"context"
	"fmt"
	"path"
	"strings"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/semver"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

// Scanner implements pluginapi.Scanner for go.mod files.
type Scanner struct {
	version string
}

// New constructs a go.mod scanner.
func New(version string) *Scanner {
	if version == "" {
		version = "0.0.0"
	}
	return &Scanner{version: version}
}

// Describe returns static scanner metadata.
func (s *Scanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:            "go-modules",
		Name:          "diraq-scanner-go-modules",
		Version:       s.version,
		Description:   "Lists the cryptographic modules required by a go.mod (inventory, no source analysis)",
		FilenameGlobs: []string{"go.mod"},
		Capabilities:  []string{"go-mod-inventory"},
	}, nil
}

// Match confirms whether a path is a go.mod file.
func (s *Scanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	if strings.EqualFold(path.Base(req.GetRelativePath()), "go.mod") {
		return &scannerv1.MatchResponse{Matched: true, Reason: "go.mod"}, nil
	}
	return &scannerv1.MatchResponse{Matched: false, Reason: "not a go.mod"}, nil
}

// Health reports scanner readiness.
func (s *Scanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

// lookup finds the algorithms of a module path, ignoring a /vN suffix.
func lookup(module string) []algorithm {
	if algs, ok := knownModules[module]; ok {
		return algs
	}
	if i := strings.LastIndex(module, "/v"); i > 0 {
		if v := module[i+1:]; semver.IsValid(v) || semver.IsValid(v+".0") {
			return knownModules[module[:i]]
		}
	}
	return nil
}

// Scan parses a go.mod and reports the known crypto modules it requires.
func (s *Scanner) Scan(_ context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	rel := req.GetRelativePath()
	resp := &scannerv1.ScanResponse{}
	mf, err := modfile.ParseLax(rel, req.GetContent(), nil)
	if err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "GO_MOD_PARSE_ERROR",
			Message:  err.Error(),
			Location: rel,
		})
		return resp, nil
	}
	// before Go 1.17 go.mod lists direct requirements only
	if mf.Go != nil && semver.Compare("v"+mf.Go.Version, "v1.17") < 0 {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_INFO,
			Code:     "GO_MOD_INVENTORY_INCOMPLETE",
			Message:  fmt.Sprintf("go %s: go.mod lists direct requirements only, indirect crypto modules are not in this inventory", mf.Go.Version),
			Location: rel,
		})
	}
	n := 0
	for _, r := range mf.Require {
		line := 0
		if r.Syntax != nil {
			line = r.Syntax.Start.Line
		}
		for _, a := range lookup(r.Mod.Path) {
			n++
			resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
				LocalId:   fmt.Sprintf("gomod-%d", n),
				Name:      a.name,
				AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
				Properties: &scannerv1.CryptoAsset_Algorithm{Algorithm: &scannerv1.AlgorithmProperties{
					Primitive:       a.primitive,
					AlgorithmFamily: a.family,
					CryptoFunctions: a.functions,
				}},
				Occurrences: []*scannerv1.Occurrence{{
					Location:          rel,
					Line:              uint32(line),
					Symbol:            r.Mod.Path,
					AdditionalContext: "module present in go.mod; use not confirmed",
				}},
				Confidence: scannerv1.Confidence_CONFIDENCE_LOW,
				Attributes: map[string]string{
					"diraq:scope":          "dependency",
					"diraq:module":         r.Mod.Path,
					"diraq:module-version": r.Mod.Version,
					"diraq:direct":         fmt.Sprint(!r.Indirect),
					"diraq:level":          "inventory",
				},
			})
		}
	}
	return resp, nil
}
