// Package terraformstate implements the Terraform / OpenTofu State JSON
// (.tfstate v4 and `terraform show -json` state) cryptographic asset scanner.
package terraformstate

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/terraformcommon"
)

const maxJSONDepth = 64

// Scanner implements pluginapi.Scanner for Terraform/OpenTofu state JSON files.
type Scanner struct {
	version string
}

// New constructs a new Terraform state JSON scanner.
func New(version string) *Scanner {
	if version == "" {
		version = "0.0.0"
	}
	return &Scanner{version: version}
}

// Describe returns static scanner metadata.
func (s *Scanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:                   "terraform-state",
		Name:                 "diraq-scanner-terraform-state",
		Version:              s.version,
		Description:          "Scans Terraform and OpenTofu state files (.tfstate v4 and show -json) for provisioned cryptographic assets",
		Extensions:           []string{".tfstate", ".json"},
		FilenameGlobs:        []string{"*.tfstate", "*.tfstate.backup"},
		RequiresContentMatch: true,
		Capabilities:         []string{"state-v4", "show-json-state", "x509-parse", "ssh-parse", "strict-redaction"},
	}, nil
}

// Match identifies Terraform state v4 or `show -json` state files while rejecting plan JSON.
func (s *Scanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	sample := req.GetHeaderSample()

	// Reject plan JSON explicitly.
	if bytes.Contains(sample, []byte(`"planned_values"`)) || bytes.Contains(sample, []byte(`"resource_changes"`)) {
		return &scannerv1.MatchResponse{Matched: false, Reason: "file is a terraform plan, not state"}, nil
	}

	// State v4 signature.
	if bytes.Contains(sample, []byte(`"version"`)) && bytes.Contains(sample, []byte(`"lineage"`)) && bytes.Contains(sample, []byte(`"resources"`)) {
		return &scannerv1.MatchResponse{Matched: true, Reason: "terraform state v4"}, nil
	}

	// `terraform show -json` state signature.
	if bytes.Contains(sample, []byte(`"format_version"`)) && bytes.Contains(sample, []byte(`"values"`)) && bytes.Contains(sample, []byte(`"root_module"`)) {
		return &scannerv1.MatchResponse{Matched: true, Reason: "terraform show -json state"}, nil
	}

	return &scannerv1.MatchResponse{Matched: false, Reason: "not a terraform state JSON"}, nil
}

// Health reports scanner readiness.
func (s *Scanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

type stateEnvelope struct {
	// Raw state v4 fields
	Version   int               `json:"version"`
	Lineage   string            `json:"lineage"`
	Resources []stateV4Resource `json:"resources"`

	// `terraform show -json` state fields
	FormatVersion string          `json:"format_version"`
	Values        *showStateValue `json:"values"`
}

type stateV4Resource struct {
	Module    string            `json:"module"`
	Mode      string            `json:"mode"`
	Type      string            `json:"type"`
	Name      string            `json:"name"`
	Instances []stateV4Instance `json:"instances"`
}

type stateV4Instance struct {
	IndexKey            any            `json:"index_key"`
	Attributes          map[string]any `json:"attributes"`
	SensitiveAttributes [][]pathStep   `json:"sensitive_attributes"`
}

type showStateValue struct {
	RootModule *showModule `json:"root_module"`
}

type showModule struct {
	Address      string         `json:"address"`
	Resources    []showResource `json:"resources"`
	ChildModules []showModule   `json:"child_modules"`
}

type showResource struct {
	Address string         `json:"address"`
	Type    string         `json:"type"`
	Values  map[string]any `json:"values"`
	// SensitiveValues mirrors the shape of Values, with true on secrets.
	SensitiveValues any `json:"sensitive_values"`
}

// Scan parses State v4 or `show -json` state, extracting non-secret provisioned
// cryptographic metadata and strictly dropping private key material (Threat T2).
func (s *Scanner) Scan(_ context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	relPath := req.GetRelativePath()
	content := req.GetContent()
	resp := &scannerv1.ScanResponse{}

	if err := terraformcommon.CheckJSONDepth(content, maxJSONDepth); err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "JSON_MAX_DEPTH",
			Message:  err.Error(),
			Location: relPath,
		})
		return resp, nil
	}

	var doc stateEnvelope
	if err := json.Unmarshal(content, &doc); err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "STATE_PARSE_ERROR",
			Message:  err.Error(),
			Location: relPath,
		})
		return resp, nil
	}

	// State v4 format.
	for _, r := range doc.Resources {
		baseAddr := r.Type + "." + r.Name
		if r.Module != "" {
			baseAddr = r.Module + "." + baseAddr
		}
		for _, inst := range r.Instances {
			addr := baseAddr
			if inst.IndexKey != nil {
				addr = fmt.Sprintf("%s[%v]", baseAddr, inst.IndexKey)
			}
			safeAttrs := stripSensitive(dropPaths(inst.Attributes, inst.SensitiveAttributes))
			assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
				Type:       r.Type,
				Address:    addr,
				Location:   relPath,
				Line:       1,
				Attributes: safeAttrs,
				ExtraAttrs: map[string]string{"diraq:tf.state": "provisioned"},
			})
			resp.Assets = append(resp.Assets, assets...)
			resp.Relations = append(resp.Relations, rels...)
		}
	}

	// `terraform show -json` state format.
	if doc.Values != nil && doc.Values.RootModule != nil {
		walkShowModule(doc.Values.RootModule, relPath, resp)
	}

	return resp, nil
}

func walkShowModule(mod *showModule, relPath string, resp *scannerv1.ScanResponse) {
	if mod == nil {
		return
	}
	for _, r := range mod.Resources {
		safeAttrs := stripSensitive(terraformcommon.SanitizeMap(r.Values, r.SensitiveValues))
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type:       r.Type,
			Address:    r.Address,
			Location:   relPath,
			Line:       1,
			Attributes: safeAttrs,
			ExtraAttrs: map[string]string{"diraq:tf.state": "provisioned"},
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
	}
	for i := range mod.ChildModules {
		walkShowModule(&mod.ChildModules[i], relPath, resp)
	}
}

// stripSensitive recursively removes sensitive keys and any string containing
// private key PEM headers before resource mapping (Threat T2).
func stripSensitive(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if terraformcommon.IsSensitiveAttr(k) {
			continue
		}
		switch val := v.(type) {
		case string:
			if strings.Contains(val, "PRIVATE KEY") {
				continue
			}
			out[k] = val
		case map[string]any:
			out[k] = stripSensitive(val)
		case []any:
			out[k] = stripSensitiveSlice(val)
		default:
			out[k] = val
		}
	}
	return out
}

func stripSensitiveSlice(in []any) []any {
	out := make([]any, 0, len(in))
	for _, item := range in {
		switch v := item.(type) {
		case string:
			if strings.Contains(v, "PRIVATE KEY") {
				continue
			}
			out = append(out, v)
		case map[string]any:
			out = append(out, stripSensitive(v))
		default:
			out = append(out, v)
		}
	}
	return out
}
