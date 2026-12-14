// Package terraformplan implements the Terraform / OpenTofu Plan JSON
// (`terraform show -json` / `tofu show -json`) cryptographic asset scanner.
package terraformplan

import (
	"bytes"
	"context"
	"encoding/json"
	"strings"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/terraformcommon"
)

const maxJSONDepth = 64

// Scanner implements pluginapi.Scanner for Terraform/OpenTofu plan JSON files.
type Scanner struct {
	version string
}

// New constructs a new Terraform plan JSON scanner.
func New(version string) *Scanner {
	if version == "" {
		version = "0.0.0"
	}
	return &Scanner{version: version}
}

// Describe returns static scanner metadata.
func (s *Scanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:                   "terraform-plan",
		Name:                 "dirac-scanner-terraform-plan",
		Version:              s.version,
		Description:          "Scans Terraform and OpenTofu JSON plans for resolved cryptographic assets",
		Extensions:           []string{".json"},
		RequiresContentMatch: true,
		Capabilities:         []string{"resolved-values", "resource-changes", "sensitive-filtering"},
	}, nil
}

// Match identifies Terraform / OpenTofu plan JSON headers while rejecting state
// JSON and unrelated JSON documents.
func (s *Scanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	sample := req.GetHeaderSample()
	hasFormat := bytes.Contains(sample, []byte(`"format_version"`))
	hasPlanKey := bytes.Contains(sample, []byte(`"planned_values"`)) || bytes.Contains(sample, []byte(`"resource_changes"`))
	hasEngine := bytes.Contains(sample, []byte(`"terraform_version"`)) || bytes.Contains(sample, []byte(`"opentofu_version"`))

	if hasFormat && hasPlanKey && hasEngine {
		return &scannerv1.MatchResponse{Matched: true, Reason: "terraform/opentofu plan JSON"}, nil
	}
	return &scannerv1.MatchResponse{Matched: false, Reason: "not a terraform/opentofu plan JSON"}, nil
}

// Health reports scanner readiness.
func (s *Scanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

type planDoc struct {
	FormatVersion   string           `json:"format_version"`
	PlannedValues   *plannedValues   `json:"planned_values"`
	ResourceChanges []resourceChange `json:"resource_changes"`
}

type plannedValues struct {
	RootModule *planModule `json:"root_module"`
}

type planModule struct {
	Address      string         `json:"address"`
	Resources    []planResource `json:"resources"`
	ChildModules []planModule   `json:"child_modules"`
}

type planResource struct {
	Address string         `json:"address"`
	Type    string         `json:"type"`
	Values  map[string]any `json:"values"`

	SensitiveValues any `json:"sensitive_values"`
}

type resourceChange struct {
	Address string      `json:"address"`
	Type    string      `json:"type"`
	Change  changeBlock `json:"change"`
}

type changeBlock struct {
	Actions        []string       `json:"actions"`
	After          map[string]any `json:"after"`
	AfterUnknown   map[string]any `json:"after_unknown"`
	AfterSensitive any            `json:"after_sensitive"`
}

// Scan parses a Terraform/OpenTofu plan JSON and extracts crypto assets.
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

	var doc planDoc
	if err := json.Unmarshal(content, &doc); err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "PLAN_PARSE_ERROR",
			Message:  err.Error(),
			Location: relPath,
		})
		return resp, nil
	}

	seenAddr := make(map[string]struct{})

	// First pass: resource_changes carries exact actions, after_unknown, and after_sensitive.
	for _, rc := range doc.ResourceChanges {
		action := normalizeAction(rc.Change.Actions)
		if action == "delete" && len(rc.Change.After) == 0 {
			seenAddr[rc.Address] = struct{}{}
			continue
		}
		attrs := sanitizeMap(rc.Change.After, rc.Change.AfterSensitive)
		seenAddr[rc.Address] = struct{}{}

		extra := map[string]string{"dirac:tf.action": action}
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type:       rc.Type,
			Address:    rc.Address,
			Location:   relPath,
			Line:       1,
			Attributes: attrs,
			ExtraAttrs: extra,
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
	}

	// Second pass: planned_values (including nested child_modules) for any resources not in resource_changes.
	if doc.PlannedValues != nil && doc.PlannedValues.RootModule != nil {
		walkPlannedModule(doc.PlannedValues.RootModule, relPath, seenAddr, resp)
	}

	return resp, nil
}

func walkPlannedModule(mod *planModule, relPath string, seen map[string]struct{}, resp *scannerv1.ScanResponse) {
	if mod == nil {
		return
	}
	for _, r := range mod.Resources {
		if _, already := seen[r.Address]; already {
			continue
		}
		seen[r.Address] = struct{}{}
		attrs := sanitizeMap(r.Values, r.SensitiveValues)
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type:       r.Type,
			Address:    r.Address,
			Location:   relPath,
			Line:       1,
			Attributes: attrs,
			ExtraAttrs: map[string]string{"dirac:tf.action": "no-op"},
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
	}
	for i := range mod.ChildModules {
		walkPlannedModule(&mod.ChildModules[i], relPath, seen, resp)
	}
}

func normalizeAction(actions []string) string {
	if len(actions) == 0 {
		return "no-op"
	}
	joined := strings.Join(actions, ",")
	switch joined {
	case "delete,create", "create,delete":
		return "replace"
	default:
		return actions[0]
	}
}

// sanitizeMap drops the attributes whose name says secret and the values that
// the plan marks sensitive; sensitive mirrors the shape of values.
func sanitizeMap(values map[string]any, sensitive any) map[string]any {
	if values == nil {
		return nil
	}
	if whole, ok := sensitive.(bool); ok && whole {
		return map[string]any{}
	}
	marks, _ := sensitive.(map[string]any)
	out := make(map[string]any, len(values))
	for k, v := range values {
		if terraformcommon.IsSensitiveAttr(k) || marks[k] == true {
			continue
		}
		out[k] = sanitizeValue(v, marks[k])
	}
	return out
}

func sanitizeValue(v, sensitive any) any {
	switch t := v.(type) {
	case map[string]any:
		return sanitizeMap(t, sensitive)
	case []any:
		marks, _ := sensitive.([]any)
		out := make([]any, 0, len(t))
		for i, item := range t {
			var mark any
			if i < len(marks) {
				mark = marks[i]
			}
			if mark != true {
				out = append(out, sanitizeValue(item, mark))
			}
		}
		return out
	default:
		return v
	}
}
