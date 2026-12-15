// Package terraformhcl implements the Terraform / OpenTofu HCL (.tf, .tf.json,
// .tfvars, .tfvars.json) cryptographic asset scanner.
package terraformhcl

import (
	"context"
	"encoding/json"
	"fmt"
	"math/big"
	"strings"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/terraformcommon"
	"github.com/hashicorp/hcl/v2"
	"github.com/hashicorp/hcl/v2/hclparse"
	"github.com/hashicorp/hcl/v2/hclsyntax"
	"github.com/zclconf/go-cty/cty"
)

const maxJSONDepth = 64

// Scanner implements pluginapi.Scanner for Terraform HCL files.
type Scanner struct {
	version string
}

// New constructs a new Terraform HCL scanner.
func New(version string) *Scanner {
	if version == "" {
		version = "0.0.0"
	}
	return &Scanner{version: version}
}

// Describe returns static scanner metadata.
func (s *Scanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:                   "terraform-hcl",
		Name:                 "diraq-scanner-terraform-hcl",
		Version:              s.version,
		Description:          "Scans Terraform and OpenTofu HCL (.tf, .tf.json, .tfvars) files for cryptographic assets",
		Extensions:           []string{".tf", ".tfvars"},
		FilenameGlobs:        []string{"*.tf", "*.tfvars", "*.tf.json", "*.tfvars.json"},
		RequiresContentMatch: false,
		Capabilities:         []string{"hcl-ast", "var-default-resolution", "inline-pem"},
	}, nil
}

// Match confirms whether the path is a Terraform HCL or tf.json file.
func (s *Scanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	lower := strings.ToLower(req.GetRelativePath())
	switch {
	case strings.HasSuffix(lower, ".tf"),
		strings.HasSuffix(lower, ".tfvars"),
		strings.HasSuffix(lower, ".tf.json"),
		strings.HasSuffix(lower, ".tfvars.json"):
		return &scannerv1.MatchResponse{Matched: true, Reason: "terraform hcl filename"}, nil
	default:
		return &scannerv1.MatchResponse{Matched: false, Reason: "not a terraform hcl file"}, nil
	}
}

// Health reports scanner readiness.
func (s *Scanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

// Scan parses a Terraform HCL or .tf.json file and extracts cryptographic assets.
func (s *Scanner) Scan(_ context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	relPath := req.GetRelativePath()
	content := req.GetContent()

	if strings.HasSuffix(strings.ToLower(relPath), ".json") {
		return scanTFJSON(relPath, content), nil
	}

	parser := hclparse.NewParser()
	file, diags := parser.ParseHCL(content, relPath)
	resp := &scannerv1.ScanResponse{}
	if diags.HasErrors() {
		for _, d := range diags {
			line := uint32(0)
			if d.Subject != nil {
				line = uint32(d.Subject.Start.Line)
			}
			resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
				Severity: scannerv1.Severity_SEVERITY_ERROR,
				Code:     "HCL_PARSE_ERROR",
				Message:  d.Summary,
				Location: relPath,
				Line:     line,
			})
		}
		if file == nil || file.Body == nil {
			return resp, nil
		}
	}

	evalCtx := buildEvalContext(hclparse.NewParser(), file, req.GetContextFiles())

	body, ok := file.Body.(*hclsyntax.Body)
	if !ok {
		return resp, nil
	}

	// Inspect locals for inline PEM certificates or hardcoded private keys.
	for _, blk := range body.Blocks {
		switch blk.Type {
		case "locals":
			for name, attr := range blk.Body.Attributes {
				val, err := evalAttrToGo(attr.Expr, evalCtx)
				if err != nil {
					continue
				}
				if str, ok := val.(string); ok {
					assets, rels := terraformcommon.DetectInlinePEM(str, relPath, uint32(attr.SrcRange.Start.Line), "local."+name)
					resp.Assets = append(resp.Assets, assets...)
					resp.Relations = append(resp.Relations, rels...)
				}
			}
		case "resource":
			if len(blk.Labels) < 2 {
				continue
			}
			resType, resName := blk.Labels[0], blk.Labels[1]
			addr := resType + "." + resName
			attrs, unresolved, inlineAssets, inlineRels := extractBlock(blk.Body, evalCtx, relPath, addr)
			resp.Assets = append(resp.Assets, inlineAssets...)
			resp.Relations = append(resp.Relations, inlineRels...)

			assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
				Type:            resType,
				Address:         addr,
				Location:        relPath,
				Line:            uint32(blk.TypeRange.Start.Line),
				Offset:          uint32(blk.TypeRange.Start.Column - 1),
				Attributes:      attrs,
				UnresolvedAttrs: unresolved,
			})
			resp.Assets = append(resp.Assets, assets...)
			resp.Relations = append(resp.Relations, rels...)
		}
	}

	return resp, nil
}

func extractBlock(body *hclsyntax.Body, evalCtx *hcl.EvalContext, relPath, addr string) (map[string]any, map[string]string, []*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	attrs := make(map[string]any)
	unresolved := make(map[string]string)
	var inlineAssets []*scannerv1.CryptoAsset
	var inlineRels []*scannerv1.AssetRelation

	for name, attr := range body.Attributes {
		if terraformcommon.IsSensitiveAttr(name) {
			continue
		}
		val, err := evalAttrToGo(attr.Expr, evalCtx)
		if err != nil {
			unresolved[name] = fmt.Sprintf("unresolved expression on line %d", attr.SrcRange.Start.Line)
			continue
		}
		attrs[name] = val
		if s, ok := val.(string); ok {
			ia, ir := terraformcommon.DetectInlinePEM(s, relPath, uint32(attr.SrcRange.Start.Line), addr+"."+name)
			if len(ia) > 0 && strings.Contains(s, "PRIVATE KEY") {
				inlineAssets = append(inlineAssets, ia...)
				inlineRels = append(inlineRels, ir...)
			}
		}
	}

	for _, child := range body.Blocks {
		subAttrs, subUnres, ia, ir := extractBlock(child.Body, evalCtx, relPath, addr+"."+child.Type)
		inlineAssets = append(inlineAssets, ia...)
		inlineRels = append(inlineRels, ir...)
		for k, v := range subUnres {
			unresolved[child.Type+"."+k] = v
		}
		if existing, ok := attrs[child.Type]; ok {
			switch slice := existing.(type) {
			case []any:
				attrs[child.Type] = append(slice, subAttrs)
			default:
				attrs[child.Type] = []any{existing, subAttrs}
			}
		} else {
			attrs[child.Type] = subAttrs
		}
	}
	return attrs, unresolved, inlineAssets, inlineRels
}

func buildEvalContext(parser *hclparse.Parser, mainFile *hcl.File, ctxFiles []*scannerv1.ContextFile) *hcl.EvalContext {
	vars := make(map[string]cty.Value)
	locals := make(map[string]cty.Value)

	collectBody := func(body *hclsyntax.Body) {
		for _, blk := range body.Blocks {
			switch blk.Type {
			case "variable":
				if len(blk.Labels) < 1 {
					continue
				}
				if defAttr, ok := blk.Body.Attributes["default"]; ok {
					if v, diags := defAttr.Expr.Value(nil); !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
						if _, exists := vars[blk.Labels[0]]; !exists {
							vars[blk.Labels[0]] = v
						}
					}
				}
			case "locals":
				for k, attr := range blk.Body.Attributes {
					if v, diags := attr.Expr.Value(nil); !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
						locals[k] = v
					}
				}
			}
		}
	}

	collect := func(path string, src []byte) {
		lower := strings.ToLower(path)
		if strings.HasSuffix(lower, ".tfvars.json") {
			if err := terraformcommon.CheckJSONDepth(src, maxJSONDepth); err != nil {
				return
			}
			f, diags := parser.ParseJSON(src, path)
			if diags.HasErrors() || f == nil {
				return
			}
			attrs, attrDiags := f.Body.JustAttributes()
			if attrDiags.HasErrors() {
				return
			}
			for k, attr := range attrs {
				if v, diags := attr.Expr.Value(nil); !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
					vars[k] = v
				}
			}
			return
		}
		if strings.HasSuffix(lower, ".tfvars") {
			f, diags := parser.ParseHCL(src, path)
			if diags.HasErrors() || f == nil {
				return
			}
			if b, ok := f.Body.(*hclsyntax.Body); ok {
				for k, attr := range b.Attributes {
					if v, diags := attr.Expr.Value(nil); !diags.HasErrors() && v.IsKnown() && !v.IsNull() {
						vars[k] = v
					}
				}
			}
			return
		}
		if !strings.HasSuffix(lower, ".tf") {
			return
		}
		f, diags := parser.ParseHCL(src, path)
		if diags.HasErrors() || f == nil {
			return
		}
		if body, ok := f.Body.(*hclsyntax.Body); ok {
			collectBody(body)
		}
	}

	for _, cf := range ctxFiles {
		collect(cf.GetRelativePath(), cf.GetContent())
	}
	if mainFile != nil {
		if body, ok := mainFile.Body.(*hclsyntax.Body); ok {
			collectBody(body)
		}
	}

	topVars := map[string]cty.Value{}
	if len(vars) > 0 {
		topVars["var"] = cty.ObjectVal(vars)
	}
	if len(locals) > 0 {
		topVars["local"] = cty.ObjectVal(locals)
	}
	return &hcl.EvalContext{Variables: topVars}
}

func evalAttrToGo(expr hclsyntax.Expression, ctx *hcl.EvalContext) (any, error) {
	val, diags := expr.Value(ctx)
	if diags.HasErrors() || !val.IsKnown() || val.IsNull() {
		return nil, fmt.Errorf("unresolved hcl expression")
	}
	return ctyToGo(val), nil
}

func ctyToGo(v cty.Value) any {
	if !v.IsKnown() || v.IsNull() {
		return nil
	}
	ty := v.Type()
	switch {
	case ty == cty.String:
		return v.AsString()
	case ty == cty.Bool:
		return v.True()
	case ty == cty.Number:
		bf := v.AsBigFloat()
		if i, acc := bf.Int64(); acc == big.Exact {
			return int(i)
		}
		f, _ := bf.Float64()
		return f
	case ty.IsTupleType() || ty.IsListType() || ty.IsSetType():
		var out []any
		for it := v.ElementIterator(); it.Next(); {
			_, ev := it.Element()
			out = append(out, ctyToGo(ev))
		}
		return out
	case ty.IsObjectType() || ty.IsMapType():
		out := make(map[string]any)
		for it := v.ElementIterator(); it.Next(); {
			ek, ev := it.Element()
			out[ek.AsString()] = ctyToGo(ev)
		}
		return out
	default:
		return nil
	}
}

func scanTFJSON(relPath string, content []byte) *scannerv1.ScanResponse {
	resp := &scannerv1.ScanResponse{}
	if err := terraformcommon.CheckJSONDepth(content, maxJSONDepth); err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "JSON_MAX_DEPTH",
			Message:  err.Error(),
			Location: relPath,
		})
		return resp
	}
	var root map[string]any
	if err := json.Unmarshal(content, &root); err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "TFJSON_PARSE_ERROR",
			Message:  err.Error(),
			Location: relPath,
		})
		return resp
	}
	resMap, ok := root["resource"].(map[string]any)
	if !ok {
		return resp
	}
	for resType, rawInstances := range resMap {
		instances, ok := rawInstances.(map[string]any)
		if !ok {
			continue
		}
		for resName, rawBody := range instances {
			attrs, ok := rawBody.(map[string]any)
			if !ok {
				continue
			}
			filtered := make(map[string]any, len(attrs))
			for k, v := range attrs {
				if !terraformcommon.IsSensitiveAttr(k) {
					filtered[k] = v
				}
			}
			assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
				Type:       resType,
				Address:    resType + "." + resName,
				Location:   relPath,
				Line:       1,
				Attributes: filtered,
			})
			resp.Assets = append(resp.Assets, assets...)
			resp.Relations = append(resp.Relations, rels...)
		}
	}
	return resp
}
