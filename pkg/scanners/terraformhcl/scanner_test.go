package terraformhcl_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dihedron/dirac/internal/cbom"
	"github.com/dihedron/dirac/internal/cbom/cbomtest"
	"github.com/dihedron/dirac/internal/redaction"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/terraformhcl"
)

func TestDescribeHealthAndMatch(t *testing.T) {
	sc := terraformhcl.New("0.1.0")
	ctx := context.Background()

	desc, err := sc.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil || desc.GetId() != "terraform-hcl" {
		t.Fatalf("Describe() = (%v, %v)", desc, err)
	}
	if desc.GetRequiresContentMatch() {
		t.Fatalf("Describe().RequiresContentMatch = true, want false")
	}
	for _, ext := range desc.GetExtensions() {
		if strings.EqualFold(ext, ".json") {
			t.Fatalf("Describe().Extensions must not contain .json, got %v", desc.GetExtensions())
		}
	}
	h, err := sc.Health(ctx, &scannerv1.HealthRequest{})
	if err != nil || !h.GetHealthy() {
		t.Fatalf("Health() = (%v, %v)", h, err)
	}

	cases := []struct {
		path string
		want bool
	}{
		{"infra/main.tf", true},
		{"infra/prod.tfvars", true},
		{"infra/main.tf.json", true},
		{"infra/prod.tfvars.json", true},
		{"plan.json", false},
		{"main.go", false},
	}
	for _, tc := range cases {
		m, err := sc.Match(ctx, &scannerv1.MatchRequest{RelativePath: tc.path})
		if err != nil || m.GetMatched() != tc.want {
			t.Errorf("Match(%q) = (%v, %v), want %v", tc.path, m.GetMatched(), err, tc.want)
		}
	}
}

func TestScanHCLWithVariablesLocalsAndCBOMValidation(t *testing.T) {
	sc := terraformhcl.New("0.1.0")

	varsTF := `
variable "key_bits" {
  default = 4096
}

variable "tls_policy" {
  default = "ELBSecurityPolicy-TLS13-1-2-2021-06"
}
`
	mainTF := `
locals {
  kms_spec = "SYMMETRIC_DEFAULT"
}

resource "tls_private_key" "web" {
  algorithm = "RSA"
  rsa_bits  = var.key_bits
}

resource "aws_kms_key" "app" {
  customer_master_key_spec = local.kms_spec
  key_usage                = "ENCRYPT_DECRYPT"
}

resource "aws_lb_listener" "https" {
  protocol   = "HTTPS"
  ssl_policy = var.tls_policy
}

resource "google_kms_crypto_key" "signer" {
  version_template {
    algorithm = "EC_SIGN_P384_SHA384"
  }
}

resource "vault_transit_secret_backend_key" "app" {
  type = "ed25519"
}

resource "azurerm_key_vault_key" "dynamic_key" {
  key_type = "RSA-HSM"
  key_size = var.unresolved_bits
}
`

	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "infra/main.tf",
		Content:      []byte(mainTF),
		ContextFiles: []*scannerv1.ContextFile{
			{RelativePath: "infra/variables.tf", Content: []byte(varsTF)},
			{RelativePath: "infra/prod.auto.tfvars", Content: []byte("key_bits = 4096\n")},
		},
	})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if len(resp.Assets) < 6 {
		t.Fatalf("expected >= 6 assets, got %d", len(resp.Assets))
	}

	// Verify variable default resolved 4096 bits on tls_private_key.web.
	foundRSA4096 := false
	foundAES256 := false
	foundTLS13 := false
	foundUnresolvedLow := false
	for _, a := range resp.Assets {
		if a.Name == "RSA-4096" {
			foundRSA4096 = true
		}
		if a.Name == "AES-256-GCM" {
			foundAES256 = true
		}
		if a.Name == "TLS 1.3" {
			foundTLS13 = true
		}
		if a.Attributes["dirac:resource"] == "azurerm_key_vault_key.dynamic_key" && a.Confidence == scannerv1.Confidence_CONFIDENCE_LOW {
			foundUnresolvedLow = true
		}
	}
	if !foundRSA4096 || !foundAES256 || !foundTLS13 || !foundUnresolvedLow {
		t.Fatalf("missing expected findings: rsa4096=%v aes256=%v tls13=%v unresolvedLow=%v", foundRSA4096, foundAES256, foundTLS13, foundUnresolvedLow)
	}

	// Validate end-to-end CycloneDX 1.7 schema compliance.
	b := cbom.NewBuilder(cbom.Options{TargetName: "hcl-test", DiracVersion: "0.1.0", Deterministic: true})
	b.AddResult(cbom.ScannerResult{ScannerID: "terraform-hcl", ScannerName: "dirac-scanner-terraform-hcl", ScannerVersion: "0.1.0", Response: resp})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("CBOM invalid: %v\n%s", err, string(raw))
	}
}

func TestScanTFJSONAndInlinePrivateKeyRedacted(t *testing.T) {
	sc := terraformhcl.New("0.1.0")
	tfJSON := `{
  "resource": {
    "tls_private_key": {
      "api": {
        "algorithm": "ECDSA",
        "ecdsa_curve": "P256"
      }
    }
  }
}`
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "infra/main.tf.json",
		Content:      []byte(tfJSON),
	})
	if err != nil {
		t.Fatalf("Scan(tf.json) error = %v", err)
	}
	if len(resp.Assets) == 0 {
		t.Fatal("expected assets from .tf.json")
	}

	// Inline hardcoded private key in HCL must be flagged without leaking body.
	fakeBody := "MIIFakeSyntheticBodyForTestOnlyNotRealKey"
	hclInline := "locals {\n  k = \"-----BEGIN " + "PRIVATE KEY-----\\n" + fakeBody + "\\n-----END " + "PRIVATE KEY-----\"\n}\n"
	inlineResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "infra/bad.tf",
		Content:      []byte(hclInline),
	})
	if err != nil {
		t.Fatalf("Scan(inline) error = %v", err)
	}
	redaction.ScrubResponse(inlineResp)
	if len(inlineResp.Assets) != 1 || inlineResp.Assets[0].Attributes["dirac:hardcoded-secret"] != "true" {
		t.Fatalf("expected 1 hardcoded-secret asset after redaction, got %+v", inlineResp.Assets)
	}
	if strings.Contains(inlineResp.String(), fakeBody) {
		t.Fatal("inline private key body leaked into response")
	}

	// Invalid HCL must produce diagnostic, never panic.
	badResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "broken.tf",
		Content:      []byte(`resource "broken" { =`),
	})
	if err != nil {
		t.Fatalf("Scan(broken) returned hard error: %v", err)
	}
	if len(badResp.Diagnostics) == 0 {
		t.Fatal("expected parse diagnostic for broken HCL")
	}

	// Invalid .tf.json must produce diagnostic.
	badJSON, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "broken.tf.json",
		Content:      []byte(`{invalid`),
	})
	if err != nil || len(badJSON.Diagnostics) == 0 {
		t.Fatalf("expected diagnostic for broken .tf.json: resp=%+v err=%v", badJSON, err)
	}
}

func TestScanTFJSONDepthGuardAndAutoTFVarsJSON(t *testing.T) {
	sc := terraformhcl.New("0.1.0")
	deep := []byte(strings.Repeat(`{"a":`, 70) + "1" + strings.Repeat("}", 70))

	// Deeply nested .tf.json must be rejected with JSON_MAX_DEPTH.
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "deep.tf.json",
		Content:      deep,
	})
	if err != nil {
		t.Fatalf("Scan(deep.tf.json) unexpected error: %v", err)
	}
	if len(resp.Diagnostics) == 0 || resp.Diagnostics[0].GetCode() != "JSON_MAX_DEPTH" {
		t.Fatalf("Scan(deep.tf.json) diagnostics = %+v, want JSON_MAX_DEPTH", resp.Diagnostics)
	}

	// *.auto.tfvars.json context file overrides variable defaults in variables.tf,
	// while a deeply nested *.auto.tfvars.json context file is safely skipped.
	varsTF := `variable "key_bits" { default = 2048 }`
	mainTF := `
resource "tls_private_key" "web" {
  algorithm = "RSA"
  rsa_bits  = var.key_bits
}
`
	ctxResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "infra/main.tf",
		Content:      []byte(mainTF),
		ContextFiles: []*scannerv1.ContextFile{
			{RelativePath: "infra/variables.tf", Content: []byte(varsTF)},
			{RelativePath: "infra/prod.auto.tfvars.json", Content: []byte(`{"key_bits": 4096}`)},
			{RelativePath: "infra/deep.auto.tfvars.json", Content: deep},
		},
	})
	if err != nil {
		t.Fatalf("Scan(auto.tfvars.json) error = %v", err)
	}
	foundRSA4096 := false
	for _, a := range ctxResp.Assets {
		if a.GetName() == "RSA-4096" {
			foundRSA4096 = true
		}
	}
	if !foundRSA4096 {
		t.Fatalf("expected RSA-4096 resolved from prod.auto.tfvars.json, got %+v", ctxResp.Assets)
	}
}

func FuzzTerraformHCLScan(f *testing.F) {
	f.Add(`resource "tls_private_key" "x" { algorithm = "RSA" }`)
	f.Add(`{"resource":{"aws_kms_key":{"k":{"key_spec":"SYMMETRIC_DEFAULT"}}}}`)
	f.Add(`{{{broken`)

	sc := terraformhcl.New("0.1.0")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = sc.Scan(context.Background(), &scannerv1.ScanRequest{
			RelativePath: "fuzz.tf",
			Content:      []byte(input),
		})
	})
}
