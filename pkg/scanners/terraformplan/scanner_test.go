package terraformplan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dihedron/dirac/internal/cbom"
	"github.com/dihedron/dirac/internal/cbom/cbomtest"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/terraformplan"
)

func TestDescribeHealthAndMatch(t *testing.T) {
	sc := terraformplan.New("0.1.0")
	ctx := context.Background()

	desc, err := sc.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil || desc.GetId() != "terraform-plan" || !desc.GetRequiresContentMatch() {
		t.Fatalf("Describe() = (%v, %v)", desc, err)
	}
	h, err := sc.Health(ctx, &scannerv1.HealthRequest{})
	if err != nil || !h.GetHealthy() {
		t.Fatalf("Health() = (%v, %v)", h, err)
	}

	cases := []struct {
		name   string
		path   string
		header string
		want   bool
	}{
		{"terraform plan", "plan.json", `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{"root_module":{}}}`, true},
		{"opentofu plan", "tofu.json", `{"format_version":"1.2","opentofu_version":"1.8.0","resource_changes":[]}`, true},
		{"state v4 rejected", "terraform.tfstate", `{"version":4,"terraform_version":"1.9.0","lineage":"abc","resources":[]}`, false},
		{"show-json state rejected", "state.json", `{"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{}}}`, false},
		{"generic json rejected", "pkg.json", `{"name":"app","version":"1.0.0"}`, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m, err := sc.Match(ctx, &scannerv1.MatchRequest{
				RelativePath: tc.path,
				HeaderSample: []byte(tc.header),
			})
			if err != nil || m.GetMatched() != tc.want {
				t.Fatalf("Match(%s) = (%v, %v), want %v", tc.name, m.GetMatched(), err, tc.want)
			}
		})
	}
}

func TestScanPlanChildModulesActionsSensitiveAndCBOM(t *testing.T) {
	sc := terraformplan.New("0.1.0")
	secretSentinel := "SENSITIVE_PRIVATE_MATERIAL_DO_NOT_EMIT"
	planJSON := `{
  "format_version": "1.2",
  "terraform_version": "1.9.5",
  "planned_values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_kms_key.root",
          "type": "aws_kms_key",
          "values": {
            "customer_master_key_spec": "RSA_4096",
            "key_usage": "SIGN_VERIFY"
          }
        }
      ],
      "child_modules": [
        {
          "address": "module.edge",
          "resources": [
            {
              "address": "module.edge.aws_lb_listener.https",
              "type": "aws_lb_listener",
              "values": {
                "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"
              }
            }
          ]
        }
      ]
    }
  },
  "resource_changes": [
    {
      "address": "aws_kms_key.root",
      "type": "aws_kms_key",
      "change": {
        "actions": ["create"],
        "after": {
          "customer_master_key_spec": "RSA_4096",
          "key_usage": "SIGN_VERIFY"
        },
        "after_unknown": {"arn": true},
        "after_sensitive": {}
      }
    },
    {
      "address": "tls_private_key.svc",
      "type": "tls_private_key",
      "change": {
        "actions": ["delete", "create"],
        "after": {
          "algorithm": "ECDSA",
          "ecdsa_curve": "P384",
          "private_key_pem": "` + secretSentinel + `",
          "custom_secret_field": "` + secretSentinel + `"
        },
        "after_unknown": {},
        "after_sensitive": {
          "private_key_pem": true,
          "custom_secret_field": true
        }
      }
    }
  ]
}`

	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "tfplan.json",
		Content:      []byte(planJSON),
	})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}
	if strings.Contains(resp.String(), secretSentinel) {
		t.Fatal("after_sensitive secret leaked into ScanResponse")
	}

	var foundKMSCreate, foundECDSAReplace, foundChildTLS bool
	for _, a := range resp.Assets {
		if a.Name == "RSA-4096" && a.Attributes["dirac:tf.action"] == "create" {
			foundKMSCreate = true
		}
		if a.Name == "ECDSA-P-384" && a.Attributes["dirac:tf.action"] == "replace" {
			foundECDSAReplace = true
		}
		if a.Name == "TLS 1.3" && a.Attributes["dirac:resource"] == "module.edge.aws_lb_listener.https" {
			foundChildTLS = true
		}
	}
	if !foundKMSCreate || !foundECDSAReplace || !foundChildTLS {
		t.Fatalf("missing findings: kmsCreate=%v ecdsaReplace=%v childTLS=%v", foundKMSCreate, foundECDSAReplace, foundChildTLS)
	}

	// Validate CycloneDX 1.7 JSON Schema.
	b := cbom.NewBuilder(cbom.Options{TargetName: "plan-test", DiracVersion: "0.1.0", Deterministic: true})
	b.AddResult(cbom.ScannerResult{ScannerID: "terraform-plan", ScannerName: "dirac-scanner-terraform-plan", ScannerVersion: "0.1.0", Response: resp})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("CBOM invalid: %v\n%s", err, string(raw))
	}
}

func TestPlanDeepNestingAndMalformedJSON(t *testing.T) {
	sc := terraformplan.New("0.1.0")
	deep := strings.Repeat(`{"a":`, 80) + "1" + strings.Repeat("}", 80)
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "deep.json",
		Content:      []byte(deep),
	})
	if err != nil {
		t.Fatalf("deep JSON returned error: %v", err)
	}
	if len(resp.Diagnostics) == 0 || resp.Diagnostics[0].Code != "JSON_MAX_DEPTH" {
		t.Fatalf("expected JSON_MAX_DEPTH diagnostic, got %+v", resp.Diagnostics)
	}

	badResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "bad.json",
		Content:      []byte(`{invalid`),
	})
	if err != nil || len(badResp.Diagnostics) == 0 {
		t.Fatalf("expected diagnostic for malformed JSON: %+v %v", badResp, err)
	}
}

func FuzzTerraformPlanScan(f *testing.F) {
	f.Add(`{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{}}`)
	f.Add(`{"resource_changes":[{"address":"a","type":"aws_kms_key","change":{"actions":["create"],"after":{"key_spec":"SYMMETRIC_DEFAULT"}}}]}`)
	f.Add(`[[[[[[`)

	sc := terraformplan.New("0.1.0")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = sc.Scan(context.Background(), &scannerv1.ScanRequest{
			RelativePath: "fuzz.json",
			Content:      []byte(input),
		})
	})
}
