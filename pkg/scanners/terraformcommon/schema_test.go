package terraformcommon_test

import (
	"testing"

	"github.com/dihedron/dirac/internal/cbom"
	"github.com/dihedron/dirac/internal/cbom/cbomtest"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/terraformcommon"
)

// Every KMS key spec must produce a CBOM that the CycloneDX schema accepts.
func TestAWSKMSSpecsProduceValidCBOM(t *testing.T) {
	for _, spec := range []string{
		"SYMMETRIC_DEFAULT", "RSA_2048", "ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521",
		"ECC_SECG_P256K1", "HMAC_256", "ML_DSA_65", "SOMETHING_NEW",
	} {
		t.Run(spec, func(t *testing.T) {
			assets, relations := terraformcommon.MapResource(terraformcommon.ResourceInput{
				Type:       "aws_kms_key",
				Address:    "aws_kms_key.k",
				Location:   "main.tf",
				Line:       1,
				Attributes: map[string]any{"customer_master_key_spec": spec, "key_usage": "SIGN_VERIFY"},
			})
			b := cbom.NewBuilder(cbom.Options{TargetName: "kms", DiracVersion: "0.1.0", Deterministic: true})
			b.AddResult(cbom.ScannerResult{ScannerID: "terraform-hcl", Response: &scannerv1.ScanResponse{Assets: assets, Relations: relations}})
			raw, err := b.EncodeJSON()
			if err != nil {
				t.Fatalf("EncodeJSON: %v", err)
			}
			if err := cbomtest.ValidateJSON(raw); err != nil {
				t.Fatal(err)
			}
		})
	}
}
