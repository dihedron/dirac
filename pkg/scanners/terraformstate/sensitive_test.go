package terraformstate_test

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/terraformstate"
)

// Values that Terraform itself marks sensitive must not reach the response,
// whatever their attribute name is (audit finding 4).
func TestScanHonoursTerraformSensitivityMarkers(t *testing.T) {
	_, certPEM, _, _ := syntheticStateCrypto(t)
	cert, err := json.Marshal(certPEM)
	if err != nil {
		t.Fatal(err)
	}

	v4 := func(marks string) string {
		return `{"version":4,"lineage":"l","resources":[{"mode":"managed","type":"tls_self_signed_cert","name":"site",` +
			`"instances":[{"attributes":{"cert_pem":` + string(cert) + `},"sensitive_attributes":` + marks + `}]}]}`
	}
	show := func(marks string) string {
		return `{"format_version":"1.0","values":{"root_module":{"resources":[{"address":"tls_self_signed_cert.site",` +
			`"type":"tls_self_signed_cert","values":{"cert_pem":` + string(cert) + `},"sensitive_values":` + marks + `}]}}}`
	}

	cases := []struct {
		name   string
		doc    string
		leaked bool
	}{
		{"v4 unmarked", v4(`[]`), true},
		{"v4 marked", v4(`[[{"type":"get_attr","value":"cert_pem"}]]`), false},
		{"show unmarked", show(`{}`), true},
		{"show marked", show(`{"cert_pem":true}`), false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := terraformstate.New("0.1.0").Scan(context.Background(), &scannerv1.ScanRequest{
				RelativePath: "terraform.tfstate",
				Content:      []byte(tc.doc),
			})
			if err != nil {
				t.Fatalf("Scan() error = %v", err)
			}
			if got := strings.Contains(resp.String(), "prod.example.test"); got != tc.leaked {
				t.Fatalf("certificate subject present = %v, want %v: %s", got, tc.leaked, resp.String())
			}
		})
	}
}
