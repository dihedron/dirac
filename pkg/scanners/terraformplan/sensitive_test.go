package terraformplan_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/terraformplan"
)

func TestSensitiveValuesInsideListsAreDropped(t *testing.T) {
	for name, plan := range map[string]string{
		"resource_changes": `{"resource_changes":[{"address":"tls_self_signed_cert.c","type":"tls_self_signed_cert","change":{"actions":["create"],"after":{"subject":[{"common_name":"HIDDEN"}]},"after_sensitive":{"subject":[{"common_name":true}]}}}]}`,
		"whole list":       `{"resource_changes":[{"address":"tls_self_signed_cert.c","type":"tls_self_signed_cert","change":{"actions":["create"],"after":{"subject":[{"common_name":"HIDDEN"}]},"after_sensitive":{"subject":true}}}]}`,
		"planned_values":   `{"planned_values":{"root_module":{"resources":[{"address":"tls_self_signed_cert.c","type":"tls_self_signed_cert","values":{"subject":[{"common_name":"HIDDEN"}]},"sensitive_values":{"subject":[{"common_name":true}]}}]}}}`,
	} {
		resp, err := terraformplan.New("test").Scan(context.Background(), &scannerv1.ScanRequest{RelativePath: "plan.json", Content: []byte(plan)})
		if err != nil || len(resp.GetAssets()) == 0 {
			t.Fatalf("%s: %v, %d assets", name, err, len(resp.GetAssets()))
		}
		if strings.Contains(resp.String(), "HIDDEN") {
			t.Errorf("%s: a sensitive value is in the response: %s", name, resp.String())
		}
	}
}
