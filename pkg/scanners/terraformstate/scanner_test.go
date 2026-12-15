package terraformstate_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/diraq/internal/cbom"
	"github.com/dihedron/diraq/internal/cbom/cbomtest"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/terraformstate"
	"golang.org/x/crypto/ssh"
)

func syntheticStateCrypto(t *testing.T) (privPEM, certPEM, sshPub, privBodyLine string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))
	lines := strings.Split(strings.TrimSpace(privPEM), "\n")
	privBodyLine = lines[1]

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1001),
		Subject:      pkix.Name{CommonName: "prod.example.test", Organization: []string{"Diraq State Test"}},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))

	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	sshPub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return privPEM, certPEM, sshPub, privBodyLine
}

func TestDescribeHealthAndMatch(t *testing.T) {
	sc := terraformstate.New("0.1.0")
	ctx := context.Background()

	desc, err := sc.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil || desc.GetId() != "terraform-state" || !desc.GetRequiresContentMatch() {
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
		{"state v4 tfstate", "terraform.tfstate", `{"version":4,"terraform_version":"1.9.0","lineage":"uuid-1","resources":[]}`, true},
		{"state v4 json", "prod-state.json", `{"version":4,"lineage":"uuid-1","resources":[]}`, true},
		{"show-json state", "state.json", `{"format_version":"1.0","terraform_version":"1.9.0","values":{"root_module":{"resources":[]}}}`, true},
		{"plan json rejected", "plan.json", `{"format_version":"1.2","terraform_version":"1.9.0","planned_values":{},"resource_changes":[]}`, false},
		{"generic json rejected", "package.json", `{"name":"app"}`, false},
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

func TestScanStateV4ZeroPrivateKeyLeakAndX509Parsing(t *testing.T) {
	privPEM, certPEM, sshPub, privBodyLine := syntheticStateCrypto(t)

	stateDoc := map[string]any{
		"version":           4,
		"terraform_version": "1.9.5",
		"lineage":           "synthetic-lineage-001",
		"resources": []any{
			map[string]any{
				"mode": "managed",
				"type": "tls_private_key",
				"name": "prod",
				"instances": []any{
					map[string]any{
						"attributes": map[string]any{
							"algorithm":           "ECDSA",
							"ecdsa_curve":         "P256",
							"private_key_pem":     privPEM,
							"private_key_openssh": privPEM,
							"public_key_openssh":  sshPub,
						},
					},
				},
			},
			map[string]any{
				"mode":   "managed",
				"module": "module.web",
				"type":   "tls_self_signed_cert",
				"name":   "site",
				"instances": []any{
					map[string]any{
						"index_key": "primary",
						"attributes": map[string]any{
							"cert_pem": certPEM,
							"nested":   map[string]any{"embedded_key": privPEM, "safe": "ok"},
							"items":    []any{privPEM, map[string]any{"k": "v"}, 42},
						},
					},
				},
			},
		},
	}
	stateBytes, err := json.Marshal(stateDoc)
	if err != nil {
		t.Fatal(err)
	}

	sc := terraformstate.New("0.1.0")
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "terraform.tfstate",
		Content:      stateBytes,
	})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	// Threat T2 strict zero-leak assertion.
	if strings.Contains(resp.String(), privBodyLine) || strings.Contains(resp.String(), "EC PRIVATE KEY") {
		t.Fatal("private key material leaked into ScanResponse")
	}

	var foundPrivMeta, foundCertMeta, foundSSHPub bool
	for _, a := range resp.Assets {
		if a.AssetType == scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL && a.GetMaterial().GetType() == "private-key" {
			foundPrivMeta = true
		}
		if a.AssetType == scannerv1.AssetType_ASSET_TYPE_CERTIFICATE && strings.Contains(a.GetCertificate().GetSubjectName(), "prod.example.test") {
			if a.GetCertificate().GetSha256Fingerprint() == "" {
				t.Fatal("expected SHA-256 fingerprint on parsed X.509 certificate")
			}
			foundCertMeta = true
		}
		if a.AssetType == scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL && a.GetMaterial().GetFormat() == "OpenSSH" {
			foundSSHPub = true
		}
	}
	if !foundPrivMeta || !foundCertMeta || !foundSSHPub {
		t.Fatalf("missing expected state findings: privMeta=%v certMeta=%v sshPub=%v", foundPrivMeta, foundCertMeta, foundSSHPub)
	}

	// Validate CycloneDX 1.7 CBOM and verify zero leak in serialized CBOM too.
	b := cbom.NewBuilder(cbom.Options{TargetName: "state-test", DiraqVersion: "0.1.0", Deterministic: true})
	b.AddResult(cbom.ScannerResult{ScannerID: "terraform-state", ScannerName: "diraq-scanner-terraform-state", ScannerVersion: "0.1.0", Response: resp})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("CBOM invalid: %v\n%s", err, string(raw))
	}
	if strings.Contains(string(raw), privBodyLine) {
		t.Fatal("private key leaked into serialized CBOM")
	}
}

func TestScanShowJSONStateAndErrors(t *testing.T) {
	sc := terraformstate.New("0.1.0")
	showState := `{
  "format_version": "1.0",
  "terraform_version": "1.9.5",
  "values": {
    "root_module": {
      "resources": [
        {
          "address": "aws_kms_key.prod",
          "type": "aws_kms_key",
          "values": {
            "customer_master_key_spec": "SYMMETRIC_DEFAULT",
            "arn": "arn:aws:kms:eu-west-1:123456789012:key/1234"
          }
        }
      ],
      "child_modules": [
        {
          "address": "module.vault",
          "resources": [
            {
              "address": "module.vault.vault_transit_secret_backend_key.app",
              "type": "vault_transit_secret_backend_key",
              "values": {
                "type": "aes256-gcm96"
              }
            }
          ]
        }
      ]
    }
  }
}`
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "state.json",
		Content:      []byte(showState),
	})
	if err != nil {
		t.Fatalf("Scan(show-json) error = %v", err)
	}
	if len(resp.Assets) < 2 {
		t.Fatalf("expected >= 2 assets from show-json state, got %d", len(resp.Assets))
	}

	// Depth guard & malformed JSON.
	deep := strings.Repeat(`{"a":`, 80) + "1" + strings.Repeat("}", 80)
	deepResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{RelativePath: "deep.tfstate", Content: []byte(deep)})
	if err != nil || len(deepResp.Diagnostics) == 0 {
		t.Fatalf("expected depth diagnostic: %+v %v", deepResp, err)
	}
	badResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{RelativePath: "bad.tfstate", Content: []byte("{bad")})
	if err != nil || len(badResp.Diagnostics) == 0 {
		t.Fatalf("expected parse diagnostic: %+v %v", badResp, err)
	}
}

func FuzzTerraformStateScan(f *testing.F) {
	f.Add(`{"version":4,"lineage":"a","resources":[]}`)
	f.Add(`{"format_version":"1.0","values":{"root_module":{"resources":[]}}}`)
	f.Add(`{broken`)

	sc := terraformstate.New("0.1.0")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = sc.Scan(context.Background(), &scannerv1.ScanRequest{
			RelativePath: "fuzz.tfstate",
			Content:      []byte(input),
		})
	})
}
