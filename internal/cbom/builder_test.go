package cbom_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dihedron/diraq/internal/cbom"
	"github.com/dihedron/diraq/internal/cbom/cbomtest"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

func int32Ptr(v int32) *int32 { return &v }

func sampleFindings() []cbom.ScannerResult {
	return []cbom.ScannerResult{
		{
			ScannerID:      "terraform-hcl",
			ScannerName:    "diraq-scanner-terraform-hcl",
			ScannerVersion: "0.1.0",
			Response: &scannerv1.ScanResponse{
				Assets: []*scannerv1.CryptoAsset{
					{
						LocalId:   "alg-aes",
						Name:      "AES-256-GCM",
						AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
						Properties: &scannerv1.CryptoAsset_Algorithm{
							Algorithm: &scannerv1.AlgorithmProperties{
								Primitive:              "ae",
								AlgorithmFamily:        "AES",
								ParameterSetIdentifier: "256",
								Mode:                   "gcm",
								CryptoFunctions:        []string{"encrypt", "decrypt"},
							},
						},
						Occurrences: []*scannerv1.Occurrence{
							{
								Location:          "infra/kms.tf",
								Line:              12,
								Offset:            4,
								Symbol:            "aws_kms_key.app",
								AdditionalContext: "key_spec = SYMMETRIC_DEFAULT",
							},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
						Attributes: map[string]string{
							"diraq:resource": "aws_kms_key.app",
						},
					},
					{
						LocalId:   "alg-ecdsa",
						Name:      "ECDSA-P256",
						AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
						Properties: &scannerv1.CryptoAsset_Algorithm{
							Algorithm: &scannerv1.AlgorithmProperties{
								Primitive:       "signature",
								AlgorithmFamily: "ECDSA",
								EllipticCurve:   "P-256",
								CryptoFunctions: []string{"sign", "verify"},
							},
						},
						Occurrences: []*scannerv1.Occurrence{
							{Location: "infra/tls.tf", Line: 5, Symbol: "tls_private_key.web"},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
					},
					{
						LocalId:   "key-pub",
						Name:      "web-public-key",
						AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
						Properties: &scannerv1.CryptoAsset_Material{
							Material: &scannerv1.RelatedCryptoMaterialProperties{
								Type:             "public-key",
								Id:               "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
								State:            "active",
								Size:             int32Ptr(256),
								Format:           "PEM",
								AlgorithmLocalId: "alg-ecdsa",
							},
						},
						Occurrences: []*scannerv1.Occurrence{
							{Location: "infra/tls.tf", Line: 6, Symbol: "tls_private_key.web"},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
					},
					{
						LocalId:   "cert-web",
						Name:      "CN=web.example.com",
						AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
						Properties: &scannerv1.CryptoAsset_Certificate{
							Certificate: &scannerv1.CertificateProperties{
								SubjectName:               "CN=web.example.com",
								IssuerName:                "CN=ca.example.com",
								NotValidBefore:            "2026-01-01T00:00:00Z",
								NotValidAfter:             "2027-01-01T00:00:00Z",
								CertificateFormat:         "X.509",
								CertificateExtension:      "pem",
								Sha256Fingerprint:         "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
								SignatureAlgorithmLocalId: "alg-ecdsa",
								SubjectPublicKeyLocalId:   "key-pub",
							},
						},
						Occurrences: []*scannerv1.Occurrence{
							{Location: "infra/tls.tf", Line: 20, Symbol: "tls_self_signed_cert.web"},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
					},
					{
						LocalId:   "proto-tls",
						Name:      "TLS 1.3",
						AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
						Properties: &scannerv1.CryptoAsset_Protocol{
							Protocol: &scannerv1.ProtocolProperties{
								Type:    "tls",
								Version: "1.3",
								CipherSuites: []*scannerv1.CipherSuite{
									{
										Name:              "TLS_AES_256_GCM_SHA384",
										AlgorithmLocalIds: []string{"alg-aes"},
										Identifiers:       []string{"0x13", "0x02"},
									},
								},
								CryptoLocalIds: []string{"cert-web"},
							},
						},
						Occurrences: []*scannerv1.Occurrence{
							{Location: "infra/lb.tf", Line: 14, Symbol: "aws_lb_listener.https"},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
					},
				},
				Relations: []*scannerv1.AssetRelation{
					{FromLocalId: "proto-tls", ToLocalId: "alg-aes", Type: scannerv1.RelationType_RELATION_TYPE_USES},
				},
			},
		},
		// Duplicate AES-256-GCM from a second scanner to verify deduplication & occurrence merging.
		{
			ScannerID:      "go-sources",
			ScannerName:    "diraq-scanner-go-sources",
			ScannerVersion: "0.1.0",
			Response: &scannerv1.ScanResponse{
				Assets: []*scannerv1.CryptoAsset{
					{
						LocalId:   "go-aes",
						Name:      "AES-256-GCM",
						AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
						Properties: &scannerv1.CryptoAsset_Algorithm{
							Algorithm: &scannerv1.AlgorithmProperties{
								Primitive:              "ae",
								AlgorithmFamily:        "AES",
								ParameterSetIdentifier: "256",
								Mode:                   "gcm",
								CryptoFunctions:        []string{"encrypt"},
							},
						},
						Occurrences: []*scannerv1.Occurrence{
							{Location: "cmd/app/crypto.go", Line: 42, Symbol: "sealPayload"},
						},
						Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
					},
				},
			},
		},
	}
}

func TestBuilderProducesValidCycloneDX17(t *testing.T) {
	b := cbom.NewBuilder(cbom.Options{
		TargetName:    "example-repo",
		DiraqVersion:  "0.1.0",
		FilesScanned:  10,
		FilesErrored:  0,
		Deterministic: true,
		Pretty:        true,
	})
	for _, res := range sampleFindings() {
		b.AddResult(res)
	}

	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON() error = %v", err)
	}

	// Validate against the official embedded CycloneDX 1.7 JSON Schema.
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("ValidateJSON() failed:\n%v\nBOM:\n%s", err, string(raw))
	}

	// Check JSON fields.
	var doc map[string]any
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("json.Unmarshal: %v", err)
	}
	if doc["specVersion"] != "1.7" {
		t.Fatalf("specVersion = %v, want 1.7", doc["specVersion"])
	}
	if doc["bomFormat"] != "CycloneDX" {
		t.Fatalf("bomFormat = %v, want CycloneDX", doc["bomFormat"])
	}

	// Verify AES-256-GCM was deduplicated into 1 component with 2 merged occurrences.
	comps, ok := doc["components"].([]any)
	if !ok {
		t.Fatalf("components missing or wrong type")
	}
	if len(comps) != 5 {
		t.Fatalf("len(components) = %d, want 5 (deduplicated AES-256-GCM)", len(comps))
	}

	foundMergedAES := false
	foundNormalizedCurve := false
	for _, rawComp := range comps {
		c := rawComp.(map[string]any)
		if c["name"] == "AES-256-GCM" {
			ev := c["evidence"].(map[string]any)
			occs := ev["occurrences"].([]any)
			if len(occs) != 2 {
				t.Fatalf("AES-256-GCM occurrences = %d, want 2", len(occs))
			}
			cp := c["cryptoProperties"].(map[string]any)
			if cp["oid"] != "2.16.840.1.101.3.4.1.46" {
				t.Fatalf("AES-256-GCM oid = %v, want 2.16.840.1.101.3.4.1.46", cp["oid"])
			}
			foundMergedAES = true
		}
		if c["name"] == "ECDSA-P256" {
			cp := c["cryptoProperties"].(map[string]any)
			ap := cp["algorithmProperties"].(map[string]any)
			if ap["ellipticCurve"] != "nist/P-256" {
				t.Fatalf("ECDSA-P256 ellipticCurve = %v, want nist/P-256", ap["ellipticCurve"])
			}
			if _, hasDeprecated := ap["curve"]; hasDeprecated {
				t.Fatal("deprecated curve field must not be emitted in CycloneDX 1.7")
			}
			foundNormalizedCurve = true
		}
	}
	if !foundMergedAES || !foundNormalizedCurve {
		t.Fatalf("foundMergedAES=%v foundNormalizedCurve=%v, want both true", foundMergedAES, foundNormalizedCurve)
	}

	// Verify determinism: second build must be byte-for-byte identical.
	b2 := cbom.NewBuilder(cbom.Options{
		TargetName:    "example-repo",
		DiraqVersion:  "0.1.0",
		FilesScanned:  10,
		FilesErrored:  0,
		Deterministic: true,
		Pretty:        true,
	})
	findings := sampleFindings()
	// Add in reverse order to prove order-independence.
	for i := len(findings) - 1; i >= 0; i-- {
		b2.AddResult(findings[i])
	}
	raw2, err := b2.EncodeJSON()
	if err != nil {
		t.Fatalf("second EncodeJSON() error = %v", err)
	}
	if !bytes.Equal(raw, raw2) {
		t.Fatalf("deterministic output mismatch:\n--- first ---\n%s\n--- second ---\n%s", string(raw), string(raw2))
	}
}

func TestBuilderNonDeterministicHasTimestampAndUUID(t *testing.T) {
	b := cbom.NewBuilder(cbom.Options{
		TargetName:   "repo",
		DiraqVersion: "0.1.0",
		Pretty:       false,
	})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("ValidateJSON failed: %v\n%s", err, string(raw))
	}
	if !strings.Contains(string(raw), `"timestamp"`) {
		t.Fatal("non-deterministic BOM missing timestamp")
	}
	if !strings.Contains(string(raw), `"urn:uuid:`) {
		t.Fatal("BOM missing urn:uuid serialNumber")
	}
}

func TestDeduplicationExecutionEnvironmentAliasNamesAndOrderIndependence(t *testing.T) {
	hwRes := cbom.ScannerResult{
		ScannerID:      "terraform-hcl",
		ScannerName:    "diraq-scanner-terraform-hcl",
		ScannerVersion: "0.1.0",
		Response: &scannerv1.ScanResponse{
			Assets: []*scannerv1.CryptoAsset{
				{
					LocalId:   "hw-aes",
					Name:      "AES-256-GCM",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Properties: &scannerv1.CryptoAsset_Algorithm{
						Algorithm: &scannerv1.AlgorithmProperties{
							Primitive:              "ae",
							AlgorithmFamily:        "AES",
							ParameterSetIdentifier: "256",
							Mode:                   "gcm",
							ExecutionEnvironment:   "hardware",
						},
					},
					Occurrences: []*scannerv1.Occurrence{{Location: "kms.tf", Line: 1, Symbol: "aws_kms_key.app"}},
				},
				{
					LocalId:   "ec-1",
					Name:      "ECDSA-P256",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Properties: &scannerv1.CryptoAsset_Algorithm{
						Algorithm: &scannerv1.AlgorithmProperties{
							Primitive:              "signature",
							AlgorithmFamily:        "ECDSA",
							ParameterSetIdentifier: "256",
							EllipticCurve:          "secp256r1",
						},
					},
					Occurrences: []*scannerv1.Occurrence{{Location: "tls.tf", Line: 2, Symbol: "tls_private_key.a"}},
				},
				{
					LocalId:   "unk-1",
					Name:      "CUSTOM-FOO",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Properties: &scannerv1.CryptoAsset_Algorithm{
						Algorithm: &scannerv1.AlgorithmProperties{Primitive: "other"},
					},
					Occurrences: []*scannerv1.Occurrence{{Location: "a.tf", Line: 3, Symbol: "foo"}},
				},
			},
		},
	}

	swRes := cbom.ScannerResult{
		ScannerID:      "go-sources",
		ScannerName:    "diraq-scanner-go-sources",
		ScannerVersion: "0.1.0",
		Response: &scannerv1.ScanResponse{
			Assets: []*scannerv1.CryptoAsset{
				{
					LocalId:   "sw-aes",
					Name:      "AES-256-GCM",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Properties: &scannerv1.CryptoAsset_Algorithm{
						Algorithm: &scannerv1.AlgorithmProperties{
							Primitive:              "ae",
							AlgorithmFamily:        "AES",
							ParameterSetIdentifier: "256",
							Mode:                   "gcm",
						},
					},
					Occurrences: []*scannerv1.Occurrence{{Location: "app.go", Line: 10, Symbol: "seal"}},
				},
				{
					LocalId:   "ec-2",
					Name:      "ECDSA-P-256",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Properties: &scannerv1.CryptoAsset_Algorithm{
						Algorithm: &scannerv1.AlgorithmProperties{
							Primitive:              "signature",
							AlgorithmFamily:        "ECDSA",
							ParameterSetIdentifier: "256",
							EllipticCurve:          "P-256",
						},
					},
					Occurrences: []*scannerv1.Occurrence{{Location: "app.go", Line: 20, Symbol: "sign"}},
				},
				{
					LocalId:   "unk-2",
					Name:      "CUSTOM-BAR",
					AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
					Properties: &scannerv1.CryptoAsset_Algorithm{
						Algorithm: &scannerv1.AlgorithmProperties{Primitive: "other"},
					},
					Occurrences: []*scannerv1.Occurrence{{Location: "b.go", Line: 4, Symbol: "bar"}},
				},
			},
		},
	}

	build := func(order ...cbom.ScannerResult) []byte {
		b := cbom.NewBuilder(cbom.Options{TargetName: "dedup", DiraqVersion: "0.1.0", Deterministic: true})
		for _, r := range order {
			b.AddResult(r)
		}
		raw, err := b.EncodeJSON()
		if err != nil {
			t.Fatalf("EncodeJSON: %v", err)
		}
		if err := cbomtest.ValidateJSON(raw); err != nil {
			t.Fatalf("ValidateJSON: %v\n%s", err, string(raw))
		}
		return raw
	}

	raw1 := build(hwRes, swRes)
	raw2 := build(swRes, hwRes)
	if !bytes.Equal(raw1, raw2) {
		t.Fatalf("order-dependent output:\n--- hw,sw ---\n%s\n--- sw,hw ---\n%s", string(raw1), string(raw2))
	}

	var doc struct {
		Components []struct {
			Name             string `json:"name"`
			CryptoProperties struct {
				AlgorithmProperties struct {
					ExecutionEnvironment string `json:"executionEnvironment"`
					EllipticCurve        string `json:"ellipticCurve"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
			Evidence struct {
				Occurrences []any `json:"occurrences"`
			} `json:"evidence"`
		} `json:"components"`
	}
	if err := json.Unmarshal(raw1, &doc); err != nil {
		t.Fatal(err)
	}
	// Expect 5 components: AES hardware, AES software, 1 merged ECDSA P-256, CUSTOM-FOO, CUSTOM-BAR.
	if len(doc.Components) != 5 {
		t.Fatalf("len(components) = %d, want 5 (hw AES, sw AES, merged ECDSA, CUSTOM-FOO, CUSTOM-BAR)", len(doc.Components))
	}

	var hwAES, swAES, mergedEC int
	for _, c := range doc.Components {
		if c.Name == "AES-256-GCM" {
			if c.CryptoProperties.AlgorithmProperties.ExecutionEnvironment == "hardware" {
				hwAES++
			} else {
				swAES++
			}
		}
		if c.CryptoProperties.AlgorithmProperties.EllipticCurve == "nist/P-256" {
			mergedEC++
			if len(c.Evidence.Occurrences) != 2 {
				t.Fatalf("merged ECDSA occurrences = %d, want 2", len(c.Evidence.Occurrences))
			}
		}
	}
	if hwAES != 1 || swAES != 1 || mergedEC != 1 {
		t.Fatalf("hwAES=%d swAES=%d mergedEC=%d, want 1, 1, 1", hwAES, swAES, mergedEC)
	}
}

// Values that normalization cannot name ("", "other") must still tell
// algorithms apart.
func TestDeduplicationKeepsUnrecognizedValuesDistinct(t *testing.T) {
	cases := []struct {
		name string
		a, b *scannerv1.AlgorithmProperties
	}{
		{"curve", &scannerv1.AlgorithmProperties{AlgorithmFamily: "ECDSA", EllipticCurve: "brainpoolP256r1"}, &scannerv1.AlgorithmProperties{AlgorithmFamily: "ECDSA", EllipticCurve: "sm2p256v1"}},
		{"mode", &scannerv1.AlgorithmProperties{AlgorithmFamily: "AES", Mode: "xts"}, &scannerv1.AlgorithmProperties{AlgorithmFamily: "AES", Mode: "siv"}},
		{"padding", &scannerv1.AlgorithmProperties{AlgorithmFamily: "RSA", Padding: "pss"}, &scannerv1.AlgorithmProperties{AlgorithmFamily: "RSA", Padding: "x931"}},
		{"primitive", &scannerv1.AlgorithmProperties{AlgorithmFamily: "AES", Primitive: "custom-a"}, &scannerv1.AlgorithmProperties{AlgorithmFamily: "AES", Primitive: "custom-b"}},
		{"executionEnvironment", &scannerv1.AlgorithmProperties{AlgorithmFamily: "AES", ExecutionEnvironment: "hardware-hsm"}, &scannerv1.AlgorithmProperties{AlgorithmFamily: "AES", ExecutionEnvironment: "cloud-enclave"}},
		{"no family", &scannerv1.AlgorithmProperties{ParameterSetIdentifier: "2048"}, &scannerv1.AlgorithmProperties{ParameterSetIdentifier: "2048"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := cbom.NewBuilder(cbom.Options{TargetName: "distinct", DiraqVersion: "0.1.0", Deterministic: true})
			b.AddResult(cbom.ScannerResult{ScannerID: "x", Response: &scannerv1.ScanResponse{Assets: []*scannerv1.CryptoAsset{
				{LocalId: "a", Name: "first", AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM, Properties: &scannerv1.CryptoAsset_Algorithm{Algorithm: tc.a}},
				{LocalId: "b", Name: "second", AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM, Properties: &scannerv1.CryptoAsset_Algorithm{Algorithm: tc.b}},
			}}})
			if got := len(*b.Build().Components); got != 2 {
				t.Fatalf("components = %d, want 2", got)
			}
		})
	}
}

func TestNormalizePrimitiveAndExecutionEnvironment(t *testing.T) {
	cases := []struct {
		name        string
		inPrimitive string
		inExecEnv   string
		wantPrim    string
		wantExecEnv string
	}{
		{"valid trimmed lowercase", " AE ", " HARDWARE ", "ae", "hardware"},
		{"valid tee", "signature", "software-tee", "signature", "software-tee"},
		{"empty defaults", "", "", "unknown", ""},
		{"unrecognized third-party values", "symmetric-cipher", "hardware-hsm", "other", "other"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := cbom.NewBuilder(cbom.Options{TargetName: "norm", DiraqVersion: "0.1.0", Deterministic: true})
			b.AddResult(cbom.ScannerResult{
				ScannerID: "third-party",
				Response: &scannerv1.ScanResponse{
					Assets: []*scannerv1.CryptoAsset{
						{
							LocalId:   "a1",
							Name:      "CUSTOM-ALG",
							AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
							Properties: &scannerv1.CryptoAsset_Algorithm{
								Algorithm: &scannerv1.AlgorithmProperties{
									Primitive:            tc.inPrimitive,
									ExecutionEnvironment: tc.inExecEnv,
								},
							},
						},
					},
				},
			})
			raw, err := b.EncodeJSON()
			if err != nil {
				t.Fatalf("EncodeJSON: %v", err)
			}
			if err := cbomtest.ValidateJSON(raw); err != nil {
				t.Fatalf("ValidateJSON failed: %v\n%s", err, string(raw))
			}
			var doc struct {
				Components []struct {
					CryptoProperties struct {
						AlgorithmProperties struct {
							Primitive            string `json:"primitive"`
							ExecutionEnvironment string `json:"executionEnvironment"`
						} `json:"algorithmProperties"`
					} `json:"cryptoProperties"`
				} `json:"components"`
			}
			if err := json.Unmarshal(raw, &doc); err != nil {
				t.Fatal(err)
			}
			ap := doc.Components[0].CryptoProperties.AlgorithmProperties
			if ap.Primitive != tc.wantPrim {
				t.Errorf("primitive = %q, want %q", ap.Primitive, tc.wantPrim)
			}
			if ap.ExecutionEnvironment != tc.wantExecEnv {
				t.Errorf("executionEnvironment = %q, want %q", ap.ExecutionEnvironment, tc.wantExecEnv)
			}
		})
	}
}
