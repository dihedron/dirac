package cbom_test

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/dihedron/dirac/internal/cbom"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

func int32Ptr(v int32) *int32 { return &v }

func sampleFindings() []cbom.ScannerResult {
	return []cbom.ScannerResult{
		{
			ScannerID:      "terraform-hcl",
			ScannerName:    "dirac-scanner-terraform-hcl",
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
							"dirac:resource": "aws_kms_key.app",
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
			ScannerID:      "go",
			ScannerName:    "dirac-scanner-go",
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
		DiracVersion:  "0.1.0",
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
	if err := cbom.ValidateJSON(raw); err != nil {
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
		DiracVersion:  "0.1.0",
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
		DiracVersion: "0.1.0",
		Pretty:       false,
	})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbom.ValidateJSON(raw); err != nil {
		t.Fatalf("ValidateJSON failed: %v\n%s", err, string(raw))
	}
	if !strings.Contains(string(raw), `"timestamp"`) {
		t.Fatal("non-deterministic BOM missing timestamp")
	}
	if !strings.Contains(string(raw), `"urn:uuid:`) {
		t.Fatal("BOM missing urn:uuid serialNumber")
	}
}

func TestValidateJSONRejectsInvalidBOM(t *testing.T) {
	if err := cbom.ValidateJSON([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":-5}`)); err == nil {
		t.Fatal("ValidateJSON expected error for invalid BOM, got nil")
	}
	if err := cbom.ValidateJSON([]byte(`not-json`)); err == nil {
		t.Fatal("ValidateJSON expected error for invalid JSON, got nil")
	}
}
