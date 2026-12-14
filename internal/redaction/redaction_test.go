package redaction_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/dihedron/dirac/internal/redaction"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

func syntheticECPrivateKeyPEM(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}))
}

func TestScrubString(t *testing.T) {
	privPEM := syntheticECPrivateKeyPEM(t)
	lines := strings.Split(strings.TrimSpace(privPEM), "\n")
	bodySnippet := lines[1]

	tests := []struct {
		name           string
		in             string
		mustNotContain []string
		wantContains   string
	}{
		{
			name:           "strips PEM private key",
			in:             "found key:\n" + privPEM + "\nend",
			mustNotContain: []string{bodySnippet, "PRIVATE KEY"},
			wantContains:   redaction.RedactedMarker,
		},
		{
			name:           "strips OpenSSH private key header",
			in:             "-----BEGIN " + "OPENSSH PRIVATE KEY-----\nb3BlbnNzaC1rZXktdjEAAAAABG5vbmU=\n-----END " + "OPENSSH PRIVATE KEY-----",
			mustNotContain: []string{"b3BlbnNzaC1rZXktdjEAAAAABG5vbmU=", "OPENSSH PRIVATE KEY"},
			wantContains:   redaction.RedactedMarker,
		},
		{
			name:           "strips PGP private key block",
			in:             "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----\nabcdef123456\n-----END " + "PGP PRIVATE KEY BLOCK-----",
			mustNotContain: []string{"abcdef123456", "PGP PRIVATE KEY"},
			wantContains:   redaction.RedactedMarker,
		},
		{
			name:           "strips long base64 secret blob",
			in:             "blob=" + strings.Repeat("QWxhZGRpbjpvcGVu", 10),
			mustNotContain: []string{strings.Repeat("QWxhZGRpbjpvcGVu", 10)},
			wantContains:   redaction.RedactedMarker,
		},
		{
			name:           "strips inline secret key-value assignments",
			in:             `passphrase = "super-secret-value-123" and context`,
			mustNotContain: []string{"super-secret-value-123"},
			wantContains:   redaction.RedactedMarker,
		},
		{
			name:           "preserves normal metadata",
			in:             "aws_kms_key.app key_spec=SYMMETRIC_DEFAULT oid=2.16.840.1.101.3.4.1.46",
			mustNotContain: []string{redaction.RedactedMarker},
			wantContains:   "2.16.840.1.101.3.4.1.46",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := redaction.ScrubText(tc.in)
			for _, bad := range tc.mustNotContain {
				if strings.Contains(got, bad) {
					t.Errorf("ScrubText(%q) still contains %q: got %q", tc.in, bad, got)
				}
			}
			if tc.wantContains != "" && !strings.Contains(got, tc.wantContains) {
				t.Errorf("ScrubText(%q) = %q, want substring %q", tc.in, got, tc.wantContains)
			}
		})
	}
}

func TestScrubResponse(t *testing.T) {
	privPEM := syntheticECPrivateKeyPEM(t)
	longCtx := strings.Repeat("a", 400)

	resp := &scannerv1.ScanResponse{
		Assets: []*scannerv1.CryptoAsset{
			{
				LocalId:   "k1",
				Name:      "ECDSA-P256",
				AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
				Properties: &scannerv1.CryptoAsset_Material{
					Material: &scannerv1.RelatedCryptoMaterialProperties{
						Type:   "private-key",
						Id:     privPEM,
						Format: "PEM",
					},
				},
				Occurrences: []*scannerv1.Occurrence{
					{
						Location:          "terraform.tfstate",
						Line:              10,
						Symbol:            "tls_private_key.example",
						AdditionalContext: longCtx,
					},
					{
						Location:          "terraform.tfstate",
						Line:              11,
						Symbol:            "tls_private_key.example",
						AdditionalContext: privPEM,
					},
				},
				Attributes: map[string]string{
					"dirac:resource":         "tls_private_key.example",
					"dirac:hardcoded-secret": "true",
					"private_key":            privPEM,
					"password":               "s3cr3t",
				},
			},
		},
		Diagnostics: []*scannerv1.Diagnostic{
			{
				Severity: scannerv1.Severity_SEVERITY_WARNING,
				Code:     "WARN",
				Message:  "failed near " + privPEM,
				Location: "terraform.tfstate",
			},
		},
	}

	redaction.ScrubResponse(resp)

	asset := resp.Assets[0]
	if strings.Contains(asset.GetMaterial().GetId(), "PRIVATE KEY") {
		t.Fatalf("material.Id leaked private key: %q", asset.GetMaterial().GetId())
	}
	if len(asset.Occurrences[0].AdditionalContext) > redaction.MaxContextLength {
		t.Fatalf("AdditionalContext length = %d, want <= %d", len(asset.Occurrences[0].AdditionalContext), redaction.MaxContextLength)
	}
	if strings.Contains(asset.Occurrences[1].AdditionalContext, "PRIVATE KEY") {
		t.Fatalf("AdditionalContext leaked private key: %q", asset.Occurrences[1].AdditionalContext)
	}
	if _, exists := asset.Attributes["private_key"]; exists {
		t.Fatal("sensitive attribute private_key must be dropped")
	}
	if _, exists := asset.Attributes["password"]; exists {
		t.Fatal("sensitive attribute password must be dropped")
	}
	if asset.Attributes["dirac:resource"] != "tls_private_key.example" {
		t.Fatalf("safe attribute altered: %q", asset.Attributes["dirac:resource"])
	}
	if asset.Attributes["dirac:hardcoded-secret"] != "true" {
		t.Fatalf("dirac:hardcoded-secret flag dropped or altered: %q", asset.Attributes["dirac:hardcoded-secret"])
	}
	// only the flag itself passes: any other value under its name is dropped
	for _, v := range []string{privPEM, "s3cr3t"} {
		smuggled := &scannerv1.ScanResponse{Assets: []*scannerv1.CryptoAsset{{
			Attributes: map[string]string{"dirac:hardcoded-secret": v},
		}}}
		redaction.ScrubResponse(smuggled)
		if got, ok := smuggled.Assets[0].Attributes["dirac:hardcoded-secret"]; ok {
			t.Fatalf("value %q passed under the flag's name as %q", v, got)
		}
	}
	if strings.Contains(resp.Diagnostics[0].Message, "PRIVATE KEY") {
		t.Fatalf("diagnostic message leaked private key: %q", resp.Diagnostics[0].Message)
	}

	// Nil safety and certificate/protocol/empty coverage.
	redaction.ScrubResponse(nil)
	if got := redaction.ScrubText(""); got != "" {
		t.Fatalf("ScrubText(\"\") = %q, want empty", got)
	}
	utf8Ctx := strings.Repeat("é", 200) // 400 bytes, 2-byte UTF-8 runes
	if got := redaction.ScrubContext(utf8Ctx); len(got) > redaction.MaxContextLength {
		t.Fatalf("ScrubContext UTF-8 length = %d, want <= %d", len(got), redaction.MaxContextLength)
	}
	extraResp := &scannerv1.ScanResponse{
		Assets: []*scannerv1.CryptoAsset{
			nil,
			{
				LocalId:   "c1",
				Name:      "Cert",
				AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
				Properties: &scannerv1.CryptoAsset_Certificate{
					Certificate: &scannerv1.CertificateProperties{
						SubjectName: "CN=test password=bad",
						IssuerName:  "CN=ca",
					},
				},
				Occurrences: []*scannerv1.Occurrence{nil},
			},
			{
				LocalId:   "p1",
				Name:      "TLS 1.3",
				AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
				Properties: &scannerv1.CryptoAsset_Protocol{
					Protocol: &scannerv1.ProtocolProperties{
						Type:          "tls",
						TlsServerName: "token=secret.example.com",
					},
				},
			},
		},
		Diagnostics: []*scannerv1.Diagnostic{nil},
	}
	redaction.ScrubResponse(extraResp)
	if strings.Contains(extraResp.Assets[1].GetCertificate().GetSubjectName(), "bad") {
		t.Fatal("certificate subject leaked secret")
	}
	if strings.Contains(extraResp.Assets[2].GetProtocol().GetTlsServerName(), "secret.example.com") {
		t.Fatal("protocol SNI leaked secret")
	}
}

func FuzzRedactionFilter(f *testing.F) {
	f.Add("normal algorithm AES-256-GCM")
	f.Add("-----BEGIN " + "PRIVATE KEY-----\nMIIEvAIBADANBgkqhkiG\n-----END " + "PRIVATE KEY-----")
	f.Add("password=example token:sampleval")
	f.Add(strings.Repeat("A", 512))

	f.Fuzz(func(t *testing.T, input string) {
		out := redaction.ScrubContext(input)
		if len(out) > redaction.MaxContextLength {
			t.Fatalf("ScrubContext exceeded max length: %d", len(out))
		}
		if strings.Contains(out, "-----BEGIN PRIVATE KEY-----") || strings.Contains(out, "-----END PRIVATE KEY-----") {
			t.Fatalf("private key marker survived redaction: %q", out)
		}
	})
}
