package terraformcommon_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/terraformcommon"
	"golang.org/x/crypto/ssh"
)

func generateSyntheticCertAndKey(t *testing.T) (certPEM, privPEM, sshPub string) {
	t.Helper()
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey EC: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "web.example.test", Organization: []string{"Dirac Test"}},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &ecKey.PublicKey, ecKey)
	if err != nil {
		t.Fatalf("CreateCertificate: %v", err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	privDER, err := x509.MarshalECPrivateKey(ecKey)
	if err != nil {
		t.Fatalf("MarshalECPrivateKey: %v", err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("GenerateKey RSA: %v", err)
	}
	pub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatalf("ssh.NewPublicKey: %v", err)
	}
	sshPub = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	return certPEM, privPEM, sshPub
}

func TestIsSensitiveAttr(t *testing.T) {
	for _, k := range []string{"private_key_pem", "private_key_openssh", "db_password", "passphrase", "secret_key", "api_token", "pkcs12_data", "key_material"} {
		if !terraformcommon.IsSensitiveAttr(k) {
			t.Errorf("IsSensitiveAttr(%q) = false, want true", k)
		}
	}
	for _, k := range []string{"algorithm", "rsa_bits", "cert_pem", "public_key_openssh", "key_spec"} {
		if terraformcommon.IsSensitiveAttr(k) {
			t.Errorf("IsSensitiveAttr(%q) = true, want false", k)
		}
	}
}

func TestMapResourceAllProviders(t *testing.T) {
	certPEM, privPEM, sshPub := generateSyntheticCertAndKey(t)
	privLines := strings.Split(strings.TrimSpace(privPEM), "\n")
	privBodySnippet := privLines[1]

	tests := []struct {
		name      string
		in        terraformcommon.ResourceInput
		wantNames []string
	}{
		{
			name: "tls_private_key RSA 4096 with private_key_pem excluded",
			in: terraformcommon.ResourceInput{
				Type:     "tls_private_key",
				Address:  "tls_private_key.app",
				Location: "tls.tf",
				Line:     1,
				Attributes: map[string]any{
					"algorithm":       "RSA",
					"rsa_bits":        4096,
					"private_key_pem": privPEM,
				},
			},
			wantNames: []string{"RSA-4096", "tls_private_key.app"},
		},
		{
			name: "tls_private_key ECDSA P384",
			in: terraformcommon.ResourceInput{
				Type:     "tls_private_key",
				Address:  "tls_private_key.ec",
				Location: "tls.tf",
				Line:     10,
				Attributes: map[string]any{
					"algorithm":   "ECDSA",
					"ecdsa_curve": "P384",
				},
			},
			wantNames: []string{"ECDSA-P-384"},
		},
		{
			name: "tls_private_key ED25519",
			in: terraformcommon.ResourceInput{
				Type:     "tls_private_key",
				Address:  "tls_private_key.ed",
				Location: "tls.tf",
				Line:     20,
				Attributes: map[string]any{
					"algorithm": "ED25519",
				},
			},
			wantNames: []string{"Ed25519"},
		},
		{
			name: "tls_self_signed_cert with cert_pem",
			in: terraformcommon.ResourceInput{
				Type:     "tls_self_signed_cert",
				Address:  "tls_self_signed_cert.web",
				Location: "terraform.tfstate",
				Line:     1,
				Attributes: map[string]any{
					"cert_pem": certPEM,
				},
			},
			wantNames: []string{"CN=web.example.test"},
		},
		{
			name: "aws_kms_key symmetric and ML_DSA",
			in: terraformcommon.ResourceInput{
				Type:     "aws_kms_key",
				Address:  "aws_kms_key.main",
				Location: "kms.tf",
				Line:     5,
				Attributes: map[string]any{
					"customer_master_key_spec": "SYMMETRIC_DEFAULT",
					"key_usage":                "ENCRYPT_DECRYPT",
					"arn":                      "arn:aws:kms:us-east-1:123456789012:key/abc",
				},
			},
			wantNames: []string{"AES-256-GCM"},
		},
		{
			name: "aws_acm_certificate",
			in: terraformcommon.ResourceInput{
				Type:     "aws_acm_certificate",
				Address:  "aws_acm_certificate.site",
				Location: "acm.tf",
				Line:     3,
				Attributes: map[string]any{
					"key_algorithm": "EC_secp384r1",
					"domain_name":   "site.example.test",
				},
			},
			wantNames: []string{"ECDSA-P-384", "CN=site.example.test"},
		},
		{
			name: "aws_lb_listener TLS 1.3 policy",
			in: terraformcommon.ResourceInput{
				Type:     "aws_lb_listener",
				Address:  "aws_lb_listener.https",
				Location: "lb.tf",
				Line:     8,
				Attributes: map[string]any{
					"ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
					"protocol":   "HTTPS",
				},
			},
			wantNames: []string{"TLS 1.3"},
		},
		{
			name: "aws_s3_bucket_server_side_encryption_configuration",
			in: terraformcommon.ResourceInput{
				Type:     "aws_s3_bucket_server_side_encryption_configuration",
				Address:  "aws_s3_bucket_server_side_encryption_configuration.data",
				Location: "s3.tf",
				Line:     4,
				Attributes: map[string]any{
					"sse_algorithm": "AES256",
				},
			},
			wantNames: []string{"AES-256"},
		},
		{
			name: "aws_key_pair SSH public key",
			in: terraformcommon.ResourceInput{
				Type:     "aws_key_pair",
				Address:  "aws_key_pair.deploy",
				Location: "ssh.tf",
				Line:     2,
				Attributes: map[string]any{
					"public_key": sshPub,
				},
			},
			wantNames: []string{"RSA-2048"},
		},
		{
			name: "azurerm_key_vault_key EC-HSM",
			in: terraformcommon.ResourceInput{
				Type:     "azurerm_key_vault_key",
				Address:  "azurerm_key_vault_key.kv",
				Location: "azure.tf",
				Line:     1,
				Attributes: map[string]any{
					"key_type": "EC-HSM",
					"curve":    "P-256",
				},
			},
			wantNames: []string{"ECDSA-P-256"},
		},
		{
			name: "azurerm_storage_account min_tls_version",
			in: terraformcommon.ResourceInput{
				Type:     "azurerm_storage_account",
				Address:  "azurerm_storage_account.sa",
				Location: "azure.tf",
				Line:     15,
				Attributes: map[string]any{
					"min_tls_version": "TLS1_2",
				},
			},
			wantNames: []string{"TLS 1.2"},
		},
		{
			name: "google_kms_crypto_key RSA PSS",
			in: terraformcommon.ResourceInput{
				Type:     "google_kms_crypto_key",
				Address:  "google_kms_crypto_key.signer",
				Location: "gcp.tf",
				Line:     4,
				Attributes: map[string]any{
					"algorithm": "RSA_SIGN_PSS_4096_SHA512",
				},
			},
			wantNames: []string{"RSA-4096"},
		},
		{
			name: "google_compute_ssl_policy",
			in: terraformcommon.ResourceInput{
				Type:     "google_compute_ssl_policy",
				Address:  "google_compute_ssl_policy.modern",
				Location: "gcp.tf",
				Line:     18,
				Attributes: map[string]any{
					"min_tls_version": "TLS_1_2",
					"profile":         "MODERN",
				},
			},
			wantNames: []string{"TLS 1.2"},
		},
		{
			name: "vault_transit_secret_backend_key chacha20",
			in: terraformcommon.ResourceInput{
				Type:     "vault_transit_secret_backend_key",
				Address:  "vault_transit_secret_backend_key.enc",
				Location: "vault.tf",
				Line:     2,
				Attributes: map[string]any{
					"type": "chacha20-poly1305",
				},
			},
			wantNames: []string{"ChaCha20-Poly1305"},
		},
		{
			name: "vault_pki_secret_backend_role",
			in: terraformcommon.ResourceInput{
				Type:     "vault_pki_secret_backend_role",
				Address:  "vault_pki_secret_backend_role.web",
				Location: "vault.tf",
				Line:     12,
				Attributes: map[string]any{
					"key_type": "ec",
					"key_bits": 384,
				},
			},
			wantNames: []string{"ECDSA-P-384"},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			assets, _ := terraformcommon.MapResource(tc.in)
			if len(assets) == 0 {
				t.Fatalf("MapResource(%s) returned 0 assets", tc.in.Type)
			}
			for _, want := range tc.wantNames {
				found := false
				for _, a := range assets {
					if strings.Contains(a.Name, want) {
						found = true
					}
					// Strict zero-leak check for private key material.
					if strings.Contains(a.Name, privBodySnippet) || strings.Contains(a.GetMaterial().GetId(), privBodySnippet) {
						t.Fatalf("private key bytes leaked into asset: %+v", a)
					}
				}
				if !found {
					t.Errorf("assets for %s did not contain name %q: got %+v", tc.in.Type, want, assetNames(assets))
				}
			}
		})
	}
}

func TestDetectInlinePEMPrivateKeyNeverLeaks(t *testing.T) {
	_, privPEM, _ := generateSyntheticCertAndKey(t)
	lines := strings.Split(strings.TrimSpace(privPEM), "\n")
	bodySnippet := lines[1]

	assets, _ := terraformcommon.DetectInlinePEM(privPEM, "inline.tf", 12, "local.key")
	if len(assets) != 1 {
		t.Fatalf("len(assets) = %d, want 1", len(assets))
	}
	if assets[0].AssetType != scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL {
		t.Fatalf("assetType = %v, want RELATED_CRYPTO_MATERIAL", assets[0].AssetType)
	}
	if assets[0].Attributes["dirac:hardcoded-secret"] != "true" {
		t.Fatalf("missing dirac:hardcoded-secret=true attribute")
	}
	if strings.Contains(assets[0].String(), bodySnippet) {
		t.Fatalf("private key body leaked into asset: %s", assets[0].String())
	}
}

func TestMapResourceExtendedVariants(t *testing.T) {
	certPEM, _, sshPub := generateSyntheticCertAndKey(t)

	cases := []terraformcommon.ResourceInput{
		{Type: "tls_private_key", Address: "tls_private_key.pub", Location: "a.tf", Attributes: map[string]any{"algorithm": "RSA", "public_key_openssh": sshPub}},
		{Type: "tls_cert_request", Address: "tls_cert_request.csr", Location: "a.tf", Attributes: map[string]any{"subject": []any{map[string]any{"common_name": "csr.test"}}}},
		{Type: "tls_self_signed_cert", Address: "tls_self_signed_cert.nocert", Location: "a.tf", Attributes: map[string]any{}},
		{Type: "aws_kms_key", Address: "aws_kms_key.r", Location: "a.tf", Attributes: map[string]any{"key_spec": "RSA_3072", "key_usage": "SIGN_VERIFY"}},
		{Type: "aws_kms_key", Address: "aws_kms_key.e", Location: "a.tf", Attributes: map[string]any{"key_spec": "ECC_NIST_P521"}},
		{Type: "aws_kms_key", Address: "aws_kms_key.k", Location: "a.tf", Attributes: map[string]any{"key_spec": "ECC_SECG_P256K1"}},
		{Type: "aws_kms_key", Address: "aws_kms_key.h", Location: "a.tf", Attributes: map[string]any{"key_spec": "HMAC_256", "key_usage": "GENERATE_VERIFY_MAC"}},
		{Type: "aws_kms_key", Address: "aws_kms_key.p", Location: "a.tf", Attributes: map[string]any{"key_spec": "ML_DSA_65"}},
		{Type: "aws_acm_certificate", Address: "aws_acm_certificate.r", Location: "a.tf", Attributes: map[string]any{"key_algorithm": "RSA_2048"}},
		{Type: "aws_acm_certificate", Address: "aws_acm_certificate.e256", Location: "a.tf", Attributes: map[string]any{"key_algorithm": "EC_prime256v1"}},
		{Type: "aws_acm_certificate", Address: "aws_acm_certificate.e521", Location: "a.tf", Attributes: map[string]any{"key_algorithm": "EC_secp521r1"}},
		{Type: "aws_acm_certificate", Address: "aws_acm_certificate.pem", Location: "a.tf", Attributes: map[string]any{"certificate_body": certPEM}},
		{Type: "aws_cloudfront_distribution", Address: "aws_cloudfront_distribution.c", Location: "a.tf", Attributes: map[string]any{"viewer_certificate": map[string]any{"minimum_protocol_version": "TLSv1.2_2021"}}},
		{Type: "aws_rds_cluster", Address: "aws_rds_cluster.db", Location: "a.tf", Attributes: map[string]any{"storage_encrypted": true, "kms_key_id": "arn:kms"}},
		{Type: "azurerm_key_vault_key", Address: "azurerm_key_vault_key.r", Location: "a.tf", Attributes: map[string]any{"key_type": "RSA", "key_size": 3072}},
		{Type: "azurerm_key_vault_certificate", Address: "azurerm_key_vault_certificate.c", Location: "a.tf", Attributes: map[string]any{"certificate_policy": map[string]any{"x509_certificate_properties": map[string]any{"subject": "CN=az.test"}}}},
		{Type: "google_kms_crypto_key", Address: "google_kms_crypto_key.s", Location: "a.tf", Attributes: map[string]any{"version_template": map[string]any{"algorithm": "GOOGLE_SYMMETRIC_ENCRYPTION"}}},
		{Type: "google_kms_crypto_key", Address: "google_kms_crypto_key.p1", Location: "a.tf", Attributes: map[string]any{"algorithm": "RSA_SIGN_PKCS1_2048_SHA256"}},
		{Type: "google_kms_crypto_key", Address: "google_kms_crypto_key.oaep", Location: "a.tf", Attributes: map[string]any{"algorithm": "RSA_DECRYPT_OAEP_3072_SHA256"}},
		{Type: "google_kms_crypto_key", Address: "google_kms_crypto_key.ec256", Location: "a.tf", Attributes: map[string]any{"algorithm": "EC_SIGN_P256_SHA256"}},
		{Type: "google_kms_crypto_key", Address: "google_kms_crypto_key.ec384", Location: "a.tf", Attributes: map[string]any{"algorithm": "EC_SIGN_P384_SHA384"}},
		{Type: "google_kms_crypto_key", Address: "google_kms_crypto_key.hmac", Location: "a.tf", Attributes: map[string]any{"algorithm": "HMAC_SHA256"}},
		{Type: "google_certificate_manager_certificate", Address: "google_certificate_manager_certificate.c", Location: "a.tf", Attributes: map[string]any{"self_managed": map[string]any{"pem_certificate": certPEM}}},
		{Type: "google_certificate_manager_certificate", Address: "google_certificate_manager_certificate.m", Location: "a.tf", Attributes: map[string]any{}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.a1", Location: "a.tf", Attributes: map[string]any{"type": "aes128-gcm96"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.a2", Location: "a.tf", Attributes: map[string]any{"type": "aes256-gcm96"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.ed", Location: "a.tf", Attributes: map[string]any{"type": "ed25519"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.p256", Location: "a.tf", Attributes: map[string]any{"type": "ecdsa-p256"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.p384", Location: "a.tf", Attributes: map[string]any{"type": "ecdsa-p384"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.p521", Location: "a.tf", Attributes: map[string]any{"type": "ecdsa-p521"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.r", Location: "a.tf", Attributes: map[string]any{"type": "rsa-4096"}},
		{Type: "vault_transit_secret_backend_key", Address: "vault_transit_secret_backend_key.hm", Location: "a.tf", Attributes: map[string]any{"type": "hmac"}},
		{Type: "vault_pki_secret_backend_root_cert", Address: "vault_pki_secret_backend_root_cert.r", Location: "a.tf", Attributes: map[string]any{"key_type": "rsa", "key_bits": 4096}, ExtraAttrs: map[string]string{"dirac:tf.action": "create"}, UnresolvedAttrs: map[string]string{"ttl": "var.ttl"}},
		{Type: "vault_pki_secret_backend_role", Address: "vault_pki_secret_backend_role.ed", Location: "a.tf", Attributes: map[string]any{"key_type": "ed25519"}},
	}

	for _, in := range cases {
		assets, _ := terraformcommon.MapResource(in)
		if len(assets) == 0 {
			t.Errorf("MapResource(%s/%s) returned 0 assets", in.Type, in.Address)
		}
	}

	// Inline PEM cert detection.
	certAssets, _ := terraformcommon.DetectInlinePEM(certPEM, "cert.tf", 1, "local.cert")
	if len(certAssets) == 0 {
		t.Fatal("DetectInlinePEM(certPEM) returned 0 assets")
	}

	// CheckJSONDepth guard tests.
	if err := terraformcommon.CheckJSONDepth([]byte(`{"a":"\"escaped\"","b":[1,2]}`), 4); err != nil {
		t.Fatalf("CheckJSONDepth valid JSON failed: %v", err)
	}
	if err := terraformcommon.CheckJSONDepth([]byte(`{"a":{"b":{"c":1}}}`), 2); err == nil {
		t.Fatal("CheckJSONDepth expected error when depth exceeds limit")
	}
}

func assetNames(assets []*scannerv1.CryptoAsset) []string {
	out := make([]string, 0, len(assets))
	for _, a := range assets {
		out = append(out, a.Name)
	}
	return out
}
