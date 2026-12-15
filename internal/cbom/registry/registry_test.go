package registry_test

import (
	"testing"

	"github.com/dihedron/diraq/internal/cbom/registry"
)

func TestNormalizeCurve(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"P-256", "nist/P-256"},
		{"p256", "nist/P-256"},
		{"secp256r1", "nist/P-256"},
		{"prime256v1", "nist/P-256"},
		{"nist/P-256", "nist/P-256"},
		{"P-384", "nist/P-384"},
		{"secp384r1", "nist/P-384"},
		{"P-521", "nist/P-521"},
		{"P-224", "nist/P-224"},
		{"secp256k1", "secg/secp256k1"},
		{"ed25519", "other/Ed25519"},
		{"Ed448", "other/Ed448"},
		{"x25519", "other/Curve25519"},
		{"curve25519", "other/Curve25519"},
		{"x448", "other/Curve448"},
		{"unknown-curve", ""},
		{"", ""},
	}
	for _, tc := range tests {
		if got := registry.NormalizeCurve(tc.in); got != tc.want {
			t.Errorf("NormalizeCurve(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestNormalizeFamily(t *testing.T) {
	tests := []struct {
		in   string
		want string
	}{
		{"aes", "AES"},
		{"SHA-2", "SHA-2"},
		{"sha256", "SHA-2"},
		{"sha3", "SHA-3"},
		{"SHA-1", "SHA-1"},
		{"md5", "MD5"},
		{"ecdsa", "ECDSA"},
		{"ecdh", "ECDH"},
		{"ed25519", "EdDSA"},
		{"ml-kem", "ML-KEM"},
		{"ML-DSA", "ML-DSA"},
		{"rsassa-pss", "RSASSA-PSS"},
		{"chacha20", "ChaCha20"},
		{"3des", "3DES"},
		{"RSA", ""}, // generic RSA is not in CycloneDX 1.7 algorithmFamiliesEnum
		{"unknown-algo", ""},
	}
	for _, tc := range tests {
		if got := registry.NormalizeFamily(tc.in); got != tc.want {
			t.Errorf("NormalizeFamily(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestLookupAlgorithm(t *testing.T) {
	tests := []struct {
		name          string
		family        string
		param         string
		mode          string
		wantOID       string
		wantClassical int
		wantQuantum   int
		wantFound     bool
	}{
		{
			name:          "AES-256-GCM",
			family:        "AES",
			param:         "256",
			mode:          "gcm",
			wantOID:       "2.16.840.1.101.3.4.1.46",
			wantClassical: 256,
			wantQuantum:   5,
			wantFound:     true,
		},
		{
			name:          "SHA-256",
			family:        "SHA-2",
			param:         "256",
			wantOID:       "2.16.840.1.101.3.4.2.1",
			wantClassical: 128,
			wantQuantum:   1,
			wantFound:     true,
		},
		{
			name:          "ML-KEM-768",
			family:        "ML-KEM",
			param:         "768",
			wantOID:       "2.16.840.1.101.3.4.4.2",
			wantClassical: 192,
			wantQuantum:   3,
			wantFound:     true,
		},
		{
			name:          "RSA-2048",
			family:        "RSA",
			param:         "2048",
			wantOID:       "1.2.840.113549.1.1.1",
			wantClassical: 112,
			wantQuantum:   0,
			wantFound:     true,
		},
		{
			name:          "MD5 weak",
			family:        "MD5",
			wantOID:       "1.2.840.113549.2.5",
			wantClassical: 0,
			wantQuantum:   0,
			wantFound:     true,
		},
		{
			name:      "unknown",
			family:    "CUSTOM-X",
			param:     "999",
			wantFound: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			info, ok := registry.LookupAlgorithm(tc.family, tc.param, tc.mode)
			if ok != tc.wantFound {
				t.Fatalf("LookupAlgorithm(%q,%q,%q) found=%v, want %v", tc.family, tc.param, tc.mode, ok, tc.wantFound)
			}
			if !ok {
				return
			}
			if info.OID != tc.wantOID {
				t.Errorf("OID = %q, want %q", info.OID, tc.wantOID)
			}
			if info.ClassicalSecurityLevel != tc.wantClassical {
				t.Errorf("ClassicalSecurityLevel = %d, want %d", info.ClassicalSecurityLevel, tc.wantClassical)
			}
			if info.NISTQuantumSecurityLevel != tc.wantQuantum {
				t.Errorf("NISTQuantumSecurityLevel = %d, want %d", info.NISTQuantumSecurityLevel, tc.wantQuantum)
			}
		})
	}
}
