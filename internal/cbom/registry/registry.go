// Package registry maps cryptographic algorithm identifiers, curve aliases, and
// families onto CycloneDX 1.7 cryptography-defs.schema.json values.
package registry

import "strings"

// AlgorithmInfo holds standardized metadata for a cryptographic algorithm.
type AlgorithmInfo struct {
	OID                      string
	Primitive                string
	Family                   string
	ClassicalSecurityLevel   int
	NISTQuantumSecurityLevel int
}

var curveAliases = map[string]string{
	"p-192":            "nist/P-192",
	"p192":             "nist/P-192",
	"secp192r1":        "nist/P-192",
	"prime192v1":       "nist/P-192",
	"nist/p-192":       "nist/P-192",
	"p-224":            "nist/P-224",
	"p224":             "nist/P-224",
	"secp224r1":        "nist/P-224",
	"nist/p-224":       "nist/P-224",
	"p-256":            "nist/P-256",
	"p256":             "nist/P-256",
	"secp256r1":        "nist/P-256",
	"prime256v1":       "nist/P-256",
	"nistp256":         "nist/P-256",
	"nist/p-256":       "nist/P-256",
	"secg/secp256r1":   "nist/P-256",
	"p-384":            "nist/P-384",
	"p384":             "nist/P-384",
	"secp384r1":        "nist/P-384",
	"nistp384":         "nist/P-384",
	"nist/p-384":       "nist/P-384",
	"secg/secp384r1":   "nist/P-384",
	"p-521":            "nist/P-521",
	"p521":             "nist/P-521",
	"secp521r1":        "nist/P-521",
	"nistp521":         "nist/P-521",
	"nist/p-521":       "nist/P-521",
	"secg/secp521r1":   "nist/P-521",
	"secp256k1":        "secg/secp256k1",
	"secg/secp256k1":   "secg/secp256k1",
	"ed25519":          "other/Ed25519",
	"other/ed25519":    "other/Ed25519",
	"ed448":            "other/Ed448",
	"other/ed448":      "other/Ed448",
	"x25519":           "other/Curve25519",
	"curve25519":       "other/Curve25519",
	"other/curve25519": "other/Curve25519",
	"x448":             "other/Curve448",
	"curve448":         "other/Curve448",
	"other/curve448":   "other/Curve448",
}

// familyAliases maps lowercase aliases to CycloneDX 1.7 algorithmFamiliesEnum values.
var familyAliases = map[string]string{
	"aes":          "AES",
	"des":          "DES",
	"3des":         "3DES",
	"tripledes":    "3DES",
	"rc4":          "RC4",
	"chacha20":     "ChaCha20",
	"poly1305":     "Poly1305",
	"salsa20":      "Salsa20",
	"blowfish":     "Blowfish",
	"twofish":      "Twofish",
	"cast5":        "CAST5",
	"camellia":     "CAMELLIA",
	"md4":          "MD4",
	"md5":          "MD5",
	"sha1":         "SHA-1",
	"sha-1":        "SHA-1",
	"sha2":         "SHA-2",
	"sha-2":        "SHA-2",
	"sha224":       "SHA-2",
	"sha-224":      "SHA-2",
	"sha256":       "SHA-2",
	"sha-256":      "SHA-2",
	"sha384":       "SHA-2",
	"sha-384":      "SHA-2",
	"sha512":       "SHA-2",
	"sha-512":      "SHA-2",
	"sha3":         "SHA-3",
	"sha-3":        "SHA-3",
	"blake2":       "BLAKE2",
	"blake2b":      "BLAKE2",
	"blake2s":      "BLAKE2",
	"blake3":       "BLAKE3",
	"ripemd":       "RIPEMD",
	"ripemd160":    "RIPEMD",
	"hmac":         "HMAC",
	"cmac":         "CMAC",
	"hkdf":         "HKDF",
	"pbkdf2":       "PBKDF2",
	"argon2":       "Argon2",
	"argon2id":     "Argon2",
	"argon2i":      "Argon2",
	"bcrypt":       "bcrypt",
	"scrypt":       "scrypt",
	"dsa":          "DSA",
	"ecdsa":        "ECDSA",
	"ecdh":         "ECDH",
	"eddsa":        "EdDSA",
	"ed25519":      "EdDSA",
	"ed448":        "EdDSA",
	"rsassa-pkcs1": "RSASSA-PKCS1",
	"rsassa-pss":   "RSASSA-PSS",
	"rsaes-oaep":   "RSAES-OAEP",
	"rsaes-pkcs1":  "RSAES-PKCS1",
	"ml-kem":       "ML-KEM",
	"mlkem":        "ML-KEM",
	"ml-dsa":       "ML-DSA",
	"mldsa":        "ML-DSA",
	"slh-dsa":      "SLH-DSA",
	"hpke":         "HPKE",
	"sm2":          "SM2",
	"sm3":          "SM3",
	"sm4":          "SM4",
}

type algoKey struct {
	family string
	param  string
	mode   string
}

var algorithmTable = map[algoKey]AlgorithmInfo{
	// AES
	{family: "aes", param: "128", mode: "gcm"}: {OID: "2.16.840.1.101.3.4.1.6", Primitive: "ae", Family: "AES", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "aes", param: "192", mode: "gcm"}: {OID: "2.16.840.1.101.3.4.1.26", Primitive: "ae", Family: "AES", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "aes", param: "256", mode: "gcm"}: {OID: "2.16.840.1.101.3.4.1.46", Primitive: "ae", Family: "AES", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
	{family: "aes", param: "128", mode: "cbc"}: {OID: "2.16.840.1.101.3.4.1.2", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "aes", param: "192", mode: "cbc"}: {OID: "2.16.840.1.101.3.4.1.22", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "aes", param: "256", mode: "cbc"}: {OID: "2.16.840.1.101.3.4.1.42", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
	{family: "aes", param: "128", mode: "ctr"}: {OID: "2.16.840.1.101.3.4.1.1", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "aes", param: "256", mode: "ctr"}: {OID: "2.16.840.1.101.3.4.1.41", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
	{family: "aes", param: "128"}:              {OID: "2.16.840.1.101.3.4.1.1", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "aes", param: "192"}:              {OID: "2.16.840.1.101.3.4.1.21", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "aes", param: "256"}:              {OID: "2.16.840.1.101.3.4.1.41", Primitive: "block-cipher", Family: "AES", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},

	// Weak/legacy symmetric
	{family: "des"}:  {OID: "1.3.14.3.2.7", Primitive: "block-cipher", Family: "DES", ClassicalSecurityLevel: 56, NISTQuantumSecurityLevel: 0},
	{family: "3des"}: {OID: "1.2.840.113549.3.7", Primitive: "block-cipher", Family: "3DES", ClassicalSecurityLevel: 112, NISTQuantumSecurityLevel: 0},
	{family: "rc4"}:  {OID: "1.2.840.113549.3.4", Primitive: "stream-cipher", Family: "RC4", ClassicalSecurityLevel: 0, NISTQuantumSecurityLevel: 0},

	// ChaCha20
	{family: "chacha20", param: "256"}: {OID: "1.2.840.113549.1.9.16.3.18", Primitive: "ae", Family: "ChaCha20", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
	{family: "chacha20"}:               {OID: "1.2.840.113549.1.9.16.3.18", Primitive: "ae", Family: "ChaCha20", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},

	// Hashes
	{family: "md5"}:                 {OID: "1.2.840.113549.2.5", Primitive: "hash", Family: "MD5", ClassicalSecurityLevel: 0, NISTQuantumSecurityLevel: 0},
	{family: "sha-1"}:               {OID: "1.3.14.3.2.26", Primitive: "hash", Family: "SHA-1", ClassicalSecurityLevel: 0, NISTQuantumSecurityLevel: 0},
	{family: "sha-2", param: "224"}: {OID: "2.16.840.1.101.3.4.2.4", Primitive: "hash", Family: "SHA-2", ClassicalSecurityLevel: 112, NISTQuantumSecurityLevel: 1},
	{family: "sha-2", param: "256"}: {OID: "2.16.840.1.101.3.4.2.1", Primitive: "hash", Family: "SHA-2", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "sha-2", param: "384"}: {OID: "2.16.840.1.101.3.4.2.2", Primitive: "hash", Family: "SHA-2", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "sha-2", param: "512"}: {OID: "2.16.840.1.101.3.4.2.3", Primitive: "hash", Family: "SHA-2", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
	{family: "sha-3", param: "256"}: {OID: "2.16.840.1.101.3.4.2.8", Primitive: "hash", Family: "SHA-3", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "sha-3", param: "384"}: {OID: "2.16.840.1.101.3.4.2.9", Primitive: "hash", Family: "SHA-3", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "sha-3", param: "512"}: {OID: "2.16.840.1.101.3.4.2.10", Primitive: "hash", Family: "SHA-3", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},

	// Classical asymmetric
	{family: "rsa", param: "1024"}: {OID: "1.2.840.113549.1.1.1", Primitive: "pke", ClassicalSecurityLevel: 80, NISTQuantumSecurityLevel: 0},
	{family: "rsa", param: "2048"}: {OID: "1.2.840.113549.1.1.1", Primitive: "pke", ClassicalSecurityLevel: 112, NISTQuantumSecurityLevel: 0},
	{family: "rsa", param: "3072"}: {OID: "1.2.840.113549.1.1.1", Primitive: "pke", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 0},
	{family: "rsa", param: "4096"}: {OID: "1.2.840.113549.1.1.1", Primitive: "pke", ClassicalSecurityLevel: 140, NISTQuantumSecurityLevel: 0},
	{family: "ecdsa"}:              {OID: "1.2.840.10045.2.1", Primitive: "signature", Family: "ECDSA", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 0},
	{family: "ecdh"}:               {OID: "1.2.840.10045.2.1", Primitive: "key-agree", Family: "ECDH", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 0},
	{family: "eddsa"}:              {OID: "1.3.101.112", Primitive: "signature", Family: "EdDSA", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 0},

	// Post-quantum (NIST FIPS 203 / 204 / 205)
	{family: "ml-kem", param: "512"}:  {OID: "2.16.840.1.101.3.4.4.1", Primitive: "kem", Family: "ML-KEM", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 1},
	{family: "ml-kem", param: "768"}:  {OID: "2.16.840.1.101.3.4.4.2", Primitive: "kem", Family: "ML-KEM", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "ml-kem", param: "1024"}: {OID: "2.16.840.1.101.3.4.4.3", Primitive: "kem", Family: "ML-KEM", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
	{family: "ml-dsa", param: "44"}:   {OID: "2.16.840.1.101.3.4.3.17", Primitive: "signature", Family: "ML-DSA", ClassicalSecurityLevel: 128, NISTQuantumSecurityLevel: 2},
	{family: "ml-dsa", param: "65"}:   {OID: "2.16.840.1.101.3.4.3.18", Primitive: "signature", Family: "ML-DSA", ClassicalSecurityLevel: 192, NISTQuantumSecurityLevel: 3},
	{family: "ml-dsa", param: "87"}:   {OID: "2.16.840.1.101.3.4.3.19", Primitive: "signature", Family: "ML-DSA", ClassicalSecurityLevel: 256, NISTQuantumSecurityLevel: 5},
}

// NormalizeCurve maps common curve names to CycloneDX 1.7 ellipticCurvesEnum values.
// Returns "" if unrecognized so callers avoid emitting schema-invalid values.
func NormalizeCurve(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		return ""
	}
	return curveAliases[k]
}

// NormalizeFamily maps algorithm family aliases to CycloneDX 1.7 algorithmFamiliesEnum values.
// Returns "" if the family has no direct entry in the 1.7 enum (for instance generic "RSA").
func NormalizeFamily(raw string) string {
	k := strings.ToLower(strings.TrimSpace(raw))
	if k == "" {
		return ""
	}
	return familyAliases[k]
}

// LookupAlgorithm resolves OID and security levels for a normalized algorithm tuple.
func LookupAlgorithm(family, param, mode string) (AlgorithmInfo, bool) {
	f := strings.ToLower(strings.TrimSpace(family))
	if norm := NormalizeFamily(f); norm != "" {
		f = strings.ToLower(norm)
	}
	p := strings.ToLower(strings.TrimSpace(param))
	m := strings.ToLower(strings.TrimSpace(mode))

	if info, ok := algorithmTable[algoKey{family: f, param: p, mode: m}]; ok {
		return info, true
	}
	if m != "" {
		if info, ok := algorithmTable[algoKey{family: f, param: p}]; ok {
			return info, true
		}
	}
	if p != "" {
		if info, ok := algorithmTable[algoKey{family: f}]; ok {
			return info, true
		}
	}
	return AlgorithmInfo{}, false
}
