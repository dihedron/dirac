package gomodules

// algorithm is one cryptographic algorithm family a module provides.
type algorithm struct {
	name      string
	primitive string
	family    string
	functions []string
}

// knownModules maps a module path (any major version suffix, /v2 and so on)
// to what it provides. Extend it here; nothing else needs to change.
var knownModules = map[string][]algorithm{
	"golang.org/x/crypto": {
		{"ChaCha20-Poly1305", "ae", "ChaCha20", []string{"encrypt", "decrypt"}},
		{"Argon2", "kdf", "Argon2", []string{"keyderive"}},
		{"bcrypt", "kdf", "bcrypt", []string{"keyderive"}},
		{"scrypt", "kdf", "scrypt", []string{"keyderive"}},
		{"HKDF", "kdf", "HKDF", []string{"keyderive"}},
		{"SSH", "other", "SSH", []string{"sign", "verify", "encrypt", "decrypt"}},
	},
	"github.com/cloudflare/circl": {
		{"ML-KEM", "kem", "ML-KEM", []string{"encapsulate", "decapsulate"}},
		{"ML-DSA", "signature", "ML-DSA", []string{"sign", "verify"}},
		{"Ed448", "signature", "EdDSA", []string{"sign", "verify"}},
		{"X448", "key-agree", "ECDH", []string{"keyderive"}},
	},
	"github.com/golang-jwt/jwt": {
		{"JWS", "signature", "JWS", []string{"sign", "verify"}},
	},
	"filippo.io/age": {
		{"X25519", "key-agree", "ECDH", []string{"keyderive"}},
		{"ChaCha20-Poly1305", "ae", "ChaCha20", []string{"encrypt", "decrypt"}},
	},
	"github.com/go-jose/go-jose": {
		{"JWS", "signature", "JWS", []string{"sign", "verify"}},
		{"JWE", "pke", "JWE", []string{"encrypt", "decrypt"}},
	},
	"github.com/ProtonMail/go-crypto": {
		{"OpenPGP", "pke", "OpenPGP", []string{"encrypt", "decrypt", "sign", "verify"}},
	},
	"github.com/lestrrat-go/jwx": {
		{"JWS", "signature", "JWS", []string{"sign", "verify"}},
		{"JWE", "pke", "JWE", []string{"encrypt", "decrypt"}},
	},
}
