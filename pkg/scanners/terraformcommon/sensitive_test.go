package terraformcommon

import (
	"testing"

	"github.com/dihedron/diraq/internal/redaction"
)

func TestOneListOfSecretNames(t *testing.T) {
	for _, name := range []string{"pfx", "client_PFX", "vault_ciphertext", "private_key_pem", "password"} {
		if !IsSensitiveAttr(name) || !redaction.IsSensitiveKey(name) {
			t.Errorf("%q: scanner %v, redaction %v; both must say secret", name, IsSensitiveAttr(name), redaction.IsSensitiveKey(name))
		}
	}
}
