package ansible

import "testing"

func TestPythonRSAKeySize(t *testing.T) {
	for src, want := range map[string]string{
		"k = rsa.generate_private_key(\n    public_exponent=65537,\n    key_size=4096,\n)\n": "RSA-4096",
		"k = RSA.generate(3072)\n":                                                       "RSA-3072",
		"k = rsa.generate_private_key(65537, key_size=bits)\n":                           "RSA",
		"k = rsa.generate_private_key(public_exponent=e(), key_size=n)\nkey_size=1024\n": "RSA",
	} {
		var got []string
		for _, a := range scanPythonModule("library/k.py", []byte(src)).GetAssets() {
			got = append(got, a.GetName())
		}
		if len(got) != 1 || got[0] != want {
			t.Errorf("%q: %q, want %q", src, got, want)
		}
	}
}
