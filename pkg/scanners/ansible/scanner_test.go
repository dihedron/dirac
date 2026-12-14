package ansible_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"slices"
	"strings"
	"testing"

	"github.com/dihedron/dirac/internal/cbom"
	"github.com/dihedron/dirac/internal/cbom/cbomtest"
	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/ansible"
	"golang.org/x/crypto/ssh"
)

func syntheticSSHPub(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))
}

func TestDescribeHealthAndMatch(t *testing.T) {
	sc := ansible.New("0.1.0")
	ctx := context.Background()

	desc, err := sc.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil || desc.GetId() != "ansible" || !desc.GetRequiresContentMatch() {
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
		{"playbook", "site.yml", "---\n- name: Configure TLS\n  hosts: web\n  tasks:\n    - name: key\n      community.crypto.openssl_privatekey:\n", true},
		{"role tasks", "roles/tls/tasks/main.yml", "---\n- name: Generate key\n  community.crypto.openssl_privatekey:\n    path: /etc/ssl/a.key\n", true},
		{"group_vars", "group_vars/prod.yml", "db_pass: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n", true},
		{"vault file", "secrets/vault.yml", "$ANSIBLE_VAULT;1.2;AES256;prod\n31323334\n", true},
		{"ansible.cfg", "ansible.cfg", "[defaults]\ninventory = hosts\n", true},
		{"python ansible module", "library/my_crypto.py", "from ansible.module_utils.basic import AnsibleModule\nDOCUMENTATION = r'''\nmodule: my_crypto\n'''\n", true},
		{"k8s manifest rejected", "deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n", false},
		{"github actions rejected", ".github/workflows/ci.yml", "name: CI\non: [push]\njobs:\n  build:\n    runs-on: ubuntu-latest\n", false},
		{"plain python rejected", "scripts/util.py", "import os\nprint('hello')\n", false},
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

func TestScanPlaybookVaultConfigAndPythonModule(t *testing.T) {
	sc := ansible.New("0.1.0")
	sshPub := syntheticSSHPub(t)
	fakePass := "DO_NOT_LEAK_THIS_PASSPHRASE"
	fakeCipher := "deadbeef0123456789deadbeef0123456789"

	playbook := `---
- name: Provision crypto
  hosts: all
  vars:
    enc_secret: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      ` + fakeCipher + `
  tasks:
    - name: Create private key
      community.crypto.openssl_privatekey:
        path: /etc/ssl/app.key
        type: ECC
        curve: secp384r1
        cipher: auto
        passphrase: "` + fakePass + `"

    - name: Create CSR
      community.crypto.openssl_csr:
        path: /etc/ssl/app.csr
        common_name: app.example.test
        digest: sha256

    - name: Issue self-signed cert
      community.crypto.x509_certificate:
        path: /etc/ssl/app.crt
        provider: selfsigned
        selfsigned_digest: sha384

    - name: Export PKCS12
      community.crypto.openssl_pkcs12:
        path: /etc/ssl/app.p12
        passphrase: "` + fakePass + `"

    - name: Create OpenSSH keypair
      community.crypto.openssh_keypair:
        path: /home/ops/.ssh/id_ed25519
        type: ed25519

    - name: Encrypt disk with LUKS
      community.crypto.luks_device:
        device: /dev/sdb
        cipher: aes-xts-plain64
        keysize: 512
        hash: sha512

    - name: Configure deploy user
      ansible.builtin.user:
        name: deploy
        password: "{{ raw_pw | password_hash('sha512') }}"
        generate_ssh_key: true
        ssh_key_type: rsa
        ssh_key_bits: 4096

    - name: Install authorized key
      ansible.posix.authorized_key:
        user: deploy
        key: "` + sshPub + `"

    - name: Fetch API insecurely
      ansible.builtin.uri:
        url: https://internal.example.test/health
        validate_certs: false

    - name: AWS KMS key
      amazon.aws.kms_key:
        key_spec: SYMMETRIC_DEFAULT

    - name: Azure Key Vault key
      azure.azcollection.azure_rm_keyvaultkey:
        key_type: RSA-HSM
        key_size: 3072

    - name: GCP KMS key
      google.cloud.gcp_kms_crypto_key:
        version_template:
          algorithm: EC_SIGN_P256_SHA256
`

	pbResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "playbooks/crypto.yml",
		Content:      []byte(playbook),
	})
	if err != nil {
		t.Fatalf("Scan(playbook) error = %v", err)
	}
	if strings.Contains(pbResp.String(), fakePass) || strings.Contains(pbResp.String(), fakeCipher) {
		t.Fatal("passphrase or vault ciphertext leaked into ScanResponse")
	}

	wantSubstrings := []string{
		"ECDSA-P-384",
		"SHA-256",
		"SHA-384",
		"Ed25519",
		"AES-256-CTR",
		"PBKDF2-HMAC-SHA256",
		"SHA-512",
		"RSA-4096",
		"AES-256-GCM",
		"RSA-3072",
		"ECDSA-P-256",
		"TLS",
	}
	for _, want := range wantSubstrings {
		found := false
		for _, a := range pbResp.Assets {
			if strings.Contains(a.Name, want) {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("playbook assets missing %q", want)
		}
	}

	// Standalone Ansible Vault file.
	vaultResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "group_vars/vault.yml",
		Content:      []byte("$ANSIBLE_VAULT;1.2;AES256;prod\n" + fakeCipher + "\n"),
	})
	if err != nil || len(vaultResp.Assets) < 3 {
		t.Fatalf("Scan(vault) = (%d assets, %v)", len(vaultResp.Assets), err)
	}
	if strings.Contains(vaultResp.String(), fakeCipher) {
		t.Fatal("vault ciphertext leaked into vault response")
	}

	// ansible.cfg
	cfgText := `
[defaults]
vault_encrypt_identity = prod

[ssh_connection]
ssh_args = -o Ciphers=chacha20-poly1305@openssh.com,aes256-gcm@openssh.com -o MACs=hmac-sha2-256
`
	cfgResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "ansible.cfg",
		Content:      []byte(cfgText),
	})
	if err != nil || len(cfgResp.Assets) == 0 {
		t.Fatalf("Scan(ansible.cfg) = (%d assets, %v)", len(cfgResp.Assets), err)
	}

	// Custom Python Ansible module.
	pyModule := `#!/usr/bin/python
DOCUMENTATION = r'''
module: custom_encrypt
options:
  cipher:
    default: aes-256-gcm
'''

import hashlib
import hmac
import ssl
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from ansible.module_utils.basic import AnsibleModule

def run_module():
    h = hashlib.sha256(b"data").digest()
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    key = rsa.generate_private_key(public_exponent=65537, key_size=4096)
    aead = AESGCM(b"0" * 32)
`
	pyResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "library/custom_encrypt.py",
		Content:      []byte(pyModule),
	})
	if err != nil || len(pyResp.Assets) < 4 {
		t.Fatalf("Scan(python module) = (%d assets, %v)", len(pyResp.Assets), err)
	}

	// Validate combined CBOM against official CycloneDX 1.7 JSON Schema.
	b := cbom.NewBuilder(cbom.Options{TargetName: "ansible-test", DiracVersion: "0.1.0", Deterministic: true})
	for _, r := range []*scannerv1.ScanResponse{pbResp, vaultResp, cfgResp, pyResp} {
		b.AddResult(cbom.ScannerResult{ScannerID: "ansible", ScannerName: "dirac-scanner-ansible", ScannerVersion: "0.1.0", Response: r})
	}
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("CBOM schema invalid: %v\n%s", err, string(raw))
	}
}

func TestScanPythonModuleCiphersAndPadding(t *testing.T) {
	sc := ansible.New("0.1.0")
	pyModule := `#!/usr/bin/python
from ansible.module_utils.basic import AnsibleModule
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from cryptography.hazmat.primitives.ciphers.aead import AESCCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.asymmetric.padding import PKCS1v15, OAEP, PSS
from Crypto.Cipher import DES3, DES, ARC4, Blowfish

def run_module():
    c1 = AESCCM(b"0" * 16)
    c2 = algorithms.AES(b"0" * 16)
    c3 = algorithms.Blowfish(b"0" * 16)
    c4 = ChaCha20Poly1305(b"0" * 32)
    c5 = DES3.new(b"0" * 24)
    c6 = DES.new(b"0" * 8)
    c7 = ARC4.new(b"0" * 16)
    p1 = PKCS1v15()
    p2 = OAEP(mgf=None, algorithm=None, label=None)
    p3 = PSS(mgf=None, salt_length=0)
`
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "library/ciphers.py",
		Content:      []byte(pyModule),
	})
	if err != nil {
		t.Fatalf("Scan(ciphers.py) error = %v", err)
	}

	got := make(map[string]*scannerv1.CryptoAsset)
	for _, a := range resp.Assets {
		got[a.GetName()] = a
	}

	wantNames := []string{
		"AES-CCM",
		"AES",
		"Blowfish",
		"ChaCha20-Poly1305",
		"3DES",
		"DES",
		"RC4",
		"RSASSA-PKCS1",
		"RSAES-OAEP",
		"RSASSA-PSS",
	}
	for _, want := range wantNames {
		if _, ok := got[want]; !ok {
			t.Errorf("missing expected Python cipher asset %q; got keys=%v", want, got)
		}
	}

	b := cbom.NewBuilder(cbom.Options{TargetName: "py-ciphers", DiracVersion: "0.1.0", Deterministic: true})
	b.AddResult(cbom.ScannerResult{ScannerID: "ansible", ScannerName: "dirac-scanner-ansible", ScannerVersion: "0.1.0", Response: resp})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("CBOM schema invalid: %v\n%s", err, string(raw))
	}
}

func TestYAMLAliasBombProtection(t *testing.T) {
	sc := ansible.New("0.1.0")
	// Construct a YAML alias fan-out exceeding our safety cap (Threat T3).
	var sb strings.Builder
	sb.WriteString("a: &a [1, 2, 3, 4]\n")
	for i := 0; i < 60; i++ {
		sb.WriteString("k")
		sb.WriteString(strings.Repeat("x", i%5+1))
		sb.WriteString(": [*a, *a, *a, *a]\n")
	}
	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "playbooks/bomb.yml",
		Content:      []byte(sb.String()),
	})
	if err != nil {
		t.Fatalf("Scan(bomb) returned hard error: %v", err)
	}
	foundDiag := false
	for _, d := range resp.Diagnostics {
		if d.Code == "YAML_ALIAS_LIMIT" {
			foundDiag = true
		}
	}
	if !foundDiag {
		t.Fatalf("expected YAML_ALIAS_LIMIT diagnostic, got %+v", resp.Diagnostics)
	}
}

func FuzzAnsibleScan(f *testing.F) {
	f.Add("---\n- hosts: all\n  tasks:\n    - community.crypto.openssl_privatekey:\n        type: RSA\n")
	f.Add("$ANSIBLE_VAULT;1.1;AES256\n313233\n")
	f.Add("import hashlib\nhashlib.md5(b'x')\n")
	f.Add(":::[[[broken")

	sc := ansible.New("0.1.0")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = sc.Scan(context.Background(), &scannerv1.ScanRequest{
			RelativePath: "playbooks/fuzz.yml",
			Content:      []byte(input),
		})
	})
}

// Prose must not count as cipher use, and PKCS#1 v1.5 padding is encryption or
// signature depending on the call it belongs to.
func TestScanPythonModuleProseAndPKCS1v15(t *testing.T) {
	cases := []struct {
		name, src, want string
	}{
		{"prose", `    description: Encrypts the file with AES (Blowfish is not supported).`, ""},
		{"import only", `from Crypto.Cipher import AES, Blowfish`, ""},
		{"pycryptodome", `c = AES.new(key, AES.MODE_GCM)`, "AES"},
		{"hazmat", `c = algorithms.Blowfish(key)`, "Blowfish"},
		{"encrypt", `ct = public_key.encrypt(msg, padding.PKCS1v15())`, "RSAES-PKCS1"},
		{"decrypt over lines", "pt = private_key.decrypt(\n    ct,\n    padding.PKCS1v15()\n)", "RSAES-PKCS1"},
		{"sign over lines", "sig = private_key.sign(\n    msg,\n    padding.PKCS1v15(),\n    hashes.SHA256()\n)", "RSASSA-PKCS1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp, err := ansible.New("0.1.0").Scan(context.Background(), &scannerv1.ScanRequest{
				RelativePath: "library/x.py",
				Content:      []byte(tc.src),
			})
			if err != nil {
				t.Fatalf("Scan() error = %v", err)
			}
			var names []string
			for _, a := range resp.Assets {
				if n := a.GetName(); !slices.Contains(names, n) {
					names = append(names, n)
				}
			}
			if got := strings.Join(names, ","); got != tc.want {
				t.Fatalf("assets = %q, want %q", got, tc.want)
			}
		})
	}
}
