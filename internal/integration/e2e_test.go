package integration_test

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/dihedron/diraq/internal/cbom/cbomtest"
)

var (
	builtDiraqBin  string
	builtPluginDir string
)

var allScanners = []string{
	"terraform-hcl",
	"terraform-plan",
	"terraform-state",
	"ansible",
	"go-sources",
}

func TestMain(m *testing.M) {
	tmpRoot, err := os.MkdirTemp("", "diraq-e2e-*")
	if err != nil {
		fmt.Fprintf(os.Stderr, "mkdirtemp: %v\n", err)
		os.Exit(1)
	}
	builtPluginDir = filepath.Join(tmpRoot, "plugins")
	if err := os.MkdirAll(builtPluginDir, 0o755); err != nil {
		fmt.Fprintf(os.Stderr, "mkdir plugins: %v\n", err)
		_ = os.RemoveAll(tmpRoot)
		os.Exit(1)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(builtPluginDir, 0o755)
	}

	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}

	buildBin := func(pkg, outPath string) error {
		cmd := exec.Command("go", "build", "-o", outPath, pkg)
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if out, err := cmd.CombinedOutput(); err != nil {
			return fmt.Errorf("build %s: %w\n%s", pkg, err, string(out))
		}
		if runtime.GOOS != "windows" {
			_ = os.Chmod(outPath, 0o755)
		}
		return nil
	}

	builtDiraqBin = filepath.Join(tmpRoot, "diraq"+ext)
	if err := buildBin("../../cmd/diraq", builtDiraqBin); err != nil {
		fmt.Fprintln(os.Stderr, err)
		_ = os.RemoveAll(tmpRoot)
		os.Exit(1)
	}

	var manifest strings.Builder
	for _, s := range allScanners {
		binName := "diraq-scanner-" + s + ext
		dst := filepath.Join(builtPluginDir, binName)
		if err := buildBin("../../cmd/diraq-scanner-"+s, dst); err != nil {
			fmt.Fprintln(os.Stderr, err)
			_ = os.RemoveAll(tmpRoot)
			os.Exit(1)
		}
		raw, err := os.ReadFile(dst)
		if err != nil {
			fmt.Fprintf(os.Stderr, "read %s: %v\n", dst, err)
			_ = os.RemoveAll(tmpRoot)
			os.Exit(1)
		}
		sum := sha256.Sum256(raw)
		fmt.Fprintf(&manifest, "%s  %s\n", hex.EncodeToString(sum[:]), binName)
	}
	if err := os.WriteFile(filepath.Join(builtPluginDir, "checksums.sha256"), []byte(manifest.String()), 0o644); err != nil {
		fmt.Fprintf(os.Stderr, "write manifest: %v\n", err)
		_ = os.RemoveAll(tmpRoot)
		os.Exit(1)
	}

	code := m.Run()
	_ = os.RemoveAll(tmpRoot)
	os.Exit(code)
}

func runDiraq(t *testing.T, args ...string) (stdout, stderr string, exitCode int) {
	t.Helper()
	cmd := exec.Command(builtDiraqBin, args...)
	var outBuf, errBuf bytes.Buffer
	cmd.Stdout = &outBuf
	cmd.Stderr = &errBuf
	err := cmd.Run()
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			return outBuf.String(), errBuf.String(), ee.ExitCode()
		}
		t.Fatalf("exec diraq %v: %v", args, err)
	}
	return outBuf.String(), errBuf.String(), 0
}

func writeFixture(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func generateStateCertAndKey(t *testing.T) (privPEM, certPEM, privBodySnippet string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	privPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}))
	lines := strings.Split(strings.TrimSpace(privPEM), "\n")
	privBodySnippet = lines[1]

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(777),
		Subject:      pkix.Name{CommonName: "e2e.example.test", Organization: []string{"Diraq E2E"}},
		NotBefore:    time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2028, 1, 1, 0, 0, 0, 0, time.UTC),
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER}))
	return privPEM, certPEM, privBodySnippet
}

func TestE2EPluginCommands(t *testing.T) {
	out, stderr, code := runDiraq(t, "plugin", "verify", "--plugin-dir", builtPluginDir)
	if code != 0 {
		t.Fatalf("plugin verify failed (code=%d): %s", code, stderr)
	}
	for _, s := range allScanners {
		if !strings.Contains(out, s+"\tOK") {
			t.Errorf("plugin verify missing %s OK:\n%s", s, out)
		}
	}

	listOut, stderr, code := runDiraq(t, "plugin", "list", "--plugin-dir", builtPluginDir, "--json")
	if code != 0 {
		t.Fatalf("plugin list failed (code=%d): %s", code, stderr)
	}
	var listed []map[string]any
	if err := json.Unmarshal([]byte(listOut), &listed); err != nil || len(listed) != len(allScanners) {
		t.Fatalf("plugin list JSON count = %d, want %d (err=%v)", len(listed), len(allScanners), err)
	}

	for _, s := range allScanners {
		infoOut, stderr, code := runDiraq(t, "plugin", "info", "--plugin-dir", builtPluginDir, "--json", s)
		if code != 0 {
			t.Fatalf("plugin info %s failed (code=%d): %s", s, code, stderr)
		}
		if !strings.Contains(infoOut, `"id": "`+s+`"`) {
			t.Errorf("plugin info %s unexpected output:\n%s", s, infoOut)
		}
	}
}

func TestE2EMultiLanguageScanDeterminismAndZeroSecretLeak(t *testing.T) {
	repo := t.TempDir()
	privPEM, certPEM, privBodySnippet := generateStateCertAndKey(t)

	// 1. Terraform HCL + variables.tf
	writeFixture(t, repo, "infra/variables.tf", []byte(`variable "bits" { default = 4096 }`))
	writeFixture(t, repo, "infra/main.tf", []byte(`
resource "tls_private_key" "web" {
  algorithm = "RSA"
  rsa_bits  = var.bits
}
resource "aws_kms_key" "data" {
  customer_master_key_spec = "SYMMETRIC_DEFAULT"
}
`))

	// 2. Terraform Plan JSON
	writeFixture(t, repo, "infra/plan.json", []byte(`{
  "format_version": "1.2",
  "terraform_version": "1.9.5",
  "resource_changes": [
    {
      "address": "aws_lb_listener.https",
      "type": "aws_lb_listener",
      "change": {
        "actions": ["create"],
        "after": {
          "ssl_policy": "ELBSecurityPolicy-TLS13-1-2-2021-06"
        }
      }
    }
  ]
}`))

	// 3. Terraform State JSON with real synthetic private key & X.509 cert
	stateDoc := map[string]any{
		"version":           4,
		"terraform_version": "1.9.5",
		"lineage":           "e2e-lineage",
		"resources": []any{
			map[string]any{
				"mode": "managed",
				"type": "tls_private_key",
				"name": "statekey",
				"instances": []any{
					map[string]any{
						"attributes": map[string]any{
							"algorithm":       "ECDSA",
							"ecdsa_curve":     "P256",
							"private_key_pem": privPEM,
						},
					},
				},
			},
			map[string]any{
				"mode": "managed",
				"type": "tls_self_signed_cert",
				"name": "statecert",
				"instances": []any{
					map[string]any{
						"attributes": map[string]any{
							"cert_pem": certPEM,
						},
					},
				},
			},
		},
	}
	stateBytes, err := json.Marshal(stateDoc)
	if err != nil {
		t.Fatal(err)
	}
	writeFixture(t, repo, "infra/terraform.tfstate", stateBytes)

	// 4. Ansible playbook + ansible.cfg + Python module
	writeFixture(t, repo, "ansible/site.yml", []byte(`---
- name: Configure crypto
  hosts: web
  vars:
    vaulted: !vault |
      $ANSIBLE_VAULT;1.1;AES256
      3132333435363738
  tasks:
    - name: Create Ed25519 key
      community.crypto.openssh_keypair:
        path: /etc/ssh/id_ed25519
        type: ed25519
`))
	writeFixture(t, repo, "ansible/ansible.cfg", []byte("[defaults]\nvault_encrypt_identity = prod\n"))
	writeFixture(t, repo, "ansible/library/crypto_mod.py", []byte("from ansible.module_utils.basic import AnsibleModule\nimport hashlib\nhashlib.sha384(b'x')\n"))

	// 5. Go source + sibling consts
	writeFixture(t, repo, "app/consts.go", []byte("package app\nconst KeyBits = 3072\n"))
	writeFixture(t, repo, "app/crypto.go", []byte(`package app
import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
)
func initCrypto() {
	_, _ = mlkem.GenerateKey768()
	_, _ = rsa.GenerateKey(rand.Reader, KeyBits)
}
`))

	// 6. Noise files that should be ignored cleanly.
	writeFixture(t, repo, "k8s/deploy.yaml", []byte("apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"))
	writeFixture(t, repo, "package.json", []byte(`{"name":"noise","version":"1.0.0"}`))
	writeFixture(t, repo, "blob.bin", []byte{0x00, 0x01, 0x02, 0x03})

	out1 := filepath.Join(t.TempDir(), "cbom1.json")
	out2 := filepath.Join(t.TempDir(), "cbom2.json")

	_, stderr1, code1 := runDiraq(t, "scan", "--plugin-dir", builtPluginDir, "--deterministic", "--output", out1, repo)
	if code1 != 0 {
		t.Fatalf("first scan failed (code=%d): %s", code1, stderr1)
	}
	_, stderr2, code2 := runDiraq(t, "scan", "--plugin-dir", builtPluginDir, "--deterministic", "--output", out2, repo)
	if code2 != 0 {
		t.Fatalf("second scan failed (code=%d): %s", code2, stderr2)
	}

	raw1, err := os.ReadFile(out1)
	if err != nil {
		t.Fatal(err)
	}
	raw2, err := os.ReadFile(out2)
	if err != nil {
		t.Fatal(err)
	}

	// Byte-for-byte determinism check.
	if !bytes.Equal(raw1, raw2) {
		t.Fatal("deterministic scans produced different CBOM bytes")
	}

	// Official CycloneDX 1.7 JSON Schema validation.
	if err := cbomtest.ValidateJSON(raw1); err != nil {
		t.Fatalf("E2E CBOM failed CycloneDX 1.7 schema validation: %v\n%s", err, string(raw1))
	}

	// Threat T2: zero private key leakage in CBOM or stderr.
	cbomStr := string(raw1)
	if strings.Contains(cbomStr, privBodySnippet) || strings.Contains(stderr1, privBodySnippet) {
		t.Fatal("synthetic EC private key leaked into E2E CBOM or stderr")
	}
	if strings.Contains(cbomStr, "3132333435363738") {
		t.Fatal("Ansible Vault ciphertext leaked into E2E CBOM")
	}

	// Assert findings from ALL 5 scanners made it into the unified CBOM.
	for _, want := range []string{
		"diraq-scanner-terraform-hcl",
		"diraq-scanner-terraform-plan",
		"diraq-scanner-terraform-state",
		"diraq-scanner-ansible",
		"diraq-scanner-go-sources",
		"RSA-4096",
		"AES-256-GCM",
		"TLS 1.3",
		"CN=e2e.example.test",
		"PBKDF2-HMAC-SHA256",
		"Ed25519",
		"SHA-384",
		"ML-KEM-768",
		"RSA-3072",
	} {
		if !strings.Contains(cbomStr, want) {
			t.Errorf("E2E CBOM missing expected entry %q", want)
		}
	}
}

func TestE2ETamperedPluginRejectedWithExitCode3(t *testing.T) {
	tamperDir := t.TempDir()
	if runtime.GOOS != "windows" {
		_ = os.Chmod(tamperDir, 0o755)
	}
	ext := ""
	if runtime.GOOS == "windows" {
		ext = ".exe"
	}
	binName := "diraq-scanner-go-sources" + ext
	src, err := os.ReadFile(filepath.Join(builtPluginDir, binName))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(tamperDir, binName)
	if err := os.WriteFile(dst, src, 0o755); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		_ = os.Chmod(dst, 0o755)
	}
	// Write a mismatched checksum manifest (Threat T1).
	badManifest := fmt.Sprintf("%s  %s\n", strings.Repeat("0", 64), binName)
	if err := os.WriteFile(filepath.Join(tamperDir, "checksums.sha256"), []byte(badManifest), 0o644); err != nil {
		t.Fatal(err)
	}

	_, _, verCode := runDiraq(t, "plugin", "verify", "--plugin-dir", tamperDir)
	if verCode != 3 {
		t.Fatalf("tampered plugin verify exit = %d, want 3", verCode)
	}

	target := t.TempDir()
	writeFixture(t, target, "a.go", []byte("package a\n"))
	_, _, scanCode := runDiraq(t, "scan", "--plugin-dir", tamperDir, target)
	if scanCode != 3 {
		t.Fatalf("tampered plugin scan exit = %d, want 3", scanCode)
	}
}
