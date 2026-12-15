package golang_test

import (
	"context"
	"strings"
	"testing"

	"github.com/dihedron/diraq/internal/cbom"
	"github.com/dihedron/diraq/internal/cbom/cbomtest"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
	"github.com/dihedron/diraq/pkg/scanners/golang"
)

func TestDescribeHealthAndMatch(t *testing.T) {
	sc := golang.New("0.1.0")
	ctx := context.Background()

	desc, err := sc.Describe(ctx, &scannerv1.DescribeRequest{})
	if err != nil || desc.GetId() != "go-sources" {
		t.Fatalf("Describe() = (%v, %v)", desc, err)
	}
	h, err := sc.Health(ctx, &scannerv1.HealthRequest{})
	if err != nil || !h.GetHealthy() {
		t.Fatalf("Health() = (%v, %v)", h, err)
	}
	m, err := sc.Match(ctx, &scannerv1.MatchRequest{RelativePath: "pkg/a.go"})
	if err != nil || !m.GetMatched() {
		t.Fatalf("Match(.go) = (%v, %v)", m, err)
	}
	m2, err := sc.Match(ctx, &scannerv1.MatchRequest{RelativePath: "pkg/a.py"})
	if err != nil || m2.GetMatched() {
		t.Fatalf("Match(.py) = (%v, %v)", m2, err)
	}
}

func TestScanStdlibXCryptoThirdPartyAliasesAndConstants(t *testing.T) {
	sc := golang.New("0.1.0")

	siblingConsts := `package cryptoapp

const (
	DefaultRSABits = 4096
)
`
	mainGo := `package cryptoapp

import (
	myaes "crypto/aes"
	"crypto/cipher"
	"crypto/des"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/md5"
	"crypto/mlkem"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/rc4"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"

	"filippo.io/age"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/crypto/blake2b"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/crypto/ssh"
)

func encryptAll(key []byte, dynBits int) {
	block, _ := myaes.NewCipher(key)
	_, _ = cipher.NewGCM(block)
	_ = cipher.NewCBCEncrypter(block, key)
	_ = cipher.NewCTR(block, key)
	_, _ = des.NewCipher(key)
	_, _ = des.NewTripleDESCipher(key)
	_, _ = rc4.NewCipher(key)

	_, _ = rsa.GenerateKey(rand.Reader, DefaultRSABits)
	_, _ = rsa.GenerateKey(rand.Reader, dynBits)
	_, _ = rsa.SignPSS(rand.Reader, nil, 0, nil, nil)
	_, _ = rsa.EncryptOAEP(sha256.New(), rand.Reader, nil, nil, nil)

	_, _ = ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	_, _, _ = ed25519.GenerateKey(rand.Reader)
	_, _ = ecdh.X25519().GenerateKey(rand.Reader)
	_, _ = mlkem.GenerateKey768()
	_, _ = mlkem.GenerateKey1024()

	_ = md5.Sum(key)
	_ = sha1.Sum(key)
	_ = sha256.Sum256(key)
	_ = sha512.Sum384(key)
	_ = sha512.Sum512(key)
	_ = sha3.Sum256(key)
	_ = hmac.New(sha256.New, key)
	_, _ = hkdf.Key(sha256.New, key, nil, "", 32)
	_, _ = pbkdf2.Key(sha256.New, "p", nil, 1000, 32)

	_ = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		CipherSuites: []uint16{tls.TLS_AES_256_GCM_SHA384},
	}
	_, _ = x509.ParseCertificate(key)

	_, _ = chacha20poly1305.New(key)
	_ = argon2.IDKey(key, key, 1, 64*1024, 4, 32)
	_, _ = bcrypt.GenerateFromPassword(key, 12)
	_, _ = scrypt.Key(key, key, 32768, 8, 1, 32)
	_ = blake2b.Sum256(key)
	_ = ssh.ClientConfig{Ciphers: []string{"chacha20-poly1305@openssh.com"}}

	_, _, _ = mldsa65.GenerateKey(rand.Reader)
	_ = jwt.New(jwt.SigningMethodES256)
	_, _ = age.GenerateX25519Identity()
}
`

	resp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "pkg/cryptoapp/app.go",
		Content:      []byte(mainGo),
		ContextFiles: []*scannerv1.ContextFile{
			{RelativePath: "pkg/cryptoapp/consts.go", Content: []byte(siblingConsts)},
		},
	})
	if err != nil {
		t.Fatalf("Scan() error = %v", err)
	}

	wantNames := []string{
		"AES-GCM",
		"AES-CBC",
		"AES-CTR",
		"DES",
		"3DES",
		"RC4",
		"RSA-4096",
		"RSASSA-PSS",
		"RSAES-OAEP",
		"ECDSA-P-384",
		"Ed25519",
		"X25519",
		"ML-KEM-768",
		"ML-KEM-1024",
		"MD5",
		"SHA-1",
		"SHA-256",
		"SHA-384",
		"SHA-512",
		"SHA3-256",
		"HMAC",
		"HKDF",
		"PBKDF2",
		"TLS 1.3",
		"ChaCha20-Poly1305",
		"Argon2id",
		"bcrypt",
		"scrypt",
		"BLAKE2b",
		"SSH",
		"ML-DSA-65",
		"ECDSA-P-256",
	}
	for _, want := range wantNames {
		found := false
		for _, a := range resp.Assets {
			if a.Name == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("missing expected Go crypto asset %q", want)
		}
	}

	// Verify dynamic RSA key size produced MEDIUM confidence + symbol encryptAll.
	foundDynRSA := false
	for _, a := range resp.Assets {
		if a.Name == "RSA" && a.Confidence == scannerv1.Confidence_CONFIDENCE_MEDIUM {
			if len(a.Occurrences) > 0 && strings.Contains(a.Occurrences[0].Symbol, "encryptAll") {
				foundDynRSA = true
			}
		}
	}
	if !foundDynRSA {
		t.Fatal("expected dynamic RSA asset with MEDIUM confidence and enclosing function symbol encryptAll")
	}

	// Validate CycloneDX 1.7 JSON Schema.
	b := cbom.NewBuilder(cbom.Options{TargetName: "go-test", DiraqVersion: "0.1.0", Deterministic: true})
	b.AddResult(cbom.ScannerResult{ScannerID: "go-sources", ScannerName: "diraq-scanner-go-sources", ScannerVersion: "0.1.0", Response: resp})
	raw, err := b.EncodeJSON()
	if err != nil {
		t.Fatalf("EncodeJSON: %v", err)
	}
	if err := cbomtest.ValidateJSON(raw); err != nil {
		t.Fatalf("CBOM invalid: %v\n%s", err, string(raw))
	}

	// Extra variants coverage (CFB, OFB, PKCS1v15, ecdh.P256, sha224, sha3-512, x/crypto legacy, JWT methods, CIRCL ML-KEM).
	extraGo := `package extra
import (
	"crypto/cipher"
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"crypto/tls"
	"github.com/cloudflare/circl/kem/mlkem/mlkem768"
	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/blowfish"
	"golang.org/x/crypto/cast5"
	"golang.org/x/crypto/md4"
	"golang.org/x/crypto/ripemd160"
	"golang.org/x/crypto/salsa20"
	"golang.org/x/crypto/twofish"
)
func more(b cipher.Block, k []byte) {
	_ = cipher.NewCFBEncrypter(b, k)
	_ = cipher.NewOFB(b, k)
	_, _ = rsa.SignPKCS1v15(rand.Reader, nil, 0, nil)
	_, _ = rsa.EncryptPKCS1v15(rand.Reader, nil, nil)
	_, _ = rsa.GenerateKey(rand.Reader, 2048)
	_, _ = ecdsa.SignASN1(rand.Reader, nil, nil)
	_, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_, _ = ecdh.P521().GenerateKey(rand.Reader)
	_, _, _ = dsa.Sign(rand.Reader, nil, nil)
	_ = sha256.Sum224(k)
	_ = sha512.Sum512_224(k)
	_ = sha512.Sum512_256(k)
	_ = sha3.Sum384(k)
	_ = sha3.Sum512(k)
	_ = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13}
	_ = argon2.Key(k, k, 1, 64, 1, 32)
	_ = blake2s.Sum256(k)
	_, _ = blowfish.NewCipher(k)
	_, _ = twofish.NewCipher(k)
	_, _ = cast5.NewCipher(k)
	_ = md4.New()
	_ = ripemd160.New()
	salsa20.XORKeyStream(k, k, k, nil)
	_, _, _ = mlkem768.GenerateKeyPair(rand.Reader)
	_ = jwt.New(jwt.SigningMethodHS256)
	_ = jwt.New(jwt.SigningMethodHS384)
	_ = jwt.New(jwt.SigningMethodHS512)
	_ = jwt.New(jwt.SigningMethodRS256)
	_ = jwt.New(jwt.SigningMethodPS256)
	_ = jwt.New(jwt.SigningMethodES384)
	_ = jwt.New(jwt.SigningMethodES512)
	_ = jwt.New(jwt.SigningMethodEdDSA)
}
`
	extraResp, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "pkg/extra/more.go",
		Content:      []byte(extraGo),
	})
	if err != nil || len(extraResp.Assets) < 20 {
		t.Fatalf("extraResp = (%d assets, %v)", len(extraResp.Assets), err)
	}
}

func TestTestFileExclusionAndBrokenGo(t *testing.T) {
	sc := golang.New("0.1.0")
	src := `package p
import "crypto/sha256"
func TestX() { _ = sha256.Sum256(nil) }
`
	// Skipped by default.
	r1, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "pkg/a_test.go",
		Content:      []byte(src),
	})
	if err != nil || len(r1.Assets) != 0 {
		t.Fatalf("expected *_test.go skipped by default, got %d assets (err=%v)", len(r1.Assets), err)
	}

	// Included with diraq:scope=test when include_tests=true.
	r2, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "pkg/a_test.go",
		Content:      []byte(src),
		Options:      map[string]string{"include_tests": "true"},
	})
	if err != nil || len(r2.Assets) != 1 || r2.Assets[0].Attributes["diraq:scope"] != "test" {
		t.Fatalf("expected 1 test-scoped asset, got %+v (err=%v)", r2.Assets, err)
	}

	// Broken Go produces diagnostic without panic.
	rBad, err := sc.Scan(context.Background(), &scannerv1.ScanRequest{
		RelativePath: "pkg/broken.go",
		Content:      []byte("package p\nfunc {("),
	})
	if err != nil || len(rBad.Diagnostics) == 0 {
		t.Fatalf("expected parse diagnostic for broken Go: %+v %v", rBad, err)
	}
}

func FuzzGoScan(f *testing.F) {
	f.Add("package p\nimport \"crypto/sha256\"\nfunc f(){ sha256.Sum256(nil) }\n")
	f.Add("package p\nconst n = 2048\n")
	f.Add("package ???")

	sc := golang.New("0.1.0")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = sc.Scan(context.Background(), &scannerv1.ScanRequest{
			RelativePath: "fuzz.go",
			Content:      []byte(input),
		})
	})
}
