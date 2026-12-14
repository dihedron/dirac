// Package golang implements the pure-Go AST cryptographic asset scanner for Go
// source files using standard library go/token, go/parser, go/ast, and go/constant.
package golang

import (
	"context"
	"fmt"
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"path"
	"strconv"
	"strings"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

// Scanner implements pluginapi.Scanner for Go source code (.go).
type Scanner struct {
	version string
}

// New constructs a new Go source scanner.
func New(version string) *Scanner {
	if version == "" {
		version = "0.0.0"
	}
	return &Scanner{version: version}
}

// Describe returns static scanner metadata.
func (s *Scanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:                   "go",
		Name:                 "dirac-scanner-go",
		Version:              s.version,
		Description:          "Scans Go source files using go/ast with package constant folding for cryptographic assets",
		Extensions:           []string{".go"},
		RequiresContentMatch: false,
		Capabilities:         []string{"go-ast", "import-alias", "constant-folding", "tls-config"},
	}, nil
}

// Match confirms whether a path is a Go source file.
func (s *Scanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	if strings.HasSuffix(strings.ToLower(req.GetRelativePath()), ".go") {
		return &scannerv1.MatchResponse{Matched: true, Reason: ".go extension"}, nil
	}
	return &scannerv1.MatchResponse{Matched: false, Reason: "not a .go file"}, nil
}

// Health reports scanner readiness.
func (s *Scanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

// Scan parses a Go file and its optional sibling package files to identify
// cryptographic algorithms, protocols, and key/certificate usages.
func (s *Scanner) Scan(_ context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	relPath := req.GetRelativePath()
	isTestFile := strings.HasSuffix(strings.ToLower(relPath), "_test.go")
	if isTestFile && req.GetOptions()["include_tests"] != "true" {
		return &scannerv1.ScanResponse{}, nil
	}

	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, relPath, req.GetContent(), 0)
	resp := &scannerv1.ScanResponse{}
	if err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_ERROR,
			Code:     "GO_PARSE_ERROR",
			Message:  err.Error(),
			Location: relPath,
		})
		if file == nil {
			return resp, nil
		}
	}

	// Collect package-level constants from sibling context files and this file.
	consts := make(map[string]constant.Value)
	for _, cf := range req.GetContextFiles() {
		if sf, err := parser.ParseFile(fset, cf.GetRelativePath(), cf.GetContent(), 0); err == nil && sf != nil {
			collectConsts(sf, consts)
		}
	}
	collectConsts(file, consts)

	// Map local import aliases -> full import paths.
	imports := mapImports(file)

	ctx := &scanCtx{
		fset:       fset,
		relPath:    relPath,
		imports:    imports,
		dotImports: dotImports(file),
		consts:     consts,
		isTestFile: isTestFile,
		resp:       resp,
	}
	ctx.walkFile(file)
	return resp, nil
}

type scanCtx struct {
	fset       *token.FileSet
	relPath    string
	imports    map[string]string
	dotImports []string
	consts     map[string]constant.Value
	isTestFile bool
	curFunc    string
	seq        int
	resp       *scannerv1.ScanResponse
}

func (c *scanCtx) nextID(prefix string) string {
	c.seq++
	return fmt.Sprintf("go-%s-%d", prefix, c.seq)
}

func (c *scanCtx) occ(pos token.Pos, callName, extra string) []*scannerv1.Occurrence {
	p := c.fset.Position(pos)
	sym := callName
	if c.curFunc != "" {
		sym = c.curFunc + " -> " + callName
	}
	return []*scannerv1.Occurrence{{
		Location:          c.relPath,
		Line:              uint32(p.Line),
		Offset:            uint32(p.Column - 1),
		Symbol:            sym,
		AdditionalContext: extra,
	}}
}

func (c *scanCtx) addAsset(a *scannerv1.CryptoAsset) {
	if c.isTestFile {
		if a.Attributes == nil {
			a.Attributes = make(map[string]string)
		}
		a.Attributes["dirac:scope"] = "test"
	}
	c.resp.Assets = append(c.resp.Assets, a)
}

func (c *scanCtx) walkFile(file *ast.File) {
	for _, decl := range file.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			c.curFunc = d.Name.Name
			if d.Body != nil {
				c.walkNode(d.Body)
			}
			c.curFunc = ""
		default:
			c.walkNode(d)
		}
	}
}

func (c *scanCtx) walkNode(root ast.Node) {
	ast.Inspect(root, func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			c.inspectCall(node)
		case *ast.CompositeLit:
			c.inspectCompositeLit(node)
		case *ast.SelectorExpr:
			c.inspectSelectorConst(node)
		}
		return true
	})
}

func (c *scanCtx) resolvePkg(sel *ast.SelectorExpr) (pkgPath, fnName string, ok bool) {
	ident, ok := sel.X.(*ast.Ident)
	if !ok {
		return "", "", false
	}
	if p, found := c.imports[ident.Name]; found {
		return p, sel.Sel.Name, true
	}
	return "", "", false
}

func (c *scanCtx) inspectCall(call *ast.CallExpr) {
	// a bare name the file does not declare can come from a dot import; a
	// package level declaration of the same name would not compile
	if id, ok := call.Fun.(*ast.Ident); ok && id.Obj == nil {
		for _, pkgPath := range c.dotImports {
			c.handlePkgCall(pkgPath, id.Name, call)
		}
	}

	// Handle chained call like ecdh.X25519().GenerateKey(...)
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		pkgPath, fnName, ok := c.resolvePkg(sel)
		if !ok {
			return
		}
		c.handlePkgCall(pkgPath, fnName, call)
	}
}

func (c *scanCtx) handlePkgCall(pkgPath, fnName string, call *ast.CallExpr) {
	occ := c.occ(call.Pos(), path.Base(pkgPath)+"."+fnName, "")

	switch pkgPath {
	case "crypto/aes":
		if fnName == "NewCipher" {
			c.addAsset(alg(c.nextID("aes"), "AES", "block-cipher", "AES", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/cipher":
		switch fnName {
		case "NewGCM", "NewGCMWithNonceSize", "NewGCMWithTagSize":
			c.addAsset(alg(c.nextID("gcm"), "AES-GCM", "ae", "AES", "", "", "gcm", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "NewCBCEncrypter", "NewCBCDecrypter":
			c.addAsset(alg(c.nextID("cbc"), "AES-CBC", "block-cipher", "AES", "", "", "cbc", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "NewCTR":
			c.addAsset(alg(c.nextID("ctr"), "AES-CTR", "block-cipher", "AES", "", "", "ctr", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "NewCFBEncrypter", "NewCFBDecrypter":
			c.addAsset(alg(c.nextID("cfb"), "AES-CFB", "block-cipher", "AES", "", "", "cfb", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "NewOFB":
			c.addAsset(alg(c.nextID("ofb"), "AES-OFB", "block-cipher", "AES", "", "", "ofb", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/des":
		switch fnName {
		case "NewTripleDESCipher":
			c.addAsset(alg(c.nextID("3des"), "3DES", "block-cipher", "3DES", "168", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "NewCipher":
			c.addAsset(alg(c.nextID("des"), "DES", "block-cipher", "DES", "56", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/rc4":
		if fnName == "NewCipher" {
			c.addAsset(alg(c.nextID("rc4"), "RC4", "stream-cipher", "RC4", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/rsa":
		c.handleRSACall(fnName, call)
	case "crypto/ecdsa":
		if fnName == "GenerateKey" {
			curve := c.extractCurveArg(call.Args, 0)
			if curve != "" {
				c.addAsset(alg(c.nextID("ecdsa"), "ECDSA-"+curve, "signature", "ECDSA", curveParamBits(curve), curve, "", []string{"keygen"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
			} else {
				c.addAsset(alg(c.nextID("ecdsa"), "ECDSA", "signature", "ECDSA", "", "", "", []string{"keygen"}, occ, scannerv1.Confidence_CONFIDENCE_MEDIUM))
			}
		} else if strings.HasPrefix(fnName, "Sign") || strings.HasPrefix(fnName, "Verify") {
			c.addAsset(alg(c.nextID("ecdsa"), "ECDSA", "signature", "ECDSA", "", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/ed25519":
		c.addAsset(alg(c.nextID("ed25519"), "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/ecdh":
		switch fnName {
		case "X25519":
			c.addAsset(alg(c.nextID("x25519"), "X25519", "key-agree", "ECDH", "256", "X25519", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "P256", "P384", "P521":
			curve := "P-" + fnName[1:]
			c.addAsset(alg(c.nextID("ecdh"), "ECDH-"+curve, "key-agree", "ECDH", curveParamBits(curve), curve, "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/dsa":
		c.addAsset(alg(c.nextID("dsa"), "DSA", "signature", "DSA", "", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/md5":
		c.addAsset(alg(c.nextID("md5"), "MD5", "hash", "MD5", "128", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/sha1":
		c.addAsset(alg(c.nextID("sha1"), "SHA-1", "hash", "SHA-1", "160", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/sha256":
		if strings.Contains(fnName, "224") {
			c.addAsset(alg(c.nextID("sha224"), "SHA-224", "hash", "SHA-2", "224", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		} else {
			c.addAsset(alg(c.nextID("sha256"), "SHA-256", "hash", "SHA-2", "256", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/sha512":
		switch {
		case strings.Contains(fnName, "384"):
			c.addAsset(alg(c.nextID("sha384"), "SHA-384", "hash", "SHA-2", "384", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case strings.Contains(fnName, "512_224"):
			c.addAsset(alg(c.nextID("sha512-224"), "SHA-512/224", "hash", "SHA-2", "224", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case strings.Contains(fnName, "512_256"):
			c.addAsset(alg(c.nextID("sha512-256"), "SHA-512/256", "hash", "SHA-2", "256", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		default:
			c.addAsset(alg(c.nextID("sha512"), "SHA-512", "hash", "SHA-2", "512", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/sha3", "golang.org/x/crypto/sha3":
		switch {
		case strings.Contains(fnName, "512"):
			c.addAsset(alg(c.nextID("sha3-512"), "SHA3-512", "hash", "SHA-3", "512", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case strings.Contains(fnName, "384"):
			c.addAsset(alg(c.nextID("sha3-384"), "SHA3-384", "hash", "SHA-3", "384", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		default:
			c.addAsset(alg(c.nextID("sha3-256"), "SHA3-256", "hash", "SHA-3", "256", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/hmac":
		c.addAsset(alg(c.nextID("hmac"), "HMAC", "mac", "HMAC", "", "", "", []string{"tag"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/hkdf", "golang.org/x/crypto/hkdf":
		c.addAsset(alg(c.nextID("hkdf"), "HKDF", "kdf", "HKDF", "", "", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/pbkdf2", "golang.org/x/crypto/pbkdf2":
		c.addAsset(alg(c.nextID("pbkdf2"), "PBKDF2", "kdf", "PBKDF2", "", "", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "crypto/mlkem":
		if strings.Contains(fnName, "1024") {
			c.addAsset(alg(c.nextID("mlkem1024"), "ML-KEM-1024", "kem", "ML-KEM", "1024", "", "", []string{"keygen", "encapsulate", "decapsulate"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		} else {
			c.addAsset(alg(c.nextID("mlkem768"), "ML-KEM-768", "kem", "ML-KEM", "768", "", "", []string{"keygen", "encapsulate", "decapsulate"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	case "crypto/x509":
		if strings.Contains(fnName, "Certificate") {
			c.addAsset(&scannerv1.CryptoAsset{
				LocalId:   c.nextID("x509"),
				Name:      "X.509 Certificate (" + fnName + ")",
				AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
				Properties: &scannerv1.CryptoAsset_Certificate{
					Certificate: &scannerv1.CertificateProperties{CertificateFormat: "X.509"},
				},
				Occurrences: occ,
				Confidence:  scannerv1.Confidence_CONFIDENCE_MEDIUM,
			})
		}
	case "golang.org/x/crypto/chacha20poly1305":
		c.addAsset(alg(c.nextID("chacha"), "ChaCha20-Poly1305", "ae", "ChaCha20", "256", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/argon2":
		name := "Argon2id"
		if fnName == "Key" {
			name = "Argon2i"
		}
		c.addAsset(alg(c.nextID("argon2"), name, "kdf", "Argon2", "", "", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/bcrypt":
		c.addAsset(alg(c.nextID("bcrypt"), "bcrypt", "kdf", "bcrypt", "", "", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/scrypt":
		c.addAsset(alg(c.nextID("scrypt"), "scrypt", "kdf", "scrypt", "", "", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/blake2b":
		c.addAsset(alg(c.nextID("blake2b"), "BLAKE2b", "hash", "BLAKE2", "512", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/blake2s":
		c.addAsset(alg(c.nextID("blake2s"), "BLAKE2s", "hash", "BLAKE2", "256", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/md4":
		c.addAsset(alg(c.nextID("md4"), "MD4", "hash", "MD4", "128", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/ripemd160":
		c.addAsset(alg(c.nextID("ripemd"), "RIPEMD-160", "hash", "RIPEMD", "160", "", "", []string{"digest"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/blowfish":
		c.addAsset(alg(c.nextID("blowfish"), "Blowfish", "block-cipher", "Blowfish", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/twofish":
		c.addAsset(alg(c.nextID("twofish"), "Twofish", "block-cipher", "Twofish", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/cast5":
		c.addAsset(alg(c.nextID("cast5"), "CAST5", "block-cipher", "CAST5", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "golang.org/x/crypto/salsa20":
		c.addAsset(alg(c.nextID("salsa20"), "Salsa20", "stream-cipher", "Salsa20", "256", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case "filippo.io/age":
		if strings.Contains(fnName, "X25519") {
			c.addAsset(alg(c.nextID("age-x25519"), "X25519", "key-agree", "ECDH", "256", "X25519", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		} else if strings.Contains(fnName, "Scrypt") {
			c.addAsset(alg(c.nextID("age-scrypt"), "scrypt", "kdf", "scrypt", "", "", "", []string{"keyderive"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	default:
		// Cloudflare CIRCL PQC packages.
		if strings.HasPrefix(pkgPath, "github.com/cloudflare/circl/") {
			c.handleCirclCall(pkgPath, fnName, occ)
		}
	}
}

func (c *scanCtx) handleRSACall(fnName string, call *ast.CallExpr) {
	switch fnName {
	case "GenerateKey":
		if len(call.Args) >= 2 {
			if bits, ok := c.evalIntExpr(call.Args[1]); ok && bits > 0 {
				occ := c.occ(call.Pos(), "rsa.GenerateKey", fmt.Sprintf("key size=%d bits", bits))
				c.addAsset(alg(c.nextID("rsa"), fmt.Sprintf("RSA-%d", bits), "pke", "RSA", strconv.Itoa(bits), "", "", []string{"keygen"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
				return
			}
		}
		occ := c.occ(call.Pos(), "rsa.GenerateKey", "key size resolved dynamically")
		c.addAsset(alg(c.nextID("rsa"), "RSA", "pke", "RSA", "", "", "", []string{"keygen"}, occ, scannerv1.Confidence_CONFIDENCE_MEDIUM))
	case "SignPSS", "VerifyPSS":
		occ := c.occ(call.Pos(), "rsa."+fnName, "")
		a := alg(c.nextID("rsapss"), "RSASSA-PSS", "signature", "RSASSA-PSS", "", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH)
		a.GetAlgorithm().Padding = "other"
		c.addAsset(a)
	case "SignPKCS1v15", "VerifyPKCS1v15":
		occ := c.occ(call.Pos(), "rsa."+fnName, "")
		a := alg(c.nextID("rsapkcs1"), "RSASSA-PKCS1", "signature", "RSASSA-PKCS1", "", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH)
		a.GetAlgorithm().Padding = "pkcs1v15"
		c.addAsset(a)
	case "EncryptOAEP", "DecryptOAEP":
		occ := c.occ(call.Pos(), "rsa."+fnName, "")
		a := alg(c.nextID("rsaoaep"), "RSAES-OAEP", "pke", "RSAES-OAEP", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH)
		a.GetAlgorithm().Padding = "oaep"
		c.addAsset(a)
	case "EncryptPKCS1v15", "DecryptPKCS1v15":
		occ := c.occ(call.Pos(), "rsa."+fnName, "")
		a := alg(c.nextID("rsaespkcs1"), "RSAES-PKCS1", "pke", "RSAES-PKCS1", "", "", "", []string{"encrypt", "decrypt"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH)
		a.GetAlgorithm().Padding = "pkcs1v15"
		c.addAsset(a)
	}
}

func (c *scanCtx) handleCirclCall(pkgPath, _ string, occ []*scannerv1.Occurrence) {
	lower := strings.ToLower(pkgPath)
	switch {
	case strings.Contains(lower, "mlkem512"):
		c.addAsset(alg(c.nextID("circl"), "ML-KEM-512", "kem", "ML-KEM", "512", "", "", []string{"keygen", "encapsulate"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case strings.Contains(lower, "mlkem768"):
		c.addAsset(alg(c.nextID("circl"), "ML-KEM-768", "kem", "ML-KEM", "768", "", "", []string{"keygen", "encapsulate"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case strings.Contains(lower, "mlkem1024"):
		c.addAsset(alg(c.nextID("circl"), "ML-KEM-1024", "kem", "ML-KEM", "1024", "", "", []string{"keygen", "encapsulate"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case strings.Contains(lower, "mldsa44"):
		c.addAsset(alg(c.nextID("circl"), "ML-DSA-44", "signature", "ML-DSA", "44", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case strings.Contains(lower, "mldsa65"):
		c.addAsset(alg(c.nextID("circl"), "ML-DSA-65", "signature", "ML-DSA", "65", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	case strings.Contains(lower, "mldsa87"):
		c.addAsset(alg(c.nextID("circl"), "ML-DSA-87", "signature", "ML-DSA", "87", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
	}
}

func (c *scanCtx) inspectCompositeLit(lit *ast.CompositeLit) {
	sel, ok := lit.Type.(*ast.SelectorExpr)
	if !ok {
		return
	}
	pkgPath, typeName, ok := c.resolvePkg(sel)
	if !ok {
		return
	}

	if pkgPath == "crypto/tls" && typeName == "Config" {
		ver := ""
		var suites []*scannerv1.CipherSuite
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			kIdent, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			switch kIdent.Name {
			case "MinVersion", "MaxVersion":
				if v := extractTLSVersionExpr(kv.Value); v != "" && (ver == "" || kIdent.Name == "MinVersion") {
					ver = v
				}
			case "CipherSuites":
				if cl, ok := kv.Value.(*ast.CompositeLit); ok {
					for _, ce := range cl.Elts {
						if cs, ok := ce.(*ast.SelectorExpr); ok {
							suites = append(suites, &scannerv1.CipherSuite{Name: cs.Sel.Name})
						}
					}
				}
			}
		}
		name := "TLS"
		if ver != "" {
			name = "TLS " + ver
		}
		c.addAsset(&scannerv1.CryptoAsset{
			LocalId:   c.nextID("tls"),
			Name:      name,
			AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
			Properties: &scannerv1.CryptoAsset_Protocol{
				Protocol: &scannerv1.ProtocolProperties{
					Type:         "tls",
					Version:      ver,
					CipherSuites: suites,
				},
			},
			Occurrences: c.occ(lit.Pos(), "tls.Config", ""),
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		})
	}

	if pkgPath == "golang.org/x/crypto/ssh" && (typeName == "ClientConfig" || typeName == "ServerConfig" || typeName == "Config") {
		var suites []*scannerv1.CipherSuite
		for _, elt := range lit.Elts {
			kv, ok := elt.(*ast.KeyValueExpr)
			if !ok {
				continue
			}
			kIdent, ok := kv.Key.(*ast.Ident)
			if !ok {
				continue
			}
			if kIdent.Name == "Ciphers" || kIdent.Name == "KeyExchanges" || kIdent.Name == "MACs" {
				if cl, ok := kv.Value.(*ast.CompositeLit); ok {
					for _, ce := range cl.Elts {
						if bl, ok := ce.(*ast.BasicLit); ok && bl.Kind == token.STRING {
							if s, err := strconv.Unquote(bl.Value); err == nil {
								suites = append(suites, &scannerv1.CipherSuite{Name: s})
							}
						}
					}
				}
			}
		}
		c.addAsset(&scannerv1.CryptoAsset{
			LocalId:   c.nextID("ssh"),
			Name:      "SSH",
			AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
			Properties: &scannerv1.CryptoAsset_Protocol{
				Protocol: &scannerv1.ProtocolProperties{
					Type:         "ssh",
					Version:      "2.0",
					CipherSuites: suites,
				},
			},
			Occurrences: c.occ(lit.Pos(), "ssh."+typeName, ""),
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		})
	}
}

func (c *scanCtx) inspectSelectorConst(sel *ast.SelectorExpr) {
	pkgPath, name, ok := c.resolvePkg(sel)
	if !ok {
		return
	}
	// JWT signing methods: github.com/golang-jwt/jwt/*
	if strings.HasPrefix(pkgPath, "github.com/golang-jwt/jwt") && strings.HasPrefix(name, "SigningMethod") {
		occ := c.occ(sel.Pos(), "jwt."+name, "")
		switch name {
		case "SigningMethodHS256":
			c.addAsset(alg(c.nextID("jwt"), "HMAC-SHA-256", "mac", "HMAC", "256", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodHS384":
			c.addAsset(alg(c.nextID("jwt"), "HMAC-SHA-384", "mac", "HMAC", "384", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodHS512":
			c.addAsset(alg(c.nextID("jwt"), "HMAC-SHA-512", "mac", "HMAC", "512", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodRS256", "SigningMethodRS384", "SigningMethodRS512":
			c.addAsset(alg(c.nextID("jwt"), "RSASSA-PKCS1", "signature", "RSASSA-PKCS1", "", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodPS256", "SigningMethodPS384", "SigningMethodPS512":
			c.addAsset(alg(c.nextID("jwt"), "RSASSA-PSS", "signature", "RSASSA-PSS", "", "", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodES256":
			c.addAsset(alg(c.nextID("jwt"), "ECDSA-P-256", "signature", "ECDSA", "256", "P-256", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodES384":
			c.addAsset(alg(c.nextID("jwt"), "ECDSA-P-384", "signature", "ECDSA", "384", "P-384", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodES512":
			c.addAsset(alg(c.nextID("jwt"), "ECDSA-P-521", "signature", "ECDSA", "521", "P-521", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		case "SigningMethodEdDSA":
			c.addAsset(alg(c.nextID("jwt"), "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", []string{"sign", "verify"}, occ, scannerv1.Confidence_CONFIDENCE_HIGH))
		}
	}
}

func (c *scanCtx) extractCurveArg(args []ast.Expr, idx int) string {
	if idx >= len(args) {
		return ""
	}
	if call, ok := args[idx].(*ast.CallExpr); ok {
		if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
			switch sel.Sel.Name {
			case "P224":
				return "P-224"
			case "P256":
				return "P-256"
			case "P384":
				return "P-384"
			case "P521":
				return "P-521"
			}
		}
	}
	return ""
}

func (c *scanCtx) evalIntExpr(expr ast.Expr) (int, bool) {
	switch e := expr.(type) {
	case *ast.BasicLit:
		if e.Kind == token.INT {
			if n, err := strconv.Atoi(strings.ReplaceAll(e.Value, "_", "")); err == nil {
				return n, true
			}
		}
	case *ast.Ident:
		if v, ok := c.consts[e.Name]; ok && v.Kind() == constant.Int {
			if n, exact := constant.Int64Val(v); exact {
				return int(n), true
			}
		}
	}
	return 0, false
}

func extractTLSVersionExpr(expr ast.Expr) string {
	sel, ok := expr.(*ast.SelectorExpr)
	if !ok {
		return ""
	}
	switch sel.Sel.Name {
	case "VersionTLS10":
		return "1.0"
	case "VersionTLS11":
		return "1.1"
	case "VersionTLS12":
		return "1.2"
	case "VersionTLS13":
		return "1.3"
	default:
		return ""
	}
}

func mapImports(file *ast.File) map[string]string {
	m := make(map[string]string, len(file.Imports))
	for _, imp := range file.Imports {
		pkgPath, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		var alias string
		if imp.Name != nil {
			alias = imp.Name.Name
		} else {
			alias = defaultImportName(pkgPath)
		}
		if alias != "_" && alias != "." && alias != "" {
			m[alias] = pkgPath
		}
	}
	return m
}

func dotImports(file *ast.File) []string {
	var out []string
	for _, imp := range file.Imports {
		if imp.Name != nil && imp.Name.Name == "." {
			if pkgPath, err := strconv.Unquote(imp.Path.Value); err == nil {
				out = append(out, pkgPath)
			}
		}
	}
	return out
}

func defaultImportName(pkgPath string) string {
	base := path.Base(pkgPath)
	// Handle major version suffix like github.com/golang-jwt/jwt/v5 -> jwt.
	if len(base) >= 2 && base[0] == 'v' {
		if _, err := strconv.Atoi(base[1:]); err == nil {
			parent := path.Base(path.Dir(pkgPath))
			if parent != "." && parent != "/" {
				return parent
			}
		}
	}
	return base
}

func collectConsts(file *ast.File, out map[string]constant.Value) {
	for _, decl := range file.Decls {
		gd, ok := decl.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, spec := range gd.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if bl, ok := vs.Values[i].(*ast.BasicLit); ok {
					out[name.Name] = constant.MakeFromLiteral(bl.Value, bl.Kind, 0)
				}
			}
		}
	}
}

func alg(id, name, primitive, family, param, curve, mode string, fns []string, occ []*scannerv1.Occurrence, conf scannerv1.Confidence) *scannerv1.CryptoAsset {
	return &scannerv1.CryptoAsset{
		LocalId:   id,
		Name:      name,
		AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
		Properties: &scannerv1.CryptoAsset_Algorithm{
			Algorithm: &scannerv1.AlgorithmProperties{
				Primitive:              primitive,
				AlgorithmFamily:        family,
				ParameterSetIdentifier: param,
				EllipticCurve:          curve,
				Mode:                   mode,
				CryptoFunctions:        fns,
			},
		},
		Occurrences: occ,
		Confidence:  conf,
	}
}

func curveParamBits(curve string) string {
	switch curve {
	case "P-224":
		return "224"
	case "P-384":
		return "384"
	case "P-521":
		return "521"
	default:
		return "256"
	}
}
