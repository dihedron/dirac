package ansible

import (
	"bufio"
	"bytes"
	"fmt"
	"regexp"
	"strings"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

var (
	reSSHOption = regexp.MustCompile(`(?i)(Ciphers|MACs|KexAlgorithms)=([^\s"']+)`)
	rePyKeySize = regexp.MustCompile(`(?:key_size\s*=|RSA\.generate\()\s*(\d{3,5})\b`)
	rePyHash    = regexp.MustCompile(`\bhashlib\.(md5|sha1|sha224|sha256|sha384|sha512|sha3_256|sha3_384|sha3_512|blake2b|blake2s)\b`)
	rePyTLS     = regexp.MustCompile(`TLSVersion\.TLSv(1_0|1_1|1_2|1_3)`)
	rePyCipher  = regexp.MustCompile(`\b(AESGCM|AESCCM|ChaCha20Poly1305|DES3|DES|ARC4|PKCS1v15|OAEP|PSS)\b`)
	// bare AES and Blowfish are common in prose, so only their code forms count
	rePyBlockCipher = regexp.MustCompile(`\balgorithms\.(AES|Blowfish)\b|\b(AES|Blowfish)(?:\.new)?\(`)
	rePyRSAOp       = regexp.MustCompile(`\.(encrypt|decrypt|sign|verify)\(`)
)

func scanAnsibleCfg(relPath string, content []byte) *scannerv1.ScanResponse {
	resp := &scannerv1.ScanResponse{}
	sc := bufio.NewScanner(bytes.NewReader(content))
	lineNo := uint32(0)

	for sc.Scan() {
		lineNo++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "[") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(k))
		val := strings.TrimSpace(v)
		occ := []*scannerv1.Occurrence{{Location: relPath, Line: lineNo, Symbol: "ansible.cfg:" + key}}

		switch key {
		case "vault_encrypt_identity", "vault_identity_list", "vault_password_file":
			resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("cfg-vault-%d", lineNo), "AES-256-CTR", "block-cipher", "AES", "256", "", "ctr", occ))
		case "ssh_args":
			matches := reSSHOption.FindAllStringSubmatch(val, -1)
			if len(matches) > 0 {
				var suites []*scannerv1.CipherSuite
				for _, m := range matches {
					for _, item := range strings.Split(m[2], ",") {
						item = strings.TrimSpace(item)
						if item != "" {
							suites = append(suites, &scannerv1.CipherSuite{Name: item})
						}
					}
				}
				resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
					LocalId:   fmt.Sprintf("cfg-ssh-%d", lineNo),
					Name:      "SSH",
					AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
					Properties: &scannerv1.CryptoAsset_Protocol{
						Protocol: &scannerv1.ProtocolProperties{Type: "ssh", Version: "2.0", CipherSuites: suites},
					},
					Occurrences: occ,
					Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
				})
			}
		}
	}
	return resp
}

// scanPythonModule performs a pure-Go lexical/structural scan of custom Ansible
// Python modules (DOCUMENTATION metadata and crypto library usage, zero cgo).
func scanPythonModule(relPath string, content []byte) *scannerv1.ScanResponse {
	resp := &scannerv1.ScanResponse{}
	lines := strings.Split(string(content), "\n")
	lineNo := uint32(0)

	for i, line := range lines {
		lineNo++
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		occ := []*scannerv1.Occurrence{{Location: relPath, Line: lineNo, Symbol: "python-module"}}

		// hashlib.*
		for _, m := range rePyHash.FindAllStringSubmatch(line, -1) {
			h := strings.ToLower(m[1])
			switch h {
			case "sha3_256":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-h-%d", lineNo), "SHA3-256", "hash", "SHA-3", "256", "", "", occ))
			case "sha3_384":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-h-%d", lineNo), "SHA3-384", "hash", "SHA-3", "384", "", "", occ))
			case "sha3_512":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-h-%d", lineNo), "SHA3-512", "hash", "SHA-3", "512", "", "", occ))
			case "blake2b":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-h-%d", lineNo), "BLAKE2b", "hash", "BLAKE2", "512", "", "", occ))
			case "blake2s":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-h-%d", lineNo), "BLAKE2s", "hash", "BLAKE2", "256", "", "", occ))
			default:
				resp.Assets = append(resp.Assets, hashAsset(fmt.Sprintf("py-h-%d", lineNo), h, occ))
			}
		}

		// ssl.TLSVersion.TLSv1_*
		if m := rePyTLS.FindStringSubmatch(line); len(m) == 2 {
			ver := strings.ReplaceAll(m[1], "_", ".")
			resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
				LocalId:   fmt.Sprintf("py-tls-%d", lineNo),
				Name:      "TLS " + ver,
				AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
				Properties: &scannerv1.CryptoAsset_Protocol{
					Protocol: &scannerv1.ProtocolProperties{Type: "tls", Version: ver},
				},
				Occurrences: occ,
				Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
			})
		}

		// rsa.generate_private_key(..., key_size=4096)
		if strings.Contains(line, "rsa.generate_private_key") || strings.Contains(line, "RSA.generate") {
			name, bits := "RSA", ""
			if m := rePyKeySize.FindStringSubmatch(pyCall(lines[i:])); len(m) == 2 {
				name, bits = "RSA-"+m[1], m[1]
			}
			a := makeAlg(fmt.Sprintf("py-rsa-%d", lineNo), name, "pke", "RSA", bits, "", "", occ)
			if bits == "" {
				a.Confidence = scannerv1.Confidence_CONFIDENCE_MEDIUM
			}
			resp.Assets = append(resp.Assets, a)
		}

		// Cipher & AEAD calls
		for _, m := range rePyCipher.FindAllStringSubmatch(line, -1) {
			switch m[1] {
			case "AESGCM":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-aesgcm-%d", lineNo), "AES-256-GCM", "ae", "AES", "256", "", "gcm", occ))
			case "AESCCM":
				a := makeAlg(fmt.Sprintf("py-aesccm-%d", lineNo), "AES-CCM", "ae", "AES", "", "", "ccm", occ)
				a.Confidence = scannerv1.Confidence_CONFIDENCE_MEDIUM
				resp.Assets = append(resp.Assets, a)
			case "ChaCha20Poly1305":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-cc-%d", lineNo), "ChaCha20-Poly1305", "ae", "ChaCha20", "256", "", "", occ))
			case "DES3":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-3des-%d", lineNo), "3DES", "block-cipher", "3DES", "168", "", "", occ))
			case "DES":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-des-%d", lineNo), "DES", "block-cipher", "DES", "56", "", "", occ))
			case "ARC4":
				resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-rc4-%d", lineNo), "RC4", "stream-cipher", "RC4", "", "", "", occ))
			case "PKCS1v15":
				resp.Assets = append(resp.Assets, pkcs1v15Asset(lines[:i+1], lineNo, occ))
			case "OAEP":
				a := makeAlg(fmt.Sprintf("py-oaep-%d", lineNo), "RSAES-OAEP", "pke", "RSAES-OAEP", "", "", "", occ)
				a.GetAlgorithm().Padding = "oaep"
				resp.Assets = append(resp.Assets, a)
			case "PSS":
				a := makeAlg(fmt.Sprintf("py-pss-%d", lineNo), "RSASSA-PSS", "signature", "RSASSA-PSS", "", "", "", occ)
				a.GetAlgorithm().Padding = "other"
				resp.Assets = append(resp.Assets, a)
			}
		}

		for _, m := range rePyBlockCipher.FindAllStringSubmatch(line, -1) {
			name := m[1] + m[2] // only one of the two groups matches
			a := makeAlg(fmt.Sprintf("py-%s-%d", strings.ToLower(name), lineNo), name, "block-cipher", name, "", "", "", occ)
			a.Confidence = scannerv1.Confidence_CONFIDENCE_MEDIUM
			resp.Assets = append(resp.Assets, a)
		}

		// HMAC / Ed25519 / Paramiko SSH imports & calls
		if strings.Contains(line, "hmac.new") || strings.Contains(line, "hmac.HMAC") {
			resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-hmac-%d", lineNo), "HMAC", "mac", "HMAC", "", "", "", occ))
		}
		if strings.Contains(line, "Ed25519PrivateKey") || strings.Contains(line, "ed25519") && strings.Contains(line, "import") {
			resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-ed-%d", lineNo), "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", occ))
		}
		if strings.Contains(line, "paramiko") {
			resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
				LocalId:   fmt.Sprintf("py-ssh-%d", lineNo),
				Name:      "SSH",
				AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
				Properties: &scannerv1.CryptoAsset_Protocol{
					Protocol: &scannerv1.ProtocolProperties{Type: "ssh", Version: "2.0"},
				},
				Occurrences: occ,
				Confidence:  scannerv1.Confidence_CONFIDENCE_MEDIUM,
			})
		}
		// DOCUMENTATION default cipher hints (e.g., default: aes-256-gcm).
		if strings.Contains(strings.ToLower(line), "aes-256-gcm") {
			resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("py-doc-aes-%d", lineNo), "AES-256-GCM", "ae", "AES", "256", "", "gcm", occ))
		}
	}
	return resp
}

// pkcs1v15Asset tells encryption from signature by the nearest RSA operation at
// or above the padding: the call often spans several lines. With none in sight
// it reports a signature, with medium confidence.
func pkcs1v15Asset(lines []string, lineNo uint32, occ []*scannerv1.Occurrence) *scannerv1.CryptoAsset {
	op := ""
	for i := len(lines) - 1; i >= 0 && i >= len(lines)-10 && op == ""; i-- {
		if m := rePyRSAOp.FindStringSubmatch(lines[i]); m != nil {
			op = m[1]
		}
	}
	name, primitive := "RSASSA-PKCS1", "signature"
	if op == "encrypt" || op == "decrypt" {
		name, primitive = "RSAES-PKCS1", "pke"
	}
	a := makeAlg(fmt.Sprintf("py-pkcs1v15-%d", lineNo), name, primitive, name, "", "", "", occ)
	a.GetAlgorithm().Padding = "pkcs1v15"
	if op == "" {
		a.Confidence = scannerv1.Confidence_CONFIDENCE_MEDIUM
	}
	return a
}

// pyCall returns the call starting on the first line, up to the line that
// closes its parentheses (at most 10 lines).
func pyCall(lines []string) string {
	depth := 0
	for i, line := range lines[:min(len(lines), 10)] {
		depth += strings.Count(line, "(") - strings.Count(line, ")")
		if depth <= 0 {
			return strings.Join(lines[:i+1], " ")
		}
	}
	return lines[0]
}
