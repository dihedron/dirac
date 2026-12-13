// Package terraformcommon provides shared cryptographic resource mappers,
// X.509 / OpenSSH public metadata extractors, TLS policy tables, and
// sensitive-attribute filters shared across Terraform HCL, Plan, and State scanners.
package terraformcommon

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"strings"
	"time"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"golang.org/x/crypto/ssh"
)

var sensitiveSubstrings = []string{
	"private_key",
	"privatekey",
	"secret",
	"password",
	"passphrase",
	"token",
	"pkcs12",
	"pfx",
	"key_material",
}

// IsSensitiveAttr reports whether a Terraform attribute name holds sensitive
// secret or private key material that must never be copied into CBOM outputs.
func IsSensitiveAttr(name string) bool {
	lower := strings.ToLower(name)
	for _, sub := range sensitiveSubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// ParseX509PEM decodes one or more public X.509 certificates from PEM text and
// returns certificate, signature algorithm, public key algorithm, and key material assets.
func ParseX509PEM(pemText, location string, line uint32, symbol string) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	if !strings.Contains(pemText, "BEGIN CERTIFICATE") {
		return nil, nil
	}
	var (
		assets []*scannerv1.CryptoAsset
		rels   []*scannerv1.AssetRelation
		rest   = []byte(pemText)
		idx    = 0
	)

	for len(rest) > 0 {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			continue
		}
		idx++
		prefix := fmt.Sprintf("x509-%s-%d", slugID(symbol), idx)
		fpBytes := sha256.Sum256(cert.Raw)
		fp := hex.EncodeToString(fpBytes[:])

		occ := []*scannerv1.Occurrence{{Location: location, Line: line, Symbol: symbol}}

		// Signature algorithm asset.
		sigAlgID := prefix + "-sigalg"
		sigAlg := x509SigAlgAsset(sigAlgID, cert.SignatureAlgorithm, occ)
		assets = append(assets, sigAlg)

		// Public key algorithm + material assets.
		pubAlgID := prefix + "-pubalg"
		pubKeyID := prefix + "-pubkey"
		pubAlg, keyBits := x509PubKeyAlgAsset(pubAlgID, cert.PublicKey, occ)
		assets = append(assets, pubAlg)

		pubMat := &scannerv1.CryptoAsset{
			LocalId:   pubKeyID,
			Name:      fmt.Sprintf("%s public key", pubAlg.Name),
			AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
			Properties: &scannerv1.CryptoAsset_Material{
				Material: &scannerv1.RelatedCryptoMaterialProperties{
					Type:             "public-key",
					Id:               "sha256:" + fp,
					State:            "active",
					Size:             keyBits,
					Format:           "X.509",
					AlgorithmLocalId: pubAlgID,
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		}
		assets = append(assets, pubMat)

		subj := cert.Subject.String()
		if subj == "" {
			subj = symbol
		}
		certID := prefix + "-cert"
		certAsset := &scannerv1.CryptoAsset{
			LocalId:   certID,
			Name:      subj,
			AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
			Properties: &scannerv1.CryptoAsset_Certificate{
				Certificate: &scannerv1.CertificateProperties{
					SubjectName:               subj,
					IssuerName:                cert.Issuer.String(),
					NotValidBefore:            cert.NotBefore.UTC().Format(time.RFC3339),
					NotValidAfter:             cert.NotAfter.UTC().Format(time.RFC3339),
					CertificateFormat:         "X.509",
					CertificateExtension:      "pem",
					Sha256Fingerprint:         fp,
					SignatureAlgorithmLocalId: sigAlgID,
					SubjectPublicKeyLocalId:   pubKeyID,
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		}
		assets = append(assets, certAsset)
		rels = append(rels,
			&scannerv1.AssetRelation{FromLocalId: certID, ToLocalId: sigAlgID, Type: scannerv1.RelationType_RELATION_TYPE_SIGNED_BY},
			&scannerv1.AssetRelation{FromLocalId: certID, ToLocalId: pubKeyID, Type: scannerv1.RelationType_RELATION_TYPE_CONTAINS_KEY},
			&scannerv1.AssetRelation{FromLocalId: pubKeyID, ToLocalId: pubAlgID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
		)
	}
	return assets, rels
}

// ParseSSHPublicKey parses an OpenSSH authorized_key string and emits algorithm
// and public-key material assets (with non-secret SHA-256 fingerprint).
func ParseSSHPublicKey(pubText, location string, line uint32, symbol string) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(strings.TrimSpace(pubText)))
	if err != nil {
		return nil, nil
	}
	fp := ssh.FingerprintSHA256(pub)
	occ := []*scannerv1.Occurrence{{Location: location, Line: line, Symbol: symbol}}
	prefix := "ssh-" + slugID(symbol)
	algID := prefix + "-alg"
	keyID := prefix + "-pub"

	var (
		algName string
		algProp *scannerv1.AlgorithmProperties
		bits    *int32
	)

	if cp, ok := pub.(ssh.CryptoPublicKey); ok {
		algAsset, sz := x509PubKeyAlgAsset(algID, cp.CryptoPublicKey(), occ)
		algName = algAsset.Name
		algProp = algAsset.GetAlgorithm()
		bits = sz
	} else {
		algName = pub.Type()
		algProp = &scannerv1.AlgorithmProperties{Primitive: "signature"}
	}

	algAsset := &scannerv1.CryptoAsset{
		LocalId:     algID,
		Name:        algName,
		AssetType:   scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
		Properties:  &scannerv1.CryptoAsset_Algorithm{Algorithm: algProp},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	matAsset := &scannerv1.CryptoAsset{
		LocalId:   keyID,
		Name:      fmt.Sprintf("%s (%s)", symbol, algName),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:             "public-key",
				Id:               fp,
				State:            "active",
				Size:             bits,
				Format:           "OpenSSH",
				AlgorithmLocalId: algID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	return []*scannerv1.CryptoAsset{algAsset, matAsset}, []*scannerv1.AssetRelation{
		{FromLocalId: keyID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
	}
}

// DetectInlinePEM inspects a literal string for embedded certificates or private keys.
// Private key bytes are NEVER copied into the resulting CryptoAsset.
func DetectInlinePEM(val, location string, line uint32, symbol string) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	if strings.Contains(val, "BEGIN CERTIFICATE") {
		return ParseX509PEM(val, location, line, symbol)
	}
	if strings.Contains(val, "BEGIN ") && strings.Contains(val, "PRIVATE KEY") {
		format := "PEM"
		if strings.Contains(val, "OPENSSH PRIVATE KEY") {
			format = "OpenSSH"
		}
		asset := &scannerv1.CryptoAsset{
			LocalId:   "inline-priv-" + slugID(symbol),
			Name:      fmt.Sprintf("inline private key (%s)", symbol),
			AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
			Properties: &scannerv1.CryptoAsset_Material{
				Material: &scannerv1.RelatedCryptoMaterialProperties{
					Type:   "private-key",
					State:  "compromised",
					Format: format,
				},
			},
			Occurrences: []*scannerv1.Occurrence{{
				Location:          location,
				Line:              line,
				Symbol:            symbol,
				AdditionalContext: "hardcoded private key detected; material redacted",
			}},
			Confidence: scannerv1.Confidence_CONFIDENCE_HIGH,
			Attributes: map[string]string{
				"dirac:hardcoded-secret": "true",
			},
		}
		return []*scannerv1.CryptoAsset{asset}, nil
	}
	return nil, nil
}

func x509SigAlgAsset(id string, sa x509.SignatureAlgorithm, occ []*scannerv1.Occurrence) *scannerv1.CryptoAsset {
	ap := &scannerv1.AlgorithmProperties{
		Primitive:       "signature",
		CryptoFunctions: []string{"sign", "verify"},
	}
	name := sa.String()
	switch sa {
	case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA:
		ap.AlgorithmFamily = "RSASSA-PKCS1"
		ap.Padding = "pkcs1v15"
	case x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS:
		ap.AlgorithmFamily = "RSASSA-PSS"
		ap.Padding = "pss"
	case x509.ECDSAWithSHA256, x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		ap.AlgorithmFamily = "ECDSA"
	case x509.PureEd25519:
		ap.AlgorithmFamily = "EdDSA"
		ap.EllipticCurve = "Ed25519"
		name = "Ed25519"
	}
	return &scannerv1.CryptoAsset{
		LocalId:     id,
		Name:        name,
		AssetType:   scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
		Properties:  &scannerv1.CryptoAsset_Algorithm{Algorithm: ap},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
}

func x509PubKeyAlgAsset(id string, pub any, occ []*scannerv1.Occurrence) (*scannerv1.CryptoAsset, *int32) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		bits := int32(k.N.BitLen())
		return &scannerv1.CryptoAsset{
			LocalId:   id,
			Name:      fmt.Sprintf("RSA-%d", bits),
			AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
			Properties: &scannerv1.CryptoAsset_Algorithm{
				Algorithm: &scannerv1.AlgorithmProperties{
					Primitive:              "pke",
					AlgorithmFamily:        "RSA",
					ParameterSetIdentifier: fmt.Sprintf("%d", bits),
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		}, &bits
	case *ecdsa.PublicKey:
		curve := k.Curve.Params().Name
		bits := int32(k.Curve.Params().BitSize)
		return &scannerv1.CryptoAsset{
			LocalId:   id,
			Name:      fmt.Sprintf("ECDSA-%s", curve),
			AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
			Properties: &scannerv1.CryptoAsset_Algorithm{
				Algorithm: &scannerv1.AlgorithmProperties{
					Primitive:              "signature",
					AlgorithmFamily:        "ECDSA",
					ParameterSetIdentifier: fmt.Sprintf("%d", bits),
					EllipticCurve:          curve,
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		}, &bits
	case ed25519.PublicKey:
		bits := int32(256)
		return &scannerv1.CryptoAsset{
			LocalId:   id,
			Name:      "Ed25519",
			AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
			Properties: &scannerv1.CryptoAsset_Algorithm{
				Algorithm: &scannerv1.AlgorithmProperties{
					Primitive:       "signature",
					AlgorithmFamily: "EdDSA",
					EllipticCurve:   "Ed25519",
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		}, &bits
	default:
		return &scannerv1.CryptoAsset{
			LocalId:   id,
			Name:      "unknown-public-key",
			AssetType: scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
			Properties: &scannerv1.CryptoAsset_Algorithm{
				Algorithm: &scannerv1.AlgorithmProperties{Primitive: "other"},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_MEDIUM,
		}, nil
	}
}

func slugID(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('-')
		}
	}
	return strings.Trim(b.String(), "-")
}

func int32Ptr(v int32) *int32 { return &v }

// CheckJSONDepth scans JSON tokens to enforce a maximum object/array nesting
// depth before full unmarshaling (Threat T3 DoS guard).
func CheckJSONDepth(data []byte, maxDepth int) error {
	depth := 0
	inStr := false
	escaped := false
	for _, b := range data {
		if inStr {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
			} else if b == '"' {
				inStr = false
			}
			continue
		}
		switch b {
		case '"':
			inStr = true
		case '{', '[':
			depth++
			if depth > maxDepth {
				return fmt.Errorf("JSON nesting depth exceeds limit %d", maxDepth)
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return nil
}
