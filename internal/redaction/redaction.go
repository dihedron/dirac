// Package redaction provides defense-in-depth scrubbing to guarantee that raw
// private keys, passphrases, and secret material never enter CBOMs or logs.
package redaction

import (
	"regexp"
	"strings"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

const (
	// RedactedMarker replaces stripped sensitive material.
	RedactedMarker = "[REDACTED]"

	// MaxContextLength caps Occurrence.AdditionalContext length in bytes.
	MaxContextLength = 256
)

var (
	// Matches full PEM/OpenSSH/PGP private key blocks (multiline) or lone private-key headers/footers.
	rePrivateKeyBlock = regexp.MustCompile(`(?s)-----BEGIN[^\n\r]{0,64}PRIVATE KEY[^\n\r]{0,64}-----.*?-----END[^\n\r]{0,64}PRIVATE KEY[^\n\r]{0,64}-----`)
	rePrivateKeyHead  = regexp.MustCompile(`-----(?:BEGIN|END)[^\n\r]{0,64}PRIVATE KEY[^\n\r]{0,64}-----`)

	// Matches contiguous base64-like payloads > 128 chars (typical key/secret blobs).
	reLongBase64 = regexp.MustCompile(`[A-Za-z0-9+/=_-]{129,}`)

	// Matches inline key=value or key: value assignments for sensitive field names.
	reSecretAssign = regexp.MustCompile(`(?i)\b(password|passphrase|private_key|secret_key|secret|api_key|token|pkcs12)\s*[:=]\s*("[^"]*"|'[^']*'|\S+)`)
)

var sensitiveKeySubstrings = []string{
	"private_key",
	"privatekey",
	"secret",
	"password",
	"passphrase",
	"token",
	"pkcs12",
	"pfx",
	"key_material",
	"vault_ciphertext",
}

// IsSensitiveKey reports whether an attribute key name indicates secret data.
func IsSensitiveKey(key string) bool {
	lower := strings.ToLower(key)
	for _, sub := range sensitiveKeySubstrings {
		if strings.Contains(lower, sub) {
			return true
		}
	}
	return false
}

// ScrubText removes private key blocks, long base64 blobs, and inline secret
// assignments from arbitrary text.
func ScrubText(s string) string {
	if s == "" {
		return ""
	}
	out := rePrivateKeyBlock.ReplaceAllString(s, RedactedMarker)
	out = rePrivateKeyHead.ReplaceAllString(out, RedactedMarker)
	out = reSecretAssign.ReplaceAllString(out, "${1}="+RedactedMarker)
	out = reLongBase64.ReplaceAllString(out, RedactedMarker)
	return out
}

// ScrubContext scrubs text and truncates it to MaxContextLength bytes without
// splitting a UTF-8 rune.
func ScrubContext(s string) string {
	out := ScrubText(s)
	if len(out) <= MaxContextLength {
		return out
	}
	const ellipsis = "..."
	limit := MaxContextLength - len(ellipsis)
	// Walk back to a valid UTF-8 rune boundary.
	for limit > 0 && (out[limit]&0xc0) == 0x80 {
		limit--
	}
	return out[:limit] + ellipsis
}

// ScrubResponse applies defense-in-depth scrubbing in place to all assets,
// occurrences, attributes, and diagnostics in a ScanResponse.
func ScrubResponse(resp *scannerv1.ScanResponse) {
	if resp == nil {
		return
	}
	for _, asset := range resp.Assets {
		scrubAsset(asset)
	}
	for _, diag := range resp.Diagnostics {
		if diag == nil {
			continue
		}
		diag.Message = ScrubText(diag.Message)
		diag.Location = ScrubText(diag.Location)
	}
}

func scrubAsset(asset *scannerv1.CryptoAsset) {
	if asset == nil {
		return
	}
	asset.Name = ScrubText(asset.Name)
	asset.Oid = ScrubText(asset.Oid)

	switch p := asset.Properties.(type) {
	case *scannerv1.CryptoAsset_Certificate:
		if p.Certificate != nil {
			p.Certificate.SubjectName = ScrubText(p.Certificate.SubjectName)
			p.Certificate.IssuerName = ScrubText(p.Certificate.IssuerName)
		}
	case *scannerv1.CryptoAsset_Protocol:
		if p.Protocol != nil {
			p.Protocol.TlsServerName = ScrubText(p.Protocol.TlsServerName)
		}
	case *scannerv1.CryptoAsset_Material:
		if p.Material != nil {
			p.Material.Id = ScrubText(p.Material.Id)
			p.Material.SecuredByMechanism = ScrubText(p.Material.SecuredByMechanism)
		}
	}

	for _, occ := range asset.Occurrences {
		if occ == nil {
			continue
		}
		occ.Symbol = ScrubText(occ.Symbol)
		occ.AdditionalContext = ScrubContext(occ.AdditionalContext)
	}

	if len(asset.Attributes) > 0 {
		for k, v := range asset.Attributes {
			// Dirac's own flag: its name says secret, its value is not one.
			// Only the flag's one value passes, and only here: scanners still
			// treat an input attribute of this name as sensitive.
			if IsSensitiveKey(k) && (k != "dirac:hardcoded-secret" || v != "true") {
				delete(asset.Attributes, k)
				continue
			}
			asset.Attributes[k] = ScrubText(v)
		}
	}
}
