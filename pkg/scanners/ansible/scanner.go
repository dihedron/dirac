// Package ansible implements the pure-Go Ansible playbook, role, vars, Vault,
// ansible.cfg, and custom Python module cryptographic asset scanner.
package ansible

import (
	"bytes"
	"context"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
	"github.com/dihedron/dirac/pkg/scanners/terraformcommon"
	"gopkg.in/yaml.v3"
)

const maxYAMLAliasNodes = 128

var (
	reVaultHeader   = regexp.MustCompile(`\$ANSIBLE_VAULT;([0-9]+\.[0-9]+);([A-Za-z0-9_-]+)(?:;([A-Za-z0-9_.-]+))?`)
	rePasswordHash  = regexp.MustCompile(`password_hash\(\s*['"]([a-zA-Z0-9_-]+)['"]`)
	ansiblePathHint = []string{"roles/", "group_vars/", "host_vars/", "playbooks/", "tasks/", "handlers/"}
)

// Scanner implements pluginapi.Scanner for Ansible artifacts.
type Scanner struct {
	version string
}

// New constructs a new Ansible scanner.
func New(version string) *Scanner {
	if version == "" {
		version = "0.0.0"
	}
	return &Scanner{version: version}
}

// Describe returns static scanner metadata.
func (s *Scanner) Describe(_ context.Context, _ *scannerv1.DescribeRequest) (*scannerv1.DescribeResponse, error) {
	return &scannerv1.DescribeResponse{
		Id:                   "ansible",
		Name:                 "dirac-scanner-ansible",
		Version:              s.version,
		Description:          "Scans Ansible playbooks, roles, vars, Vault headers, ansible.cfg, and custom Python modules",
		Extensions:           []string{".yml", ".yaml", ".py"},
		FilenameGlobs:        []string{"ansible.cfg", "*vault*"},
		RequiresContentMatch: true,
		Capabilities:         []string{"yaml-ast", "ansible-vault", "ansible-cfg", "python-module-lexical"},
	}, nil
}

// Match disambiguates Ansible YAML, Vault, INI, and Python modules from
// Kubernetes manifests, GitHub Actions workflows, and plain Python scripts.
func (s *Scanner) Match(_ context.Context, req *scannerv1.MatchRequest) (*scannerv1.MatchResponse, error) {
	rel := strings.ToLower(req.GetRelativePath())
	base := path.Base(rel)
	sample := string(req.GetHeaderSample())

	if base == "ansible.cfg" {
		return &scannerv1.MatchResponse{Matched: true, Reason: "ansible.cfg"}, nil
	}
	if strings.Contains(sample, "$ANSIBLE_VAULT;") {
		return &scannerv1.MatchResponse{Matched: true, Reason: "ansible vault header"}, nil
	}

	if strings.HasSuffix(rel, ".py") {
		if strings.Contains(rel, "library/") || strings.Contains(rel, "plugins/modules/") ||
			strings.Contains(sample, "AnsibleModule") || strings.Contains(sample, "ansible.module_utils") ||
			strings.Contains(sample, "DOCUMENTATION =") {
			return &scannerv1.MatchResponse{Matched: true, Reason: "ansible python module"}, nil
		}
		return &scannerv1.MatchResponse{Matched: false, Reason: "non-ansible python file"}, nil
	}

	if strings.HasSuffix(rel, ".yml") || strings.HasSuffix(rel, ".yaml") {
		// Reject known non-Ansible YAML formats first.
		if strings.Contains(sample, "apiVersion:") && strings.Contains(sample, "kind:") {
			return &scannerv1.MatchResponse{Matched: false, Reason: "kubernetes manifest"}, nil
		}
		if strings.Contains(rel, ".github/workflows/") || (strings.Contains(sample, "\non:") && strings.Contains(sample, "\njobs:")) {
			return &scannerv1.MatchResponse{Matched: false, Reason: "github actions workflow"}, nil
		}
		// Ansible content signatures.
		if strings.Contains(sample, "!vault") ||
			strings.Contains(sample, "community.crypto.") ||
			strings.Contains(sample, "ansible.builtin.") ||
			strings.Contains(sample, "ansible.posix.") ||
			strings.Contains(sample, "amazon.aws.") ||
			strings.Contains(sample, "azure.azcollection.") ||
			strings.Contains(sample, "google.cloud.") {
			return &scannerv1.MatchResponse{Matched: true, Reason: "ansible module/vault signature"}, nil
		}
		if strings.Contains(sample, "hosts:") &&
			(strings.Contains(sample, "tasks:") || strings.Contains(sample, "roles:") || strings.Contains(sample, "pre_tasks:") || strings.Contains(sample, "post_tasks:")) {
			return &scannerv1.MatchResponse{Matched: true, Reason: "ansible playbook structure"}, nil
		}
		for _, hint := range ansiblePathHint {
			if strings.Contains(rel, hint) {
				return &scannerv1.MatchResponse{Matched: true, Reason: "ansible directory layout"}, nil
			}
		}
	}

	return &scannerv1.MatchResponse{Matched: false, Reason: "not recognized as ansible artifact"}, nil
}

// Health reports scanner readiness.
func (s *Scanner) Health(_ context.Context, _ *scannerv1.HealthRequest) (*scannerv1.HealthResponse, error) {
	return &scannerv1.HealthResponse{Healthy: true, Status: "ok"}, nil
}

// Scan inspects an Ansible YAML, Vault, INI, or Python module file.
func (s *Scanner) Scan(_ context.Context, req *scannerv1.ScanRequest) (*scannerv1.ScanResponse, error) {
	relPath := req.GetRelativePath()
	content := req.GetContent()
	lower := strings.ToLower(relPath)

	if path.Base(lower) == "ansible.cfg" {
		return scanAnsibleCfg(relPath, content), nil
	}
	if strings.HasSuffix(lower, ".py") {
		return scanPythonModule(relPath, content), nil
	}
	if bytes.HasPrefix(bytes.TrimSpace(content), []byte("$ANSIBLE_VAULT;")) {
		resp := &scannerv1.ScanResponse{}
		assets, rels := emitVaultAssets(string(bytes.TrimSpace(content)), relPath, 1, "ansible-vault-file")
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
		return resp, nil
	}

	return scanYAML(relPath, content), nil
}

func scanYAML(relPath string, content []byte) *scannerv1.ScanResponse {
	resp := &scannerv1.ScanResponse{}

	var doc yaml.Node
	if err := yaml.Unmarshal(content, &doc); err != nil {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_WARNING,
			Code:     "YAML_PARSE_ERROR",
			Message:  err.Error(),
			Location: relPath,
		})
		return resp
	}

	// Enforce alias count limit to mitigate YAML billion-laughs DoS (Threat T3).
	aliasCount := countAliases(&doc)
	if aliasCount > maxYAMLAliasNodes {
		resp.Diagnostics = append(resp.Diagnostics, &scannerv1.Diagnostic{
			Severity: scannerv1.Severity_SEVERITY_WARNING,
			Code:     "YAML_ALIAS_LIMIT",
			Message:  fmt.Sprintf("YAML alias count %d exceeds limit %d", aliasCount, maxYAMLAliasNodes),
			Location: relPath,
		})
		return resp
	}

	walkYAMLNode(&doc, relPath, resp)
	return resp
}

func countAliases(n *yaml.Node) int {
	if n == nil {
		return 0
	}
	c := 0
	if n.Kind == yaml.AliasNode {
		c = 1
	}
	for _, ch := range n.Content {
		c += countAliases(ch)
	}
	return c
}

func walkYAMLNode(n *yaml.Node, relPath string, resp *scannerv1.ScanResponse) {
	if n == nil {
		return
	}
	// Detect inline !vault tags anywhere in YAML.
	if n.Tag == "!vault" || (n.Kind == yaml.ScalarNode && strings.HasPrefix(strings.TrimSpace(n.Value), "$ANSIBLE_VAULT;")) {
		assets, rels := emitVaultAssets(n.Value, relPath, uint32(n.Line), "inline-vault")
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
		return
	}

	if n.Kind == yaml.MappingNode {
		taskName := ""
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == "name" && n.Content[i+1].Kind == yaml.ScalarNode {
				taskName = n.Content[i+1].Value
				break
			}
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			keyNode := n.Content[i]
			valNode := n.Content[i+1]
			key := keyNode.Value

			if handled := inspectAnsibleModule(key, taskName, valNode, relPath, uint32(keyNode.Line), resp); handled {
				continue
			}
			walkYAMLNode(valNode, relPath, resp)
		}
		return
	}

	for _, ch := range n.Content {
		walkYAMLNode(ch, relPath, resp)
	}
}

func inspectAnsibleModule(moduleKey, taskName string, valNode *yaml.Node, relPath string, line uint32, resp *scannerv1.ScanResponse) bool {
	if valNode == nil || valNode.Kind != yaml.MappingNode {
		return false
	}
	params := mappingToSafeMap(valNode)
	sym := moduleKey
	if taskName != "" {
		sym = fmt.Sprintf("%s (%s)", taskName, moduleKey)
	}
	occ := []*scannerv1.Occurrence{{Location: relPath, Line: line, Symbol: sym}}

	switch moduleKey {
	case "community.crypto.openssl_privatekey", "openssl_privatekey":
		addOpenSSLPrivateKey(params, occ, relPath, line, sym, resp)
		return true
	case "community.crypto.openssl_publickey", "openssl_publickey":
		resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
			LocalId:   fmt.Sprintf("ans-pub-%d", line),
			Name:      "OpenSSL public key",
			AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
			Properties: &scannerv1.CryptoAsset_Material{
				Material: &scannerv1.RelatedCryptoMaterialProperties{Type: "public-key", Format: strOr(params, "format", "PEM")},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		})
		return true
	case "community.crypto.openssl_csr", "openssl_csr":
		addOpenSSLCSR(params, occ, line, resp)
		return true
	case "community.crypto.x509_certificate", "community.crypto.openssl_certificate", "x509_certificate", "community.crypto.acme_certificate", "community.crypto.get_certificate":
		addX509Task(moduleKey, params, occ, line, resp)
		return true
	case "community.crypto.x509_crl":
		digest := strOr(params, "digest", "sha256")
		resp.Assets = append(resp.Assets, hashAsset(fmt.Sprintf("ans-crl-%d", line), digest, occ))
		return true
	case "community.crypto.openssl_pkcs12", "openssl_pkcs12":
		resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
			LocalId:   fmt.Sprintf("ans-p12-%d", line),
			Name:      "PKCS#12 bundle",
			AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
			Properties: &scannerv1.CryptoAsset_Material{
				Material: &scannerv1.RelatedCryptoMaterialProperties{Type: "key", Format: "PKCS12"},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		})
		return true
	case "community.crypto.openssh_keypair", "openssh_keypair":
		addOpenSSHKeypair(params, occ, line, resp)
		return true
	case "community.crypto.luks_device", "luks_device":
		addLUKSDevice(params, occ, line, resp)
		return true
	case "ansible.builtin.user", "user":
		addUserTask(params, valNode, occ, line, resp)
		return true
	case "ansible.posix.authorized_key", "authorized_key":
		if keyVal := strOr(params, "key", ""); keyVal != "" {
			assets, rels := terraformcommon.ParseSSHPublicKey(keyVal, relPath, line, sym)
			resp.Assets = append(resp.Assets, assets...)
			resp.Relations = append(resp.Relations, rels...)
		}
		return true
	case "ansible.builtin.uri", "uri", "ansible.builtin.get_url", "get_url":
		addURITask(params, occ, line, resp)
		return true
	case "amazon.aws.kms_key":
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type: "aws_kms_key", Address: sym, Location: relPath, Line: line, Attributes: params,
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
		return true
	case "amazon.aws.acm_certificate":
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type: "aws_acm_certificate", Address: sym, Location: relPath, Line: line, Attributes: params,
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
		return true
	case "azure.azcollection.azure_rm_keyvaultkey":
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type: "azurerm_key_vault_key", Address: sym, Location: relPath, Line: line, Attributes: params,
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
		return true
	case "google.cloud.gcp_kms_crypto_key":
		assets, rels := terraformcommon.MapResource(terraformcommon.ResourceInput{
			Type: "google_kms_crypto_key", Address: sym, Location: relPath, Line: line, Attributes: params,
		})
		resp.Assets = append(resp.Assets, assets...)
		resp.Relations = append(resp.Relations, rels...)
		return true
	}
	return false
}

func addOpenSSLPrivateKey(params map[string]any, occ []*scannerv1.Occurrence, _ string, line uint32, sym string, resp *scannerv1.ScanResponse) {
	kt := strings.ToUpper(strOr(params, "type", "RSA"))
	algID := fmt.Sprintf("ans-pkey-alg-%d", line)
	matID := fmt.Sprintf("ans-pkey-mat-%d", line)

	var (
		algAsset *scannerv1.CryptoAsset
		bits     int32
	)
	switch kt {
	case "ECC", "ECDSA":
		curve := normalizeCurveLabel(strOr(params, "curve", "secp256r1"))
		bits = curveBits(curve)
		algAsset = makeAlg(algID, "ECDSA-"+curve, "signature", "ECDSA", strconv.Itoa(int(bits)), curve, "", occ)
	case "ED25519":
		bits = 256
		algAsset = makeAlg(algID, "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", occ)
	case "ED448":
		bits = 448
		algAsset = makeAlg(algID, "Ed448", "signature", "EdDSA", "448", "Ed448", "", occ)
	case "X25519":
		bits = 256
		algAsset = makeAlg(algID, "X25519", "key-agree", "ECDH", "256", "X25519", "", occ)
	default:
		bits = int32(intOr(params, "size", 4096))
		algAsset = makeAlg(algID, fmt.Sprintf("RSA-%d", bits), "pke", "RSA", strconv.Itoa(int(bits)), "", "", occ)
	}

	mat := &scannerv1.CryptoAsset{
		LocalId:   matID,
		Name:      fmt.Sprintf("%s (private key)", sym),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:             "private-key",
				Size:             &bits,
				Format:           strOr(params, "format", "PEM"),
				AlgorithmLocalId: algID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	resp.Assets = append(resp.Assets, algAsset, mat)
	resp.Relations = append(resp.Relations, &scannerv1.AssetRelation{FromLocalId: matID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES})
}

func addOpenSSLCSR(params map[string]any, occ []*scannerv1.Occurrence, line uint32, resp *scannerv1.ScanResponse) {
	cn := strOr(params, "common_name", "openssl_csr")
	digest := strOr(params, "digest", "sha256")
	algID := fmt.Sprintf("ans-csr-dig-%d", line)
	csrID := fmt.Sprintf("ans-csr-%d", line)
	resp.Assets = append(resp.Assets,
		hashAsset(algID, digest, occ),
		&scannerv1.CryptoAsset{
			LocalId:   csrID,
			Name:      "CN=" + cn,
			AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
			Properties: &scannerv1.CryptoAsset_Material{
				Material: &scannerv1.RelatedCryptoMaterialProperties{
					Type:             "other",
					Format:           "CSR-PEM",
					AlgorithmLocalId: algID,
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		},
	)
	resp.Relations = append(resp.Relations, &scannerv1.AssetRelation{FromLocalId: csrID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES})
}

func addX509Task(moduleKey string, params map[string]any, occ []*scannerv1.Occurrence, line uint32, resp *scannerv1.ScanResponse) {
	digest := strOr(params, "selfsigned_digest", strOr(params, "ownca_digest", "sha256"))
	algID := fmt.Sprintf("ans-x509-alg-%d", line)
	certID := fmt.Sprintf("ans-x509-cert-%d", line)
	subj := strOr(params, "path", moduleKey)
	resp.Assets = append(resp.Assets,
		hashAsset(algID, digest, occ),
		&scannerv1.CryptoAsset{
			LocalId:   certID,
			Name:      subj,
			AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
			Properties: &scannerv1.CryptoAsset_Certificate{
				Certificate: &scannerv1.CertificateProperties{
					SubjectName:               subj,
					CertificateFormat:         "X.509",
					CertificateExtension:      "pem",
					SignatureAlgorithmLocalId: algID,
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		},
	)
	resp.Relations = append(resp.Relations, &scannerv1.AssetRelation{FromLocalId: certID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_SIGNED_BY})
}

func addOpenSSHKeypair(params map[string]any, occ []*scannerv1.Occurrence, line uint32, resp *scannerv1.ScanResponse) {
	kt := strings.ToLower(strOr(params, "type", "rsa"))
	algID := fmt.Sprintf("ans-ssh-alg-%d", line)
	matID := fmt.Sprintf("ans-ssh-mat-%d", line)
	var (
		alg  *scannerv1.CryptoAsset
		bits int32
	)
	switch kt {
	case "ed25519":
		bits = 256
		alg = makeAlg(algID, "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", occ)
	case "ecdsa":
		bits = int32(intOr(params, "size", 256))
		c := fmt.Sprintf("P-%d", bits)
		alg = makeAlg(algID, "ECDSA-"+c, "signature", "ECDSA", strconv.Itoa(int(bits)), c, "", occ)
	default:
		bits = int32(intOr(params, "size", 4096))
		alg = makeAlg(algID, fmt.Sprintf("RSA-%d", bits), "pke", "RSA", strconv.Itoa(int(bits)), "", "", occ)
	}
	resp.Assets = append(resp.Assets, alg, &scannerv1.CryptoAsset{
		LocalId:   matID,
		Name:      fmt.Sprintf("OpenSSH keypair (%s)", alg.Name),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:             "private-key",
				Size:             &bits,
				Format:           "OpenSSH",
				AlgorithmLocalId: algID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	})
}

func addLUKSDevice(params map[string]any, occ []*scannerv1.Occurrence, line uint32, resp *scannerv1.ScanResponse) {
	cipher := strings.ToLower(strOr(params, "cipher", "aes-xts-plain64"))
	keySize := intOr(params, "keysize", 256)
	hashName := strOr(params, "hash", "sha256")
	if strings.Contains(cipher, "aes") {
		algBits := keySize
		if strings.Contains(cipher, "xts") && keySize == 512 {
			algBits = 256 // AES-256-XTS uses two 256-bit keys
		}
		resp.Assets = append(resp.Assets, makeAlg(fmt.Sprintf("ans-luks-c-%d", line), fmt.Sprintf("AES-%d-XTS", algBits), "block-cipher", "AES", strconv.Itoa(algBits), "", "other", occ))
	}
	resp.Assets = append(resp.Assets, hashAsset(fmt.Sprintf("ans-luks-h-%d", line), hashName, occ))
}

func addUserTask(params map[string]any, valNode *yaml.Node, occ []*scannerv1.Occurrence, line uint32, resp *scannerv1.ScanResponse) {
	if gen, _ := params["generate_ssh_key"].(bool); gen {
		addOpenSSHKeypair(map[string]any{
			"type": strOr(params, "ssh_key_type", "rsa"),
			"size": intOr(params, "ssh_key_bits", 2048),
		}, occ, line, resp)
	}
	// Look for Jinja `password_hash('sha512')` on the raw password node without copying any secret literal.
	for i := 0; i+1 < len(valNode.Content); i += 2 {
		if valNode.Content[i].Value == "password" && valNode.Content[i+1].Kind == yaml.ScalarNode {
			if m := rePasswordHash.FindStringSubmatch(valNode.Content[i+1].Value); len(m) == 2 {
				resp.Assets = append(resp.Assets, hashAsset(fmt.Sprintf("ans-pwhash-%d", line), m[1], occ))
			}
		}
	}
}

func addURITask(params map[string]any, occ []*scannerv1.Occurrence, line uint32, resp *scannerv1.ScanResponse) {
	u := strings.ToLower(strOr(params, "url", ""))
	if !strings.HasPrefix(u, "https://") && params["client_cert"] == nil && params["validate_certs"] == nil {
		return
	}
	attrs := map[string]string{}
	if vc, ok := params["validate_certs"].(bool); ok && !vc {
		attrs["dirac:tls.validate_certs"] = "false"
	}
	resp.Assets = append(resp.Assets, &scannerv1.CryptoAsset{
		LocalId:   fmt.Sprintf("ans-tls-%d", line),
		Name:      "TLS",
		AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
		Properties: &scannerv1.CryptoAsset_Protocol{
			Protocol: &scannerv1.ProtocolProperties{Type: "tls"},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_MEDIUM,
		Attributes:  attrs,
	})
}

// emitVaultAssets records the Ansible Vault 1.1/1.2 cryptographic primitives
// (AES-256-CTR, HMAC-SHA256, PBKDF2-HMAC-SHA256) without ever copying ciphertext.
func emitVaultAssets(rawHeader, relPath string, line uint32, symbol string) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	m := reVaultHeader.FindStringSubmatch(rawHeader)
	ver := "1.1"
	cipher := "AES256"
	if len(m) >= 3 {
		ver = m[1]
		cipher = m[2]
	}
	occ := []*scannerv1.Occurrence{{
		Location:          relPath,
		Line:              line,
		Symbol:            symbol,
		AdditionalContext: fmt.Sprintf("Ansible Vault %s (%s)", ver, cipher),
	}}
	p := fmt.Sprintf("ans-vault-%d", line)
	aesID := p + "-aes"
	hmacID := p + "-hmac"
	kdfID := p + "-kdf"
	matID := p + "-ct"

	attrs := map[string]string{"dirac:ansible.vault_version": ver}
	aesAsset := makeAlg(aesID, "AES-256-CTR", "block-cipher", "AES", "256", "", "ctr", occ)
	aesAsset.Attributes = attrs
	hmacAsset := makeAlg(hmacID, "HMAC-SHA-256", "mac", "HMAC", "256", "", "", occ)
	hmacAsset.Attributes = attrs
	kdfAsset := makeAlg(kdfID, "PBKDF2-HMAC-SHA256", "kdf", "PBKDF2", "256", "", "", occ)
	kdfAsset.Attributes = attrs
	matAsset := &scannerv1.CryptoAsset{
		LocalId:   matID,
		Name:      "Ansible Vault ciphertext",
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:                      "ciphertext",
				SecuredByMechanism:        "Ansible-Vault",
				SecuredByAlgorithmLocalId: aesID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		Attributes:  attrs,
	}
	return []*scannerv1.CryptoAsset{aesAsset, hmacAsset, kdfAsset, matAsset}, []*scannerv1.AssetRelation{
		{FromLocalId: matID, ToLocalId: aesID, Type: scannerv1.RelationType_RELATION_TYPE_SECURED_BY},
		{FromLocalId: matID, ToLocalId: hmacID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
		{FromLocalId: matID, ToLocalId: kdfID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
	}
}

func mappingToSafeMap(n *yaml.Node) map[string]any {
	out := make(map[string]any)
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i].Value
		if terraformcommon.IsSensitiveAttr(k) {
			continue
		}
		out[k] = nodeToGo(n.Content[i+1])
	}
	return out
}

func nodeToGo(n *yaml.Node) any {
	if n == nil {
		return nil
	}
	switch n.Kind {
	case yaml.ScalarNode:
		if n.Tag == "!!bool" {
			return strings.EqualFold(n.Value, "true") || strings.EqualFold(n.Value, "yes")
		}
		if n.Tag == "!!int" {
			if iv, err := strconv.Atoi(n.Value); err == nil {
				return iv
			}
		}
		return n.Value
	case yaml.MappingNode:
		return mappingToSafeMap(n)
	case yaml.SequenceNode:
		var list []any
		for _, item := range n.Content {
			list = append(list, nodeToGo(item))
		}
		return list
	default:
		return nil
	}
}

func makeAlg(id, name, primitive, family, param, curve, mode string, occ []*scannerv1.Occurrence) *scannerv1.CryptoAsset {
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
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
}

func hashAsset(id, raw string, occ []*scannerv1.Occurrence) *scannerv1.CryptoAsset {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "md5":
		return makeAlg(id, "MD5", "hash", "MD5", "128", "", "", occ)
	case "sha1", "sha-1":
		return makeAlg(id, "SHA-1", "hash", "SHA-1", "160", "", "", occ)
	case "sha224", "sha-224":
		return makeAlg(id, "SHA-224", "hash", "SHA-2", "224", "", "", occ)
	case "sha384", "sha-384":
		return makeAlg(id, "SHA-384", "hash", "SHA-2", "384", "", "", occ)
	case "sha512", "sha-512", "sha512_crypt":
		return makeAlg(id, "SHA-512", "hash", "SHA-2", "512", "", "", occ)
	case "blowfish", "bcrypt":
		return makeAlg(id, "bcrypt", "kdf", "bcrypt", "", "", "", occ)
	default:
		return makeAlg(id, "SHA-256", "hash", "SHA-2", "256", "", "", occ)
	}
}

func normalizeCurveLabel(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "secp384r1", "p-384", "p384":
		return "P-384"
	case "secp521r1", "p-521", "p521":
		return "P-521"
	case "secp224r1", "p-224", "p224":
		return "P-224"
	case "secp256k1":
		return "secp256k1"
	default:
		return "P-256"
	}
}

func curveBits(curve string) int32 {
	switch curve {
	case "P-224":
		return 224
	case "P-384":
		return 384
	case "P-521":
		return 521
	default:
		return 256
	}
}

func strOr(m map[string]any, key, def string) string {
	if v, ok := m[key]; ok && v != nil {
		if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
			return s
		}
	}
	return def
}

// intOr reads a size parameter. It comes from the scanned file, so a value
// that is no plausible key size (and might not fit an int32) gives def.
func intOr(m map[string]any, key string, def int) int {
	var n int
	switch t := m[key].(type) {
	case int:
		n = t
	case string:
		n, _ = strconv.Atoi(t)
	}
	if n <= 0 || n > 1<<20 {
		return def
	}
	return n
}
