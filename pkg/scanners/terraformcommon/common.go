package terraformcommon

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/dihedron/dirac/pkg/pluginapi/scannerv1"
)

// ResourceInput is a format-neutral representation of a Terraform resource
// extracted from HCL, Plan JSON, or State JSON.
type ResourceInput struct {
	Type            string
	Address         string
	Location        string
	Line            uint32
	Offset          uint32
	Attributes      map[string]any
	ExtraAttrs      map[string]string
	UnresolvedAttrs map[string]string
}

type tlsPolicyInfo struct {
	version      string
	cipherSuites []string
}

var awsTLSPolicies = map[string]tlsPolicyInfo{
	"ELBSecurityPolicy-TLS13-1-2-2021-06":     {version: "1.3", cipherSuites: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}},
	"ELBSecurityPolicy-TLS13-1-3-2021-06":     {version: "1.3", cipherSuites: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_CHACHA20_POLY1305_SHA256"}},
	"ELBSecurityPolicy-TLS13-1-2-Res-2021-06": {version: "1.3", cipherSuites: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}},
	"ELBSecurityPolicy-FS-1-2-Res-2020-10":    {version: "1.2", cipherSuites: []string{"TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}},
	"ELBSecurityPolicy-2016-08":               {version: "1.0", cipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_RSA_WITH_AES_128_CBC_SHA"}},
	"TLSv1.2_2021":                            {version: "1.2", cipherSuites: []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}},
	"TLSv1.2_2019":                            {version: "1.2", cipherSuites: []string{"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"}},
	"TLS_1_2":                                 {version: "1.2"},
	"TLS_1_3":                                 {version: "1.3"},
	"Policy-Min-TLS-1-2-2019-07":              {version: "1.2"},
	"Policy-Min-TLS-1-2-PFS-2023-10":          {version: "1.2"},
}

// MapResource converts a Terraform resource into normalized CryptoAssets and relations.
func MapResource(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	var (
		assets []*scannerv1.CryptoAsset
		rels   []*scannerv1.AssetRelation
	)

	switch in.Type {
	case "tls_private_key":
		assets, rels = mapTLSPrivateKey(in)
	case "tls_self_signed_cert", "tls_locally_signed_cert", "tls_cert_request":
		assets, rels = mapTLSCert(in)
	case "aws_kms_key":
		assets, rels = mapAWSKMSKey(in)
	case "aws_acm_certificate":
		assets, rels = mapAWSACMCert(in)
	case "aws_lb_listener", "aws_alb_listener", "aws_cloudfront_distribution", "aws_api_gateway_domain_name", "aws_opensearch_domain", "aws_elasticsearch_domain":
		assets, rels = mapAWSTLSPolicy(in)
	case "aws_s3_bucket_server_side_encryption_configuration", "aws_ebs_volume", "aws_rds_cluster", "aws_db_instance", "aws_dynamodb_table":
		assets, rels = mapAWSEncryptionAtRest(in)
	case "aws_key_pair":
		assets, rels = mapSSHKeyPair(in)
	case "azurerm_key_vault_key":
		assets, rels = mapAzureKeyVaultKey(in)
	case "azurerm_key_vault_certificate":
		assets, rels = mapAzureKeyVaultCert(in)
	case "azurerm_application_gateway", "azurerm_storage_account", "azurerm_app_service", "azurerm_linux_web_app":
		assets, rels = mapAzureTLS(in)
	case "google_kms_crypto_key":
		assets, rels = mapGCPKMSKey(in)
	case "google_compute_ssl_policy":
		assets, rels = mapGCPSSLPolicy(in)
	case "google_certificate_manager_certificate":
		assets, rels = mapGCPCert(in)
	case "vault_transit_secret_backend_key":
		assets, rels = mapVaultTransitKey(in)
	case "vault_pki_secret_backend_role", "vault_pki_secret_backend_root_cert":
		assets, rels = mapVaultPKI(in)
	}

	// Attach resource metadata and any extra attributes (e.g. dirac:tf.action).
	for _, a := range assets {
		if a.Attributes == nil {
			a.Attributes = make(map[string]string)
		}
		if in.Address != "" {
			a.Attributes["dirac:resource"] = in.Address
		}
		for k, v := range in.ExtraAttrs {
			a.Attributes[k] = v
		}
		if len(in.UnresolvedAttrs) > 0 && a.Confidence == scannerv1.Confidence_CONFIDENCE_HIGH {
			a.Confidence = scannerv1.Confidence_CONFIDENCE_LOW
			for _, occ := range a.Occurrences {
				if occ.AdditionalContext == "" {
					occ.AdditionalContext = "contains unresolved Terraform expression"
				}
			}
		}
	}
	return assets, rels
}

func baseOccurrence(in ResourceInput, ctx string) []*scannerv1.Occurrence {
	return []*scannerv1.Occurrence{{
		Location:          in.Location,
		Line:              in.Line,
		Offset:            in.Offset,
		Symbol:            in.Address,
		AdditionalContext: ctx,
	}}
}

func mapTLSPrivateKey(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	alg := strings.ToUpper(getString(in.Attributes, "algorithm"))
	if alg == "" {
		alg = "RSA"
	}
	prefix := "tf-" + slugID(in.Address)
	algID := prefix + "-alg"
	privID := prefix + "-priv"
	pubID := prefix + "-pub"
	occ := baseOccurrence(in, fmt.Sprintf("tls_private_key algorithm=%s", alg))

	var (
		algName string
		ap      *scannerv1.AlgorithmProperties
		bits    int32
	)
	switch alg {
	case "RSA":
		bits = int32(getInt(in.Attributes, "rsa_bits", 2048))
		algName = fmt.Sprintf("RSA-%d", bits)
		ap = &scannerv1.AlgorithmProperties{
			Primitive:              "pke",
			AlgorithmFamily:        "RSA",
			ParameterSetIdentifier: strconv.Itoa(int(bits)),
			CryptoFunctions:        []string{"keygen"},
		}
	case "ECDSA":
		curve := normalizeTFCurve(getString(in.Attributes, "ecdsa_curve"))
		if curve == "" {
			curve = "P-224"
		}
		bits = CurveBitSize(curve)
		algName = fmt.Sprintf("ECDSA-%s", curve)
		ap = &scannerv1.AlgorithmProperties{
			Primitive:              "signature",
			AlgorithmFamily:        "ECDSA",
			ParameterSetIdentifier: strconv.Itoa(int(bits)),
			EllipticCurve:          curve,
			CryptoFunctions:        []string{"keygen"},
		}
	case "ED25519":
		bits = 256
		algName = "Ed25519"
		ap = &scannerv1.AlgorithmProperties{
			Primitive:       "signature",
			AlgorithmFamily: "EdDSA",
			EllipticCurve:   "Ed25519",
			CryptoFunctions: []string{"keygen"},
		}
	default:
		algName = alg
		ap = &scannerv1.AlgorithmProperties{Primitive: "other", CryptoFunctions: []string{"keygen"}}
	}

	algAsset := &scannerv1.CryptoAsset{
		LocalId:     algID,
		Name:        algName,
		AssetType:   scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
		Properties:  &scannerv1.CryptoAsset_Algorithm{Algorithm: ap},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}

	privMat := &scannerv1.CryptoAsset{
		LocalId:   privID,
		Name:      fmt.Sprintf("%s (private key)", in.Address),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:             "private-key",
				State:            "active",
				Size:             int32Ptr(bits),
				Format:           "PEM",
				AlgorithmLocalId: algID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}

	assets := []*scannerv1.CryptoAsset{algAsset, privMat}
	rels := []*scannerv1.AssetRelation{
		{FromLocalId: privID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
	}

	// If OpenSSH public key is present (state/plan), parse non-secret public metadata.
	if pubSSH := getString(in.Attributes, "public_key_openssh"); pubSSH != "" {
		if pubAssets, pubRels := ParseSSHPublicKey(pubSSH, in.Location, in.Line, in.Address); len(pubAssets) > 0 {
			assets = append(assets, pubAssets...)
			rels = append(rels, pubRels...)
			return assets, rels
		}
	}

	pubMat := &scannerv1.CryptoAsset{
		LocalId:   pubID,
		Name:      fmt.Sprintf("%s (public key)", in.Address),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:             "public-key",
				State:            "active",
				Size:             int32Ptr(bits),
				Format:           "PEM",
				AlgorithmLocalId: algID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	assets = append(assets, pubMat)
	rels = append(rels, &scannerv1.AssetRelation{FromLocalId: pubID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES})
	return assets, rels
}

func mapTLSCert(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	if certPEM := getString(in.Attributes, "cert_pem"); certPEM != "" {
		if assets, rels := ParseX509PEM(certPEM, in.Location, in.Line, in.Address); len(assets) > 0 {
			return assets, rels
		}
	}
	occ := baseOccurrence(in, in.Type)
	cn := getNestedString(in.Attributes, "subject", "common_name")
	if cn == "" {
		cn = in.Address
	} else {
		cn = "CN=" + cn
	}
	if in.Type == "tls_cert_request" {
		return []*scannerv1.CryptoAsset{{
			LocalId:   "tf-" + slugID(in.Address),
			Name:      cn,
			AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
			Properties: &scannerv1.CryptoAsset_Material{
				Material: &scannerv1.RelatedCryptoMaterialProperties{
					Type:   "other",
					Format: "CSR-PEM",
				},
			},
			Occurrences: occ,
			Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		}}, nil
	}
	return []*scannerv1.CryptoAsset{{
		LocalId:   "tf-" + slugID(in.Address),
		Name:      cn,
		AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
		Properties: &scannerv1.CryptoAsset_Certificate{
			Certificate: &scannerv1.CertificateProperties{
				SubjectName:          cn,
				CertificateFormat:    "X.509",
				CertificateExtension: "pem",
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}}, nil
}

func mapAWSKMSKey(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	spec := strings.ToUpper(getString(in.Attributes, "customer_master_key_spec"))
	if spec == "" {
		spec = strings.ToUpper(getString(in.Attributes, "key_spec"))
	}
	if spec == "" {
		spec = "SYMMETRIC_DEFAULT"
	}
	usage := strings.ToUpper(getString(in.Attributes, "key_usage"))
	arn := getString(in.Attributes, "arn")
	if arn == "" {
		arn = getString(in.Attributes, "key_id")
	}

	prefix := "tf-" + slugID(in.Address)
	algID := prefix + "-alg"
	matID := prefix + "-key"
	occ := baseOccurrence(in, fmt.Sprintf("aws_kms_key key_spec=%s", spec))

	algName, ap, keyType, bits := mapAWSKMSSpec(spec, usage)
	algAsset := &scannerv1.CryptoAsset{
		LocalId:     algID,
		Name:        algName,
		AssetType:   scannerv1.AssetType_ASSET_TYPE_ALGORITHM,
		Properties:  &scannerv1.CryptoAsset_Algorithm{Algorithm: ap},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	matAsset := &scannerv1.CryptoAsset{
		LocalId:   matID,
		Name:      fmt.Sprintf("%s (%s)", in.Address, algName),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:               keyType,
				Id:                 arn,
				State:              "active",
				Size:               bits,
				AlgorithmLocalId:   algID,
				SecuredByMechanism: "AWS-KMS",
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	return []*scannerv1.CryptoAsset{algAsset, matAsset}, []*scannerv1.AssetRelation{
		{FromLocalId: matID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
	}
}

func mapAWSKMSSpec(spec, usage string) (string, *scannerv1.AlgorithmProperties, string, *int32) {
	fns := []string{"encrypt", "decrypt"}
	switch usage {
	case "SIGN_VERIFY":
		fns = []string{"sign", "verify"}
	case "GENERATE_VERIFY_MAC":
		fns = []string{"tag", "verify"}
	}
	switch spec {
	case "SYMMETRIC_DEFAULT":
		return "AES-256-GCM", &scannerv1.AlgorithmProperties{
			Primitive: "ae", AlgorithmFamily: "AES", ParameterSetIdentifier: "256", Mode: "gcm",
			ExecutionEnvironment: "hardware", CryptoFunctions: fns,
		}, "secret-key", int32Ptr(256)
	case "RSA_2048", "RSA_3072", "RSA_4096":
		sz := strings.TrimPrefix(spec, "RSA_")
		n, _ := strconv.Atoi(sz)
		return "RSA-" + sz, &scannerv1.AlgorithmProperties{
			Primitive: "pke", AlgorithmFamily: "RSA", ParameterSetIdentifier: sz,
			ExecutionEnvironment: "hardware", CryptoFunctions: fns,
		}, "key", int32Ptr(int32(n))
	case "ECC_NIST_P256", "ECC_NIST_P384", "ECC_NIST_P521":
		c := "P-" + strings.TrimPrefix(spec, "ECC_NIST_P")
		b := CurveBitSize(c)
		return "ECDSA-" + c, &scannerv1.AlgorithmProperties{
			Primitive: "signature", AlgorithmFamily: "ECDSA", ParameterSetIdentifier: strconv.Itoa(int(b)),
			EllipticCurve: c, ExecutionEnvironment: "hardware-hsm", CryptoFunctions: fns,
		}, "key", int32Ptr(b)
	case "ECC_SECG_P256K1":
		return "ECDSA-secp256k1", &scannerv1.AlgorithmProperties{
			Primitive: "signature", AlgorithmFamily: "ECDSA", ParameterSetIdentifier: "256",
			EllipticCurve: "secp256k1", ExecutionEnvironment: "hardware-hsm", CryptoFunctions: fns,
		}, "key", int32Ptr(256)
	case "HMAC_224", "HMAC_256", "HMAC_384", "HMAC_512":
		sz := strings.TrimPrefix(spec, "HMAC_")
		n, _ := strconv.Atoi(sz)
		return "HMAC-SHA-" + sz, &scannerv1.AlgorithmProperties{
			Primitive: "mac", AlgorithmFamily: "HMAC", ParameterSetIdentifier: sz,
			ExecutionEnvironment: "hardware", CryptoFunctions: []string{"tag", "verify"},
		}, "secret-key", int32Ptr(int32(n))
	case "ML_DSA_44", "ML_DSA_65", "ML_DSA_87":
		sz := strings.TrimPrefix(spec, "ML_DSA_")
		return "ML-DSA-" + sz, &scannerv1.AlgorithmProperties{
			Primitive: "signature", AlgorithmFamily: "ML-DSA", ParameterSetIdentifier: sz,
			ExecutionEnvironment: "hardware", CryptoFunctions: []string{"sign", "verify"},
		}, "key", nil
	default:
		return spec, &scannerv1.AlgorithmProperties{Primitive: "other", ExecutionEnvironment: "hardware"}, "key", nil
	}
}

func mapAWSACMCert(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	if body := getString(in.Attributes, "certificate_body"); body != "" {
		if assets, rels := ParseX509PEM(body, in.Location, in.Line, in.Address); len(assets) > 0 {
			return assets, rels
		}
	}
	keyAlg := getString(in.Attributes, "key_algorithm")
	if keyAlg == "" {
		keyAlg = "RSA_2048"
	}
	domain := getString(in.Attributes, "domain_name")
	if domain == "" {
		domain = in.Address
	} else {
		domain = "CN=" + domain
	}
	occ := baseOccurrence(in, fmt.Sprintf("aws_acm_certificate key_algorithm=%s", keyAlg))
	prefix := "tf-" + slugID(in.Address)
	algID := prefix + "-alg"
	certID := prefix + "-cert"

	var algAsset *scannerv1.CryptoAsset
	switch strings.ToUpper(keyAlg) {
	case "EC_PRIME256V1":
		algAsset = simpleAlg(algID, "ECDSA-P-256", "signature", "ECDSA", "256", "P-256", "", occ)
	case "EC_SECP384R1":
		algAsset = simpleAlg(algID, "ECDSA-P-384", "signature", "ECDSA", "384", "P-384", "", occ)
	case "EC_SECP521R1":
		algAsset = simpleAlg(algID, "ECDSA-P-521", "signature", "ECDSA", "521", "P-521", "", occ)
	default:
		bits := strings.TrimPrefix(strings.ToUpper(keyAlg), "RSA_")
		if bits == "" || bits == strings.ToUpper(keyAlg) {
			bits = "2048"
		}
		algAsset = simpleAlg(algID, "RSA-"+bits, "pke", "RSA", bits, "", "", occ)
	}

	certAsset := &scannerv1.CryptoAsset{
		LocalId:   certID,
		Name:      domain,
		AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
		Properties: &scannerv1.CryptoAsset_Certificate{
			Certificate: &scannerv1.CertificateProperties{
				SubjectName:               domain,
				CertificateFormat:         "X.509",
				SignatureAlgorithmLocalId: algID,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	return []*scannerv1.CryptoAsset{algAsset, certAsset}, []*scannerv1.AssetRelation{
		{FromLocalId: certID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
	}
}

func mapAWSTLSPolicy(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	policy := firstNonEmpty(
		getString(in.Attributes, "ssl_policy"),
		getString(in.Attributes, "security_policy"),
		getString(in.Attributes, "minimum_protocol_version"),
		getString(in.Attributes, "tls_security_policy"),
		getNestedString(in.Attributes, "viewer_certificate", "minimum_protocol_version"),
		getNestedString(in.Attributes, "domain_endpoint_options", "tls_security_policy"),
	)
	if policy == "" {
		return nil, nil
	}
	info, ok := awsTLSPolicies[policy]
	if !ok {
		info = tlsPolicyInfo{version: inferTLSVersion(policy)}
	}
	occ := baseOccurrence(in, fmt.Sprintf("TLS policy=%s", policy))
	var suites []*scannerv1.CipherSuite
	for _, s := range info.cipherSuites {
		suites = append(suites, &scannerv1.CipherSuite{Name: s})
	}
	proto := &scannerv1.CryptoAsset{
		LocalId:   "tf-" + slugID(in.Address) + "-tls",
		Name:      "TLS " + info.version,
		AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
		Properties: &scannerv1.CryptoAsset_Protocol{
			Protocol: &scannerv1.ProtocolProperties{
				Type:         "tls",
				Version:      info.version,
				CipherSuites: suites,
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
		Attributes:  map[string]string{"dirac:aws.tls_policy": policy},
	}
	return []*scannerv1.CryptoAsset{proto}, nil
}

func mapAWSEncryptionAtRest(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	sse := firstNonEmpty(
		getString(in.Attributes, "sse_algorithm"),
		getNestedString(in.Attributes, "rule", "apply_server_side_encryption_by_default", "sse_algorithm"),
	)
	encrypted := getBool(in.Attributes, "encrypted") || getBool(in.Attributes, "storage_encrypted") || getNestedBool(in.Attributes, "server_side_encryption", "enabled")
	kmsKey := firstNonEmpty(getString(in.Attributes, "kms_key_id"), getString(in.Attributes, "kms_key_arn"), getString(in.Attributes, "kms_master_key_id"))

	if sse == "" && !encrypted && kmsKey == "" {
		return nil, nil
	}
	occ := baseOccurrence(in, fmt.Sprintf("%s encryption at rest", in.Type))
	mode := ""
	name := "AES-256"
	prim := "block-cipher"
	if strings.Contains(strings.ToLower(sse), "kms") || kmsKey != "" {
		name = "AES-256-GCM"
		mode = "gcm"
		prim = "ae"
	}
	return []*scannerv1.CryptoAsset{
		simpleAlg("tf-"+slugID(in.Address)+"-ear", name, prim, "AES", "256", "", mode, occ),
	}, nil
}

func mapSSHKeyPair(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	pub := getString(in.Attributes, "public_key")
	if pub == "" {
		return nil, nil
	}
	return ParseSSHPublicKey(pub, in.Location, in.Line, in.Address)
}

func mapAzureKeyVaultKey(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	kt := strings.ToUpper(getString(in.Attributes, "key_type"))
	if kt == "" {
		return nil, nil
	}
	execEnv := "software-plain-ram"
	if strings.HasSuffix(kt, "-HSM") {
		execEnv = "hardware"
	}
	occ := baseOccurrence(in, fmt.Sprintf("azurerm_key_vault_key key_type=%s", kt))
	prefix := "tf-" + slugID(in.Address)
	algID := prefix + "-alg"
	matID := prefix + "-key"

	var algAsset *scannerv1.CryptoAsset
	var bits int32
	if strings.HasPrefix(kt, "EC") {
		curve := normalizeTFCurve(getString(in.Attributes, "curve"))
		if curve == "" {
			curve = "P-256"
		}
		bits = CurveBitSize(curve)
		algAsset = simpleAlg(algID, "ECDSA-"+curve, "signature", "ECDSA", strconv.Itoa(int(bits)), curve, "", occ)
	} else {
		bits = int32(getInt(in.Attributes, "key_size", 2048))
		algAsset = simpleAlg(algID, fmt.Sprintf("RSA-%d", bits), "pke", "RSA", strconv.Itoa(int(bits)), "", "", occ)
	}
	algAsset.GetAlgorithm().ExecutionEnvironment = execEnv
	mat := &scannerv1.CryptoAsset{
		LocalId:   matID,
		Name:      fmt.Sprintf("%s (%s)", in.Address, algAsset.Name),
		AssetType: scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL,
		Properties: &scannerv1.CryptoAsset_Material{
			Material: &scannerv1.RelatedCryptoMaterialProperties{
				Type:               "key",
				State:              "active",
				Size:               int32Ptr(bits),
				AlgorithmLocalId:   algID,
				SecuredByMechanism: "Azure-KeyVault",
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}
	return []*scannerv1.CryptoAsset{algAsset, mat}, []*scannerv1.AssetRelation{
		{FromLocalId: matID, ToLocalId: algID, Type: scannerv1.RelationType_RELATION_TYPE_USES},
	}
}

func mapAzureKeyVaultCert(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	subj := getNestedString(in.Attributes, "certificate_policy", "x509_certificate_properties", "subject")
	if subj == "" {
		subj = in.Address
	}
	occ := baseOccurrence(in, "azurerm_key_vault_certificate")
	return []*scannerv1.CryptoAsset{{
		LocalId:   "tf-" + slugID(in.Address) + "-cert",
		Name:      subj,
		AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
		Properties: &scannerv1.CryptoAsset_Certificate{
			Certificate: &scannerv1.CertificateProperties{
				SubjectName:       subj,
				CertificateFormat: "X.509",
			},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}}, nil
}

func mapAzureTLS(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	raw := firstNonEmpty(
		getString(in.Attributes, "min_tls_version"),
		getNestedString(in.Attributes, "ssl_policy", "min_protocol_version"),
		getNestedString(in.Attributes, "site_config", "minimum_tls_version"),
	)
	if raw == "" {
		return nil, nil
	}
	ver := inferTLSVersion(raw)
	occ := baseOccurrence(in, fmt.Sprintf("min_tls_version=%s", raw))
	return []*scannerv1.CryptoAsset{{
		LocalId:   "tf-" + slugID(in.Address) + "-tls",
		Name:      "TLS " + ver,
		AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
		Properties: &scannerv1.CryptoAsset_Protocol{
			Protocol: &scannerv1.ProtocolProperties{Type: "tls", Version: ver},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}}, nil
}

func mapGCPKMSKey(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	alg := strings.ToUpper(firstNonEmpty(
		getString(in.Attributes, "algorithm"),
		getNestedString(in.Attributes, "version_template", "algorithm"),
	))
	if alg == "" {
		alg = "GOOGLE_SYMMETRIC_ENCRYPTION"
	}
	occ := baseOccurrence(in, fmt.Sprintf("google_kms_crypto_key algorithm=%s", alg))
	id := "tf-" + slugID(in.Address) + "-alg"

	switch {
	case alg == "GOOGLE_SYMMETRIC_ENCRYPTION":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "AES-256-GCM", "ae", "AES", "256", "", "gcm", occ)}, nil
	case strings.HasPrefix(alg, "RSA_SIGN_PSS_"):
		bits := extractRSABits(alg)
		a := simpleAlg(id, "RSA-"+bits, "signature", "RSASSA-PSS", bits, "", "", occ)
		a.GetAlgorithm().Padding = "pss"
		return []*scannerv1.CryptoAsset{a}, nil
	case strings.HasPrefix(alg, "RSA_SIGN_PKCS1_"):
		bits := extractRSABits(alg)
		a := simpleAlg(id, "RSA-"+bits, "signature", "RSASSA-PKCS1", bits, "", "", occ)
		a.GetAlgorithm().Padding = "pkcs1v15"
		return []*scannerv1.CryptoAsset{a}, nil
	case strings.HasPrefix(alg, "RSA_DECRYPT_OAEP_"):
		bits := extractRSABits(alg)
		a := simpleAlg(id, "RSA-"+bits, "pke", "RSAES-OAEP", bits, "", "", occ)
		a.GetAlgorithm().Padding = "oaep"
		return []*scannerv1.CryptoAsset{a}, nil
	case strings.HasPrefix(alg, "EC_SIGN_P256"):
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ECDSA-P-256", "signature", "ECDSA", "256", "P-256", "", occ)}, nil
	case strings.HasPrefix(alg, "EC_SIGN_P384"):
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ECDSA-P-384", "signature", "ECDSA", "384", "P-384", "", occ)}, nil
	case strings.HasPrefix(alg, "HMAC_SHA256"):
		return []*scannerv1.CryptoAsset{simpleAlg(id, "HMAC-SHA-256", "mac", "HMAC", "256", "", "", occ)}, nil
	default:
		return []*scannerv1.CryptoAsset{simpleAlg(id, alg, "other", "", "", "", "", occ)}, nil
	}
}

func mapGCPSSLPolicy(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	raw := getString(in.Attributes, "min_tls_version")
	if raw == "" {
		raw = "TLS_1_0"
	}
	ver := inferTLSVersion(raw)
	occ := baseOccurrence(in, fmt.Sprintf("google_compute_ssl_policy min_tls_version=%s", raw))
	return []*scannerv1.CryptoAsset{{
		LocalId:   "tf-" + slugID(in.Address) + "-tls",
		Name:      "TLS " + ver,
		AssetType: scannerv1.AssetType_ASSET_TYPE_PROTOCOL,
		Properties: &scannerv1.CryptoAsset_Protocol{
			Protocol: &scannerv1.ProtocolProperties{Type: "tls", Version: ver},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}}, nil
}

func mapGCPCert(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	if pemCert := getNestedString(in.Attributes, "self_managed", "pem_certificate"); pemCert != "" {
		if assets, rels := ParseX509PEM(pemCert, in.Location, in.Line, in.Address); len(assets) > 0 {
			return assets, rels
		}
	}
	occ := baseOccurrence(in, "google_certificate_manager_certificate")
	return []*scannerv1.CryptoAsset{{
		LocalId:   "tf-" + slugID(in.Address) + "-cert",
		Name:      in.Address,
		AssetType: scannerv1.AssetType_ASSET_TYPE_CERTIFICATE,
		Properties: &scannerv1.CryptoAsset_Certificate{
			Certificate: &scannerv1.CertificateProperties{SubjectName: in.Address, CertificateFormat: "X.509"},
		},
		Occurrences: occ,
		Confidence:  scannerv1.Confidence_CONFIDENCE_HIGH,
	}}, nil
}

func mapVaultTransitKey(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	kt := strings.ToLower(getString(in.Attributes, "type"))
	if kt == "" {
		kt = "aes256-gcm96"
	}
	occ := baseOccurrence(in, fmt.Sprintf("vault_transit_secret_backend_key type=%s", kt))
	id := "tf-" + slugID(in.Address) + "-alg"
	switch kt {
	case "aes128-gcm96":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "AES-128-GCM", "ae", "AES", "128", "", "gcm", occ)}, nil
	case "aes256-gcm96":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "AES-256-GCM", "ae", "AES", "256", "", "gcm", occ)}, nil
	case "chacha20-poly1305":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ChaCha20-Poly1305", "ae", "ChaCha20", "256", "", "", occ)}, nil
	case "ed25519":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", occ)}, nil
	case "ecdsa-p256":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ECDSA-P-256", "signature", "ECDSA", "256", "P-256", "", occ)}, nil
	case "ecdsa-p384":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ECDSA-P-384", "signature", "ECDSA", "384", "P-384", "", occ)}, nil
	case "ecdsa-p521":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ECDSA-P-521", "signature", "ECDSA", "521", "P-521", "", occ)}, nil
	case "rsa-2048", "rsa-3072", "rsa-4096":
		bits := strings.TrimPrefix(kt, "rsa-")
		return []*scannerv1.CryptoAsset{simpleAlg(id, "RSA-"+bits, "pke", "RSA", bits, "", "", occ)}, nil
	case "hmac":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "HMAC-SHA-256", "mac", "HMAC", "256", "", "", occ)}, nil
	default:
		return []*scannerv1.CryptoAsset{simpleAlg(id, kt, "other", "", "", "", "", occ)}, nil
	}
}

func mapVaultPKI(in ResourceInput) ([]*scannerv1.CryptoAsset, []*scannerv1.AssetRelation) {
	kt := strings.ToLower(getString(in.Attributes, "key_type"))
	if kt == "" {
		kt = "rsa"
	}
	bits := getInt(in.Attributes, "key_bits", 2048)
	occ := baseOccurrence(in, fmt.Sprintf("%s key_type=%s key_bits=%d", in.Type, kt, bits))
	id := "tf-" + slugID(in.Address) + "-alg"
	switch kt {
	case "ec":
		curve := fmt.Sprintf("P-%d", bits)
		if bits != 224 && bits != 256 && bits != 384 && bits != 521 {
			curve = "P-256"
			bits = 256
		}
		return []*scannerv1.CryptoAsset{simpleAlg(id, "ECDSA-"+curve, "signature", "ECDSA", strconv.Itoa(bits), curve, "", occ)}, nil
	case "ed25519":
		return []*scannerv1.CryptoAsset{simpleAlg(id, "Ed25519", "signature", "EdDSA", "256", "Ed25519", "", occ)}, nil
	default:
		return []*scannerv1.CryptoAsset{simpleAlg(id, fmt.Sprintf("RSA-%d", bits), "pke", "RSA", strconv.Itoa(bits), "", "", occ)}, nil
	}
}

func simpleAlg(id, name, primitive, family, param, curve, mode string, occ []*scannerv1.Occurrence) *scannerv1.CryptoAsset {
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

func normalizeTFCurve(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "P224", "P-224":
		return "P-224"
	case "P256", "P-256", "SECP256R1", "PRIME256V1":
		return "P-256"
	case "P384", "P-384", "SECP384R1":
		return "P-384"
	case "P521", "P-521", "SECP521R1":
		return "P-521"
	case "P-256K", "SECP256K1":
		return "secp256k1"
	default:
		return ""
	}
}

// CurveBitSize returns the key size of a NIST curve name; 256 for any other.
func CurveBitSize(curve string) int32 {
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

func inferTLSVersion(raw string) string {
	u := strings.ToUpper(raw)
	switch {
	case strings.Contains(u, "1.3") || strings.Contains(u, "1_3") || strings.Contains(u, "1-3") || strings.Contains(u, "TLS13"):
		return "1.3"
	case strings.Contains(u, "1.2") || strings.Contains(u, "1_2") || strings.Contains(u, "1-2") || strings.Contains(u, "TLS12"):
		return "1.2"
	case strings.Contains(u, "1.1") || strings.Contains(u, "1_1") || strings.Contains(u, "1-1"):
		return "1.1"
	case strings.Contains(u, "1.0") || strings.Contains(u, "1_0") || strings.Contains(u, "1-0"):
		return "1.0"
	default:
		return "1.2"
	}
}

func extractRSABits(s string) string {
	for _, b := range []string{"4096", "3072", "2048", "1024"} {
		if strings.Contains(s, b) {
			return b
		}
	}
	return "2048"
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func getString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	switch t := v.(type) {
	case string:
		return t
	default:
		return fmt.Sprintf("%v", t)
	}
}

// getInt reads a size attribute. It comes from the scanned file, so a value
// that is no plausible key size (and might not fit an int32) gives def.
func getInt(m map[string]any, key string, def int) int {
	var n int
	switch t := m[key].(type) {
	case int:
		n = t
	case int64:
		n = int(t)
	case float64:
		n = int(t)
	case string:
		n, _ = strconv.Atoi(t)
	}
	if n <= 0 || n > 1<<20 {
		return def
	}
	return n
}

func getBool(m map[string]any, key string) bool {
	if m == nil {
		return false
	}
	v, ok := m[key]
	if !ok || v == nil {
		return false
	}
	b, _ := v.(bool)
	return b
}

func getNestedString(m map[string]any, path ...string) string {
	cur := any(m)
	for _, step := range path {
		switch node := cur.(type) {
		case map[string]any:
			cur = node[step]
		case []any:
			if len(node) == 0 {
				return ""
			}
			if sub, ok := node[0].(map[string]any); ok {
				cur = sub[step]
			} else {
				return ""
			}
		default:
			return ""
		}
	}
	if s, ok := cur.(string); ok {
		return s
	}
	return ""
}

func getNestedBool(m map[string]any, path ...string) bool {
	cur := any(m)
	for _, step := range path {
		switch node := cur.(type) {
		case map[string]any:
			cur = node[step]
		case []any:
			if len(node) == 0 {
				return false
			}
			if sub, ok := node[0].(map[string]any); ok {
				cur = sub[step]
			} else {
				return false
			}
		default:
			return false
		}
	}
	b, _ := cur.(bool)
	return b
}
