// Package cbom assembles normalized scanner findings into deterministic,
// schema-valid CycloneDX 1.7 JSON Cryptography Bills of Materials (CBOMs).
package cbom

import (
	"bytes"
	"cmp"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/dihedron/diraq/internal/cbom/registry"
	"github.com/dihedron/diraq/pkg/pluginapi/scannerv1"
)

// Options configures CycloneDX 1.7 CBOM assembly.
type Options struct {
	TargetName    string
	DiraqVersion  string
	FilesScanned  int
	FilesErrored  int
	Deterministic bool
	Pretty        bool
}

// ScannerResult wraps a single scanner plugin's output alongside its identity.
type ScannerResult struct {
	ScannerID      string
	ScannerName    string
	ScannerVersion string
	Response       *scannerv1.ScanResponse
}

type toolInfo struct {
	name    string
	version string
}

// Builder accumulates ScannerResults and builds a CycloneDX 1.7 BOM.
type Builder struct {
	opts       Options
	tools      map[string]toolInfo
	components map[string]*cdx.Component
	occSeen    map[string]map[string]struct{}
	propSeen   map[string]map[string]struct{}
	deps       map[string]map[string]struct{}
}

// NewBuilder creates a new CycloneDX 1.7 CBOM builder.
func NewBuilder(opts Options) *Builder {
	if opts.TargetName == "" {
		opts.TargetName = "diraq-target"
	}
	if opts.DiraqVersion == "" {
		opts.DiraqVersion = "0.0.0"
	}
	return &Builder{
		opts:       opts,
		tools:      make(map[string]toolInfo),
		components: make(map[string]*cdx.Component),
		occSeen:    make(map[string]map[string]struct{}),
		propSeen:   make(map[string]map[string]struct{}),
		deps:       make(map[string]map[string]struct{}),
	}
}

// AddResult merges one scanner response into the BOM.
func (b *Builder) AddResult(res ScannerResult) {
	if res.ScannerName != "" {
		b.tools[res.ScannerName] = toolInfo{name: res.ScannerName, version: res.ScannerVersion}
	}
	if res.Response == nil {
		return
	}

	// Pass 1: assign canonical bom-refs for all local_ids in this response.
	localToRef := make(map[string]string, len(res.Response.Assets))
	for _, asset := range res.Response.Assets {
		if asset == nil {
			continue
		}
		ref := canonicalRef(asset)
		if asset.LocalId != "" {
			localToRef[asset.LocalId] = ref
		}
	}

	// Pass 2: convert and merge components.
	for _, asset := range res.Response.Assets {
		if asset == nil {
			continue
		}
		ref := canonicalRef(asset)
		comp, exists := b.components[ref]
		if !exists {
			comp = b.newComponent(ref, asset, localToRef)
			b.components[ref] = comp
			b.occSeen[ref] = make(map[string]struct{})
			b.propSeen[ref] = make(map[string]struct{})
		} else {
			b.mergeComponent(comp, asset, localToRef)
		}

		// Record occurrences.
		for _, occ := range asset.Occurrences {
			if occ == nil || occ.Location == "" {
				continue
			}
			b.addOccurrence(ref, comp, occ)
		}

		// Record scanner provenance & attributes.
		if res.ScannerID != "" {
			b.addProperty(ref, comp, "diraq:scanner", res.ScannerID)
		}
		if conf := formatConfidence(asset.Confidence); conf != "" {
			b.addProperty(ref, comp, "diraq:confidence", conf)
		}
		for k, v := range asset.Attributes {
			if k == "" || v == "" {
				continue
			}
			key := k
			if !strings.HasPrefix(key, "diraq:") {
				key = "diraq:" + key
			}
			b.addProperty(ref, comp, key, v)
		}

		// Wire implicit dependency edges from cross-references.
		b.addImplicitDeps(ref, asset, localToRef)
	}

	// Pass 3: wire explicit AssetRelation edges.
	for _, rel := range res.Response.Relations {
		if rel == nil {
			continue
		}
		fromRef, ok1 := localToRef[rel.FromLocalId]
		toRef, ok2 := localToRef[rel.ToLocalId]
		if ok1 && ok2 && fromRef != toRef {
			b.addDep(fromRef, toRef)
		}
	}
}

// Build finalizes and returns the CycloneDX 1.7 BOM struct.
func (b *Builder) Build() *cdx.BOM {
	bom := cdx.NewBOM()
	bom.JSONSchema = "http://cyclonedx.org/schema/bom-1.7.schema.json"
	bom.BOMFormat = cdx.BOMFormat
	bom.SpecVersion = cdx.SpecVersion1_7
	bom.Version = 1

	// Metadata tools (diraq + sorted plugins).
	toolComps := []cdx.Component{
		{
			Type:    cdx.ComponentTypeApplication,
			Name:    "diraq",
			Version: b.opts.DiraqVersion,
		},
	}
	toolNames := make([]string, 0, len(b.tools))
	for name := range b.tools {
		toolNames = append(toolNames, name)
	}
	sort.Strings(toolNames)
	for _, name := range toolNames {
		t := b.tools[name]
		toolComps = append(toolComps, cdx.Component{
			Type:    cdx.ComponentTypeApplication,
			Name:    t.name,
			Version: t.version,
		})
	}

	metaProps := []cdx.Property{
		{Name: "diraq:files-errored", Value: strconv.Itoa(b.opts.FilesErrored)},
		{Name: "diraq:files-scanned", Value: strconv.Itoa(b.opts.FilesScanned)},
		{Name: "diraq:redaction-policy", Value: "strict-no-secrets"},
	}
	bom.Metadata = &cdx.Metadata{
		Tools: &cdx.ToolsChoice{
			Components: &toolComps,
		},
		Component: &cdx.Component{
			BOMRef: "target-root",
			Type:   cdx.ComponentTypeApplication,
			Name:   b.opts.TargetName,
		},
		Properties: &metaProps,
	}
	if !b.opts.Deterministic {
		bom.Metadata.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}

	// Sorted components.
	refs := make([]string, 0, len(b.components))
	for ref := range b.components {
		refs = append(refs, ref)
	}
	sort.Strings(refs)

	comps := make([]cdx.Component, 0, len(refs))
	for _, ref := range refs {
		comp := b.components[ref]
		sortComponentInternals(comp)
		comps = append(comps, *comp)
	}
	if len(comps) > 0 {
		bom.Components = &comps
	}

	// Sorted dependencies (including target-root -> all crypto assets).
	if len(refs) > 0 {
		for _, ref := range refs {
			b.addDep("target-root", ref)
		}
	}
	depKeys := make([]string, 0, len(b.deps))
	for k := range b.deps {
		depKeys = append(depKeys, k)
	}
	sort.Strings(depKeys)

	if len(depKeys) > 0 {
		deps := make([]cdx.Dependency, 0, len(depKeys))
		for _, k := range depKeys {
			targets := make([]string, 0, len(b.deps[k]))
			for tgt := range b.deps[k] {
				targets = append(targets, tgt)
			}
			sort.Strings(targets)
			tCopy := targets
			deps = append(deps, cdx.Dependency{
				Ref:          k,
				Dependencies: &tCopy,
			})
		}
		bom.Dependencies = &deps
	}

	if b.opts.Deterministic {
		bom.SerialNumber = deterministicURN(refs, b.opts.TargetName)
	} else {
		bom.SerialNumber = randomURN()
	}

	return bom
}

// EncodeJSON serializes the BOM to CycloneDX 1.7 JSON.
func (b *Builder) EncodeJSON() ([]byte, error) {
	bom := b.Build()
	var buf bytes.Buffer
	enc := cdx.NewBOMEncoder(&buf, cdx.BOMFileFormatJSON)
	enc.SetPretty(b.opts.Pretty)
	if err := enc.EncodeVersion(bom, cdx.SpecVersion1_7); err != nil {
		return nil, fmt.Errorf("encode CycloneDX 1.7 JSON: %w", err)
	}
	return buf.Bytes(), nil
}

func (b *Builder) newComponent(ref string, asset *scannerv1.CryptoAsset, localToRef map[string]string) *cdx.Component {
	name := asset.Name
	if name == "" {
		name = ref
	}
	cp := &cdx.CryptoProperties{
		OID: asset.Oid,
	}

	switch asset.AssetType {
	case scannerv1.AssetType_ASSET_TYPE_ALGORITHM:
		cp.AssetType = cdx.CryptoAssetTypeAlgorithm
		cp.AlgorithmProperties = buildAlgorithmProps(asset.GetAlgorithm(), cp)
	case scannerv1.AssetType_ASSET_TYPE_CERTIFICATE:
		cp.AssetType = cdx.CryptoAssetTypeCertificate
		cp.CertificateProperties = buildCertificateProps(asset.GetCertificate(), localToRef)
	case scannerv1.AssetType_ASSET_TYPE_PROTOCOL:
		cp.AssetType = cdx.CryptoAssetTypeProtocol
		cp.ProtocolProperties = buildProtocolProps(asset.GetProtocol(), localToRef)
	case scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL:
		cp.AssetType = cdx.CryptoAssetTypeRelatedCryptoMaterial
		cp.RelatedCryptoMaterialProperties = buildMaterialProps(asset.GetMaterial(), localToRef)
	default:
		cp.AssetType = cdx.CryptoAssetTypeAlgorithm
	}

	return &cdx.Component{
		BOMRef:           ref,
		Type:             cdx.ComponentTypeCryptographicAsset,
		Name:             name,
		CryptoProperties: cp,
	}
}

func (b *Builder) mergeComponent(comp *cdx.Component, asset *scannerv1.CryptoAsset, _ map[string]string) {
	if asset.Name != "" && (comp.Name == "" || asset.Name < comp.Name) {
		comp.Name = asset.Name
	}
	if comp.CryptoProperties == nil || asset.AssetType != scannerv1.AssetType_ASSET_TYPE_ALGORITHM {
		return
	}
	ap := comp.CryptoProperties.AlgorithmProperties
	in := asset.GetAlgorithm()
	if ap == nil || in == nil {
		return
	}
	// Merge unique crypto functions.
	if len(in.CryptoFunctions) > 0 {
		seen := make(map[cdx.CryptoFunction]struct{})
		var merged []cdx.CryptoFunction
		if ap.CryptoFunctions != nil {
			for _, fn := range *ap.CryptoFunctions {
				seen[fn] = struct{}{}
				merged = append(merged, fn)
			}
		}
		for _, fn := range in.CryptoFunctions {
			cf := cdx.CryptoFunction(fn)
			if _, ok := seen[cf]; !ok {
				seen[cf] = struct{}{}
				merged = append(merged, cf)
			}
		}
		ap.CryptoFunctions = &merged
	}
}

func buildAlgorithmProps(in *scannerv1.AlgorithmProperties, cp *cdx.CryptoProperties) *cdx.CryptoAlgorithmProperties {
	if in == nil {
		return &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveUnknown}
	}
	ap := &cdx.CryptoAlgorithmProperties{
		Primitive:              normalizePrimitive(in.Primitive),
		AlgorithmFamily:        registry.NormalizeFamily(in.AlgorithmFamily),
		ParameterSetIdentifier: in.ParameterSetIdentifier,
		EllipticCurve:          registry.NormalizeCurve(in.EllipticCurve),
		ExecutionEnvironment:   normalizeExecutionEnv(in.ExecutionEnvironment),
		ImplementationPlatform: cdx.ImplementationPlatform(in.ImplementationPlatform),
		Mode:                   normalizeMode(in.Mode),
		Padding:                normalizePadding(in.Padding),
	}
	if len(in.CryptoFunctions) > 0 {
		fns := make([]cdx.CryptoFunction, 0, len(in.CryptoFunctions))
		for _, f := range in.CryptoFunctions {
			if f != "" {
				fns = append(fns, cdx.CryptoFunction(f))
			}
		}
		if len(fns) > 0 {
			ap.CryptoFunctions = &fns
		}
	}
	if in.ClassicalSecurityLevel != nil {
		v := int(*in.ClassicalSecurityLevel)
		ap.ClassicalSecurityLevel = &v
	}
	if in.NistQuantumSecurityLevel != nil {
		v := int(*in.NistQuantumSecurityLevel)
		ap.NistQuantumSecurityLevel = &v
	}

	// Enrich from built-in CycloneDX 1.7 cryptography registry.
	if info, ok := registry.LookupAlgorithm(in.AlgorithmFamily, in.ParameterSetIdentifier, in.Mode); ok {
		if cp.OID == "" && info.OID != "" {
			cp.OID = info.OID
		}
		if ap.AlgorithmFamily == "" && info.Family != "" {
			ap.AlgorithmFamily = info.Family
		}
		if ap.Primitive == cdx.CryptoPrimitiveUnknown && info.Primitive != "" {
			ap.Primitive = cdx.CryptoPrimitive(info.Primitive)
		}
		if ap.ClassicalSecurityLevel == nil {
			v := info.ClassicalSecurityLevel
			ap.ClassicalSecurityLevel = &v
		}
		if ap.NistQuantumSecurityLevel == nil {
			v := info.NISTQuantumSecurityLevel
			ap.NistQuantumSecurityLevel = &v
		}
	}
	return ap
}

func buildCertificateProps(in *scannerv1.CertificateProperties, localToRef map[string]string) *cdx.CertificateProperties {
	if in == nil {
		return &cdx.CertificateProperties{}
	}
	cp := &cdx.CertificateProperties{
		SubjectName:              in.SubjectName,
		IssuerName:               in.IssuerName,
		NotValidBefore:           in.NotValidBefore,
		NotValidAfter:            in.NotValidAfter,
		CertificateFormat:        in.CertificateFormat,
		CertificateFileExtension: in.CertificateExtension,
	}
	if in.Sha256Fingerprint != "" {
		cp.Fingerprint = &cdx.Hash{
			Algorithm: cdx.HashAlgoSHA256,
			Value:     strings.ToLower(strings.TrimPrefix(in.Sha256Fingerprint, "sha256:")),
		}
	}
	var related []cdx.RelatedCryptographicAsset
	if ref, ok := localToRef[in.SignatureAlgorithmLocalId]; ok {
		related = append(related, cdx.RelatedCryptographicAsset{Type: "algorithm", Ref: ref})
	}
	if ref, ok := localToRef[in.SubjectPublicKeyLocalId]; ok {
		related = append(related, cdx.RelatedCryptographicAsset{Type: "publicKey", Ref: ref})
	}
	if len(related) > 0 {
		cp.RelatedCryptographicAssets = &related
	}
	return cp
}

func buildProtocolProps(in *scannerv1.ProtocolProperties, localToRef map[string]string) *cdx.CryptoProtocolProperties {
	if in == nil {
		return &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeUnknown}
	}
	pp := &cdx.CryptoProtocolProperties{
		Type:    cdx.CryptoProtocolType(in.Type),
		Version: in.Version,
	}
	if pp.Type == "" {
		pp.Type = cdx.CryptoProtocolTypeUnknown
	}
	if len(in.CipherSuites) > 0 {
		suites := make([]cdx.CipherSuite, 0, len(in.CipherSuites))
		for _, s := range in.CipherSuites {
			if s == nil {
				continue
			}
			cs := cdx.CipherSuite{Name: s.Name}
			if len(s.AlgorithmLocalIds) > 0 {
				var refs []cdx.BOMReference
				for _, lid := range s.AlgorithmLocalIds {
					if r, ok := localToRef[lid]; ok {
						refs = append(refs, cdx.BOMReference(r))
					}
				}
				if len(refs) > 0 {
					cs.Algorithms = &refs
				}
			}
			if len(s.Identifiers) > 0 {
				ids := slices.Clone(s.Identifiers)
				cs.Identifiers = &ids
			}
			suites = append(suites, cs)
		}
		if len(suites) > 0 {
			pp.CipherSuites = &suites
		}
	}
	if len(in.CryptoLocalIds) > 0 {
		var related []cdx.RelatedCryptographicAsset
		for _, lid := range in.CryptoLocalIds {
			if r, ok := localToRef[lid]; ok {
				related = append(related, cdx.RelatedCryptographicAsset{Type: "certificate", Ref: r})
			}
		}
		if len(related) > 0 {
			pp.RelatedCryptographicAssets = &related
		}
	}
	return pp
}

func buildMaterialProps(in *scannerv1.RelatedCryptoMaterialProperties, localToRef map[string]string) *cdx.RelatedCryptoMaterialProperties {
	if in == nil {
		return &cdx.RelatedCryptoMaterialProperties{Type: cdx.RelatedCryptoMaterialTypeUnknown}
	}
	mp := &cdx.RelatedCryptoMaterialProperties{
		Type:   normalizeMaterialType(in.Type),
		ID:     in.Id,
		State:  cdx.CryptoKeyState(in.State),
		Format: in.Format,
		// Value is intentionally never populated (Threat T2).
	}
	if mp.Type == "" {
		mp.Type = cdx.RelatedCryptoMaterialTypeUnknown
	}
	if in.Size != nil {
		sz := int(*in.Size)
		mp.Size = &sz
	}
	if in.SecuredByMechanism != "" || in.SecuredByAlgorithmLocalId != "" {
		sb := &cdx.SecuredBy{Mechanism: in.SecuredByMechanism}
		if r, ok := localToRef[in.SecuredByAlgorithmLocalId]; ok {
			sb.AlgorithmRef = cdx.BOMReference(r)
		}
		mp.SecuredBy = sb
	}
	if r, ok := localToRef[in.AlgorithmLocalId]; ok {
		related := []cdx.RelatedCryptographicAsset{{Type: "algorithm", Ref: r}}
		mp.RelatedCryptographicAssets = &related
	}
	return mp
}

func (b *Builder) addOccurrence(ref string, comp *cdx.Component, occ *scannerv1.Occurrence) {
	key := fmt.Sprintf("%s|%d|%d|%s|%s", occ.Location, occ.Line, occ.Offset, occ.Symbol, occ.AdditionalContext)
	if _, dup := b.occSeen[ref][key]; dup {
		return
	}
	b.occSeen[ref][key] = struct{}{}

	eo := cdx.EvidenceOccurrence{
		Location:          occ.Location,
		Symbol:            occ.Symbol,
		AdditionalContext: occ.AdditionalContext,
	}
	if occ.Line > 0 {
		l := int(occ.Line)
		eo.Line = &l
	}
	if occ.Offset > 0 {
		o := int(occ.Offset)
		eo.Offset = &o
	}
	if comp.Evidence == nil {
		comp.Evidence = &cdx.Evidence{}
	}
	if comp.Evidence.Occurrences == nil {
		list := []cdx.EvidenceOccurrence{eo}
		comp.Evidence.Occurrences = &list
	} else {
		*comp.Evidence.Occurrences = append(*comp.Evidence.Occurrences, eo)
	}
}

func (b *Builder) addProperty(ref string, comp *cdx.Component, name, value string) {
	key := name + "=" + value
	if _, dup := b.propSeen[ref][key]; dup {
		return
	}
	b.propSeen[ref][key] = struct{}{}
	prop := cdx.Property{Name: name, Value: value}
	if comp.Properties == nil {
		list := []cdx.Property{prop}
		comp.Properties = &list
	} else {
		*comp.Properties = append(*comp.Properties, prop)
	}
}

func (b *Builder) addImplicitDeps(ref string, asset *scannerv1.CryptoAsset, localToRef map[string]string) {
	switch asset.AssetType {
	case scannerv1.AssetType_ASSET_TYPE_CERTIFICATE:
		if c := asset.GetCertificate(); c != nil {
			if r, ok := localToRef[c.SignatureAlgorithmLocalId]; ok {
				b.addDep(ref, r)
			}
			if r, ok := localToRef[c.SubjectPublicKeyLocalId]; ok {
				b.addDep(ref, r)
			}
		}
	case scannerv1.AssetType_ASSET_TYPE_PROTOCOL:
		if p := asset.GetProtocol(); p != nil {
			for _, cs := range p.CipherSuites {
				for _, lid := range cs.GetAlgorithmLocalIds() {
					if r, ok := localToRef[lid]; ok {
						b.addDep(ref, r)
					}
				}
			}
			for _, lid := range p.CryptoLocalIds {
				if r, ok := localToRef[lid]; ok {
					b.addDep(ref, r)
				}
			}
		}
	case scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL:
		if m := asset.GetMaterial(); m != nil {
			if r, ok := localToRef[m.AlgorithmLocalId]; ok {
				b.addDep(ref, r)
			}
			if r, ok := localToRef[m.SecuredByAlgorithmLocalId]; ok {
				b.addDep(ref, r)
			}
		}
	}
}

func (b *Builder) addDep(from, to string) {
	if from == "" || to == "" || from == to {
		return
	}
	if _, ok := b.deps[from]; !ok {
		b.deps[from] = make(map[string]struct{})
	}
	b.deps[from][to] = struct{}{}
}

func sortComponentInternals(comp *cdx.Component) {
	if comp.Properties != nil {
		props := *comp.Properties
		sort.Slice(props, func(i, j int) bool {
			if props[i].Name != props[j].Name {
				return props[i].Name < props[j].Name
			}
			return props[i].Value < props[j].Value
		})
	}
	if comp.Evidence != nil && comp.Evidence.Occurrences != nil {
		occs := *comp.Evidence.Occurrences
		sort.Slice(occs, func(i, j int) bool {
			if occs[i].Location != occs[j].Location {
				return occs[i].Location < occs[j].Location
			}
			li, lj := 0, 0
			if occs[i].Line != nil {
				li = *occs[i].Line
			}
			if occs[j].Line != nil {
				lj = *occs[j].Line
			}
			if li != lj {
				return li < lj
			}
			oi, oj := 0, 0
			if occs[i].Offset != nil {
				oi = *occs[i].Offset
			}
			if occs[j].Offset != nil {
				oj = *occs[j].Offset
			}
			if oi != oj {
				return oi < oj
			}
			return occs[i].Symbol < occs[j].Symbol
		})
	}
	if comp.CryptoProperties != nil && comp.CryptoProperties.AlgorithmProperties != nil {
		ap := comp.CryptoProperties.AlgorithmProperties
		if ap.CryptoFunctions != nil {
			fns := *ap.CryptoFunctions
			sort.Slice(fns, func(i, j int) bool { return fns[i] < fns[j] })
		}
	}
}

func canonicalRef(asset *scannerv1.CryptoAsset) string {
	switch asset.AssetType {
	case scannerv1.AssetType_ASSET_TYPE_ALGORITHM:
		ap := asset.GetAlgorithm()
		if ap == nil {
			return "crypto:alg:" + shortHash(asset.Name)
		}
		fam := registry.NormalizeFamily(ap.AlgorithmFamily)
		if fam == "" {
			fam = strings.TrimSpace(ap.AlgorithmFamily)
		}
		param := strings.TrimSpace(ap.ParameterSetIdentifier)
		// a value the schema cannot name keeps its raw form: it still identifies
		curve := cmp.Or(registry.NormalizeCurve(ap.EllipticCurve), lower(ap.EllipticCurve))
		mode := string(normalizeMode(ap.Mode))
		if mode == string(cdx.CryptoAlgorithmModeOther) {
			mode = lower(ap.Mode)
		}
		padding := string(normalizePadding(ap.Padding))
		if padding == string(cdx.CryptoPaddingOther) {
			padding = lower(ap.Padding)
		}
		execEnv := strings.ToLower(strings.TrimSpace(ap.ExecutionEnvironment))

		keyParts := []string{
			lower(ap.Primitive),
			strings.ToLower(fam),
			strings.ToLower(param),
			strings.ToLower(curve),
			mode,
			padding,
			execEnv,
		}
		if fam == "" {
			keyParts = append(keyParts, lower(asset.Name))
		}
		key := strings.Join(keyParts, "|")
		return "crypto:alg:" + algorithmSlug(fam, param, curve, mode, asset.Name) + "-" + shortHash(key)
	case scannerv1.AssetType_ASSET_TYPE_PROTOCOL:
		pp := asset.GetProtocol()
		if pp == nil {
			return "crypto:proto:" + shortHash(asset.Name)
		}
		suites := make([]string, 0, len(pp.CipherSuites))
		for _, s := range pp.CipherSuites {
			if s != nil {
				suites = append(suites, s.Name)
			}
		}
		sort.Strings(suites)
		key := strings.ToLower(pp.Type) + "|" + strings.ToLower(pp.Version) + "|" + strings.Join(suites, ",")
		label := strings.TrimSpace(pp.Type + " " + pp.Version)
		if label == "" {
			label = asset.Name
		}
		return "crypto:proto:" + slug(label) + "-" + shortHash(key)
	case scannerv1.AssetType_ASSET_TYPE_CERTIFICATE:
		cp := asset.GetCertificate()
		if cp != nil && cp.Sha256Fingerprint != "" {
			fp := strings.ToLower(strings.TrimPrefix(cp.Sha256Fingerprint, "sha256:"))
			return "crypto:cert:" + shortHash(fp)
		}
		loc, sym := firstLocSym(asset)
		subj, iss := "", ""
		if cp != nil {
			subj, iss = cp.SubjectName, cp.IssuerName
		}
		return "crypto:cert:" + shortHash(subj+"|"+iss+"|"+loc+"|"+sym)
	case scannerv1.AssetType_ASSET_TYPE_RELATED_CRYPTO_MATERIAL:
		mp := asset.GetMaterial()
		if mp != nil && mp.Id != "" {
			return "crypto:mat:" + shortHash(mp.Type+"|"+mp.Id)
		}
		loc, sym := firstLocSym(asset)
		mtype, sz := "", ""
		if mp != nil {
			mtype = mp.Type
			if mp.Size != nil {
				sz = strconv.Itoa(int(*mp.Size))
			}
		}
		return "crypto:mat:" + shortHash(mtype+"|"+asset.Name+"|"+sz+"|"+loc+"|"+sym)
	default:
		return "crypto:asset:" + shortHash(asset.Name)
	}
}

func firstLocSym(asset *scannerv1.CryptoAsset) (string, string) {
	if len(asset.Occurrences) == 0 || asset.Occurrences[0] == nil {
		return "", ""
	}
	return asset.Occurrences[0].Location, asset.Occurrences[0].Symbol
}

func lower(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

func algorithmSlug(family, param, curve, mode, fallbackName string) string {
	if family == "" {
		return slug(fallbackName)
	}
	parts := []string{family}
	if curve != "" {
		if _, base, ok := strings.Cut(curve, "/"); ok {
			parts = append(parts, base)
		} else {
			parts = append(parts, curve)
		}
	} else if param != "" {
		parts = append(parts, param)
	}
	if mode != "" {
		parts = append(parts, mode)
	}
	return slug(strings.Join(parts, "-"))
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		case r == '-', r == '_', r == ' ', r == '.':
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		return "asset"
	}
	if len(out) > 32 {
		return out[:32]
	}
	return out
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:6])
}

func normalizePrimitive(raw string) cdx.CryptoPrimitive {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "":
		return cdx.CryptoPrimitiveUnknown
	case "drbg", "mac", "block-cipher", "stream-cipher", "signature", "hash",
		"pke", "xof", "kdf", "key-agree", "kem", "ae", "combiner", "key-wrap",
		"other", "unknown":
		return cdx.CryptoPrimitive(v)
	default:
		return cdx.CryptoPrimitiveOther
	}
}

func normalizeExecutionEnv(raw string) cdx.CryptoExecutionEnvironment {
	switch v := strings.ToLower(strings.TrimSpace(raw)); v {
	case "":
		return ""
	case "software-plain-ram", "software-encrypted-ram", "software-tee",
		"hardware", "other", "unknown":
		return cdx.CryptoExecutionEnvironment(v)
	default:
		return cdx.CryptoExecutionEnvironmentOther
	}
}

func normalizeMode(raw string) cdx.CryptoAlgorithmMode {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "cbc", "ecb", "ccm", "gcm", "cfb", "ofb", "ctr", "other", "unknown":
		return cdx.CryptoAlgorithmMode(strings.ToLower(strings.TrimSpace(raw)))
	default:
		return cdx.CryptoAlgorithmModeOther
	}
}

func normalizeMaterialType(raw string) cdx.RelatedCryptoMaterialType {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "private-key", "public-key", "secret-key", "key", "ciphertext", "signature",
		"digest", "initialization-vector", "nonce", "seed", "salt", "shared-secret",
		"tag", "additional-data", "password", "credential", "token", "other", "unknown":
		return cdx.RelatedCryptoMaterialType(strings.ToLower(strings.TrimSpace(raw)))
	case "":
		return cdx.RelatedCryptoMaterialTypeUnknown
	default:
		return cdx.RelatedCryptoMaterialTypeOther
	}
}

func normalizePadding(raw string) cdx.CryptoPadding {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "":
		return ""
	case "pkcs5", "pkcs7", "pkcs1v15", "oaep", "raw", "other", "unknown":
		return cdx.CryptoPadding(strings.ToLower(strings.TrimSpace(raw)))
	default:
		return cdx.CryptoPaddingOther
	}
}

func formatConfidence(c scannerv1.Confidence) string {
	switch c {
	case scannerv1.Confidence_CONFIDENCE_HIGH:
		return "high"
	case scannerv1.Confidence_CONFIDENCE_MEDIUM:
		return "medium"
	case scannerv1.Confidence_CONFIDENCE_LOW:
		return "low"
	default:
		return ""
	}
}

func deterministicURN(refs []string, target string) string {
	h := sha256.New()
	h.Write([]byte(target))
	for _, r := range refs {
		h.Write([]byte{0})
		h.Write([]byte(r))
	}
	sum := h.Sum(nil)
	return formatUUIDv4Style(sum[:16])
}

func randomURN() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return formatUUIDv4Style(b[:])
}

func formatUUIDv4Style(b []byte) string {
	var u [16]byte
	copy(u[:], b)
	u[6] = (u[6] & 0x0f) | 0x40
	u[8] = (u[8] & 0x3f) | 0x80
	return fmt.Sprintf("urn:uuid:%08x-%04x-%04x-%04x-%012x",
		u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}
