package cbomtest

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

//go:embed schemas/*.json
var schemaFS embed.FS

var (
	compileOnce    sync.Once
	compiledSchema *jsonschema.Schema
	compileErr     error
)

func compileSchema(fsys fs.ReadFileFS) (*jsonschema.Schema, error) {
	compiler := jsonschema.NewCompiler()
	files := map[string]string{
		"http://cyclonedx.org/schema/bom-1.7.schema.json":           "schemas/bom-1.7.schema.json",
		"http://cyclonedx.org/schema/cryptography-defs.schema.json": "schemas/cryptography-defs.schema.json",
		"http://cyclonedx.org/schema/jsf-0.82.schema.json":          "schemas/jsf-0.82.schema.json",
		"http://cyclonedx.org/schema/spdx.schema.json":              "schemas/spdx.schema.json",
	}
	for uri, path := range files {
		raw, err := fsys.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("read embedded schema %s: %w", path, err)
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("parse schema %s: %w", path, err)
		}
		if err := compiler.AddResource(uri, doc); err != nil {
			return nil, fmt.Errorf("register schema %s: %w", uri, err)
		}
	}
	return compiler.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
}

func loadSchema() (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		compiledSchema, compileErr = compileSchema(schemaFS)
	})
	return compiledSchema, compileErr
}

// ValidateJSON validates a serialized CycloneDX 1.7 JSON CBOM against the
// embedded official CycloneDX 1.7 JSON schemas with zero network access.
func ValidateJSON(data []byte) error {
	schema, err := loadSchema()
	if err != nil {
		return fmt.Errorf("load CycloneDX 1.7 schema: %w", err)
	}
	var doc any
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.UseNumber()
	if err := dec.Decode(&doc); err != nil {
		return fmt.Errorf("decode CBOM JSON: %w", err)
	}
	if err := schema.Validate(doc); err != nil {
		return fmt.Errorf("CycloneDX 1.7 schema validation failed: %w", err)
	}
	return nil
}
