package cbom

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"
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

func loadSchema() (*jsonschema.Schema, error) {
	compileOnce.Do(func() {
		compiler := jsonschema.NewCompiler()
		files := map[string]string{
			"http://cyclonedx.org/schema/bom-1.7.schema.json":               "schemas/bom-1.7.schema.json",
			"http://cyclonedx.org/schema/cryptography-defs.schema.json":     "schemas/cryptography-defs.schema.json",
			"http://cyclonedx.org/schema/jsf-0.82.schema.json":              "schemas/jsf-0.82.schema.json",
			"http://cyclonedx.org/schema/spdx.schema.json":                  "schemas/spdx.schema.json",
		}
		for uri, path := range files {
			raw, err := schemaFS.ReadFile(path)
			if err != nil {
				compileErr = fmt.Errorf("read embedded schema %s: %w", path, err)
				return
			}
			doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
			if err != nil {
				compileErr = fmt.Errorf("parse schema %s: %w", path, err)
				return
			}
			if err := compiler.AddResource(uri, doc); err != nil {
				compileErr = fmt.Errorf("register schema %s: %w", uri, err)
				return
			}
		}
		compiledSchema, compileErr = compiler.Compile("http://cyclonedx.org/schema/bom-1.7.schema.json")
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
