package cbomtest

import (
	"testing"
	"testing/fstest"
)

func TestValidateJSONAcceptsMinimalValidBOM(t *testing.T) {
	valid := []byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":1}`)
	if err := ValidateJSON(valid); err != nil {
		t.Fatalf("ValidateJSON(valid) unexpected error: %v", err)
	}
}

func TestValidateJSONRejectsInvalidBOM(t *testing.T) {
	if err := ValidateJSON([]byte(`{"bomFormat":"CycloneDX","specVersion":"1.7","version":-5}`)); err == nil {
		t.Fatal("ValidateJSON expected error for invalid BOM, got nil")
	}
	if err := ValidateJSON([]byte(`not-json`)); err == nil {
		t.Fatal("ValidateJSON expected error for invalid JSON, got nil")
	}
}

func TestCompileSchemaErrors(t *testing.T) {
	if _, err := compileSchema(fstest.MapFS{}); err == nil {
		t.Fatal("compileSchema(empty) expected error, got nil")
	}

	corrupt := fstest.MapFS{
		"schemas/bom-1.7.schema.json":           &fstest.MapFile{Data: []byte("{invalid")},
		"schemas/cryptography-defs.schema.json": &fstest.MapFile{Data: []byte("{}")},
		"schemas/jsf-0.82.schema.json":          &fstest.MapFile{Data: []byte("{}")},
		"schemas/spdx.schema.json":              &fstest.MapFile{Data: []byte("{}")},
	}
	if _, err := compileSchema(corrupt); err == nil {
		t.Fatal("compileSchema(corrupt) expected error, got nil")
	}
}
