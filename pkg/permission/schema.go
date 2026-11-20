// Copyright (c) 2026 suyash1603
// SPDX-License-Identifier: MPL-2.0

package permission

import (
	"bytes"
	"embed"
	"encoding/json"
	"fmt"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// The schemas are Adun's own, copied from its @adun/protocol package. See
// schema/SOURCE.
//
//go:embed schema/*.schema.json
var schemaFiles embed.FS

// Schema file names, as Adun publishes them.
const (
	schemaCheckRequest  = "permission-check-request.schema.json"
	schemaCheckResponse = "permission-check-response.schema.json"
	schemaGrantRequest  = "permission-grant-request.schema.json"
	schemaGrantResponse = "permission-grant-response.schema.json"
)

// schemas holds the compiled protocol schemas.
type schemas struct {
	checkRequest, checkResponse, grantRequest, grantResponse *jsonschema.Schema
}

func loadSchemas() (*schemas, error) {
	compile := func(name string) (*jsonschema.Schema, error) {
		raw, err := schemaFiles.ReadFile("schema/" + name)
		if err != nil {
			return nil, err
		}
		doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		// Each file is registered under its own $id, so the compiler never
		// tries to fetch anything.
		id, _ := doc.(map[string]any)["$id"].(string)
		if id == "" {
			return nil, fmt.Errorf("%s has no $id", name)
		}
		c := jsonschema.NewCompiler()
		if err := c.AddResource(id, doc); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		return c.Compile(id)
	}

	var s schemas
	var err error
	for _, item := range []struct {
		name string
		dst  **jsonschema.Schema
	}{
		{schemaCheckRequest, &s.checkRequest},
		{schemaCheckResponse, &s.checkResponse},
		{schemaGrantRequest, &s.grantRequest},
		{schemaGrantResponse, &s.grantResponse},
	} {
		if *item.dst, err = compile(item.name); err != nil {
			return nil, err
		}
	}
	return &s, nil
}

// validateValue checks any Go value against a schema, through its JSON form.
func validateValue(sch *jsonschema.Schema, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		return err
	}
	return sch.Validate(inst)
}
