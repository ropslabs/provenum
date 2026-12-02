package model

import (
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"time"
)

// SnapshotSchemaPath is where the generated schema is committed.
const SnapshotSchemaPath = "docs/schema/snapshot.v1.json"

// SnapshotJSONSchema returns the JSON schema (draft 2020-12) of Snapshot,
// generated from the Go types. Supported struct tags: `json` (name,
// omitempty/omitzero → optional) and `desc` (description). Types may
// implement JSONSchemaEnum() []string to restrict values.
func SnapshotJSONSchema() ([]byte, error) {
	g := &schemaGen{defs: map[string]any{}}
	root := g.object(reflect.TypeFor[Snapshot]())
	root["$schema"] = "https://json-schema.org/draft/2020-12/schema"
	root["$id"] = "https://github.com/ropslabs/provenum/" + SnapshotSchemaPath
	root["title"] = "Provenum snapshot v1"
	root["$defs"] = g.defs
	b, err := json.MarshalIndent(root, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("marshal schema: %w", err)
	}
	return append(b, '\n'), nil
}

type schemaGen struct {
	defs map[string]any
}

type enumer interface{ JSONSchemaEnum() []string }

var timeType = reflect.TypeFor[time.Time]()

func (g *schemaGen) typ(t reflect.Type) map[string]any {
	if t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == timeType {
		return map[string]any{"type": "string", "format": "date-time"}
	}
	if e, ok := reflect.Zero(t).Interface().(enumer); ok {
		return map[string]any{"type": "string", "enum": e.JSONSchemaEnum()}
	}
	switch t.Kind() {
	case reflect.String:
		return map[string]any{"type": "string"}
	case reflect.Bool:
		return map[string]any{"type": "boolean"}
	case reflect.Int, reflect.Int32, reflect.Int64, reflect.Uint32, reflect.Uint64:
		return map[string]any{"type": "integer"}
	case reflect.Slice:
		return map[string]any{"type": "array", "items": g.typ(t.Elem())}
	case reflect.Struct:
		if _, ok := g.defs[t.Name()]; !ok {
			g.defs[t.Name()] = nil // reserve to stop recursion
			g.defs[t.Name()] = g.object(t)
		}
		return map[string]any{"$ref": "#/$defs/" + t.Name()}
	default:
		panic(fmt.Sprintf("schema: unsupported kind %s (%s)", t.Kind(), t))
	}
}

func (g *schemaGen) object(t reflect.Type) map[string]any {
	props := map[string]any{}
	required := []string{}
	for f := range t.Fields() {
		if !f.IsExported() {
			continue
		}
		name, opts, _ := strings.Cut(f.Tag.Get("json"), ",")
		if name == "-" {
			continue
		}
		if name == "" {
			name = f.Name
		}
		p := g.typ(f.Type)
		if d := f.Tag.Get("desc"); d != "" {
			p["description"] = d
		}
		props[name] = p
		if !strings.Contains(opts, "omitempty") && !strings.Contains(opts, "omitzero") {
			required = append(required, name)
		}
	}
	return map[string]any{
		"type":                 "object",
		"properties":           props,
		"required":             required,
		"additionalProperties": false,
	}
}
