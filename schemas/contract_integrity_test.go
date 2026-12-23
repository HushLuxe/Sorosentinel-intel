package schemas

import (
	"encoding/json"
	"fmt"
	"io/fs"
	"path"
	"regexp"
	"sort"
	"strings"
	"testing"

	"go.yaml.in/yaml/v3"

	"github.com/SoroSentinel/Sorosentinel-intel/internal/wording"
)

// --- #213: every embedded JSON Schema compiles under strict 2020-12 rules ---

// Keywords of the JSON Schema 2020-12 vocabularies. Anything else is a typo or
// an extension a strict validator rejects, so it fails here.
var draft202012Keywords = map[string]bool{
	// core
	"$schema": true, "$id": true, "$ref": true, "$anchor": true, "$dynamicRef": true,
	"$dynamicAnchor": true, "$vocabulary": true, "$comment": true, "$defs": true,
	// applicator
	"prefixItems": true, "items": true, "contains": true, "additionalProperties": true,
	"properties": true, "patternProperties": true, "dependentSchemas": true,
	"propertyNames": true, "if": true, "then": true, "else": true,
	"allOf": true, "anyOf": true, "oneOf": true, "not": true,
	// unevaluated
	"unevaluatedItems": true, "unevaluatedProperties": true,
	// validation
	"type": true, "enum": true, "const": true, "multipleOf": true, "maximum": true,
	"exclusiveMaximum": true, "minimum": true, "exclusiveMinimum": true,
	"maxLength": true, "minLength": true, "pattern": true, "maxItems": true,
	"minItems": true, "uniqueItems": true, "maxContains": true, "minContains": true,
	"maxProperties": true, "minProperties": true, "required": true, "dependentRequired": true,
	// meta-data, format, content
	"title": true, "description": true, "default": true, "deprecated": true,
	"readOnly": true, "writeOnly": true, "examples": true, "format": true,
	"contentEncoding": true, "contentMediaType": true, "contentSchema": true,
}

// Keywords whose value is a single subschema, a name->subschema map, or a
// list of subschemas.
var (
	subschemaKeywords = map[string]bool{
		"items": true, "contains": true, "additionalProperties": true, "propertyNames": true,
		"if": true, "then": true, "else": true, "not": true, "unevaluatedItems": true,
		"unevaluatedProperties": true, "contentSchema": true,
	}
	subschemaMapKeywords  = map[string]bool{"properties": true, "patternProperties": true, "dependentSchemas": true, "$defs": true}
	subschemaListKeywords = map[string]bool{"prefixItems": true, "allOf": true, "anyOf": true, "oneOf": true}
	nonNegIntKeywords     = map[string]bool{
		"maxLength": true, "minLength": true, "maxItems": true, "minItems": true,
		"maxContains": true, "minContains": true, "maxProperties": true, "minProperties": true,
	}
	jsonTypes = map[string]bool{"null": true, "boolean": true, "object": true, "array": true, "number": true, "string": true, "integer": true}
)

// compileSchemas checks a set of schema documents keyed by file name and
// returns every problem found: JSON Schema 2020-12 declared, $id unique and
// matching the file name, only known keywords, well-typed keyword values,
// compilable patterns, and every $ref resolving to a schema in the set.
func compileSchemas(files map[string][]byte) []string {
	var errs []string
	docs := map[string]map[string]any{} // by $id
	names := make([]string, 0, len(files))
	for name := range files {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		var doc map[string]any
		if err := json.Unmarshal(files[name], &doc); err != nil {
			errs = append(errs, fmt.Sprintf("%s: invalid JSON: %v", name, err))
			continue
		}
		if doc["$schema"] != draft202012 {
			errs = append(errs, fmt.Sprintf("%s: $schema = %v, want %s", name, doc["$schema"], draft202012))
		}
		id, _ := doc["$id"].(string)
		if want := "urn:sorosentinel:schema:v1:" + strings.TrimSuffix(path.Base(name), ".json"); id != want {
			errs = append(errs, fmt.Sprintf("%s: $id = %q, want %q", name, id, want))
		}
		if _, dup := docs[id]; dup {
			errs = append(errs, fmt.Sprintf("%s: duplicate $id %q", name, id))
		}
		docs[id] = doc
	}
	for _, name := range names {
		var doc map[string]any
		if json.Unmarshal(files[name], &doc) != nil {
			continue
		}
		checkSchema(doc, doc, docs, name+"#", &errs)
	}
	return errs
}

func checkSchema(root map[string]any, node any, docs map[string]map[string]any, at string, errs *[]string) {
	fail := func(f string, a ...any) { *errs = append(*errs, at+": "+fmt.Sprintf(f, a...)) }
	if _, ok := node.(bool); ok {
		return // true/false are valid schemas
	}
	sch, ok := node.(map[string]any)
	if !ok {
		fail("schema must be an object or boolean, got %T", node)
		return
	}
	for kw, val := range sch {
		where := at + "/" + kw
		if !draft202012Keywords[kw] {
			fail("unknown keyword %q", kw)
			continue
		}
		switch {
		case subschemaKeywords[kw]:
			checkSchema(root, val, docs, where, errs)
		case subschemaMapKeywords[kw]:
			m, ok := val.(map[string]any)
			if !ok {
				fail("%s must be an object", kw)
				continue
			}
			for k, sub := range m {
				if kw == "patternProperties" {
					if _, err := regexp.Compile(k); err != nil {
						fail("patternProperties key %q does not compile: %v", k, err)
					}
				}
				checkSchema(root, sub, docs, where+"/"+k, errs)
			}
		case subschemaListKeywords[kw]:
			list, ok := val.([]any)
			if !ok || len(list) == 0 {
				fail("%s must be a non-empty array", kw)
				continue
			}
			for i, sub := range list {
				checkSchema(root, sub, docs, fmt.Sprintf("%s/%d", where, i), errs)
			}
		case nonNegIntKeywords[kw]:
			if f, ok := val.(float64); !ok || f < 0 || f != float64(int64(f)) {
				fail("%s must be a non-negative integer, got %v", kw, val)
			}
		}
		switch kw {
		case "$ref":
			ref, ok := val.(string)
			if !ok {
				fail("$ref must be a string")
				continue
			}
			if err := resolveSchemaRef(root, ref, docs); err != nil {
				fail("%v", err)
			}
		case "type":
			var types []any
			switch tv := val.(type) {
			case string:
				types = []any{tv}
			case []any:
				types = tv
			}
			if len(types) == 0 {
				fail("type must be a type name or a non-empty array of them")
			}
			seen := map[string]bool{}
			for _, ty := range types {
				s, _ := ty.(string)
				if !jsonTypes[s] || seen[s] {
					fail("invalid or repeated type %v", ty)
				}
				seen[s] = true
			}
		case "required":
			list, ok := val.([]any)
			if !ok {
				fail("required must be an array")
				continue
			}
			seen := map[string]bool{}
			for _, r := range list {
				s, ok := r.(string)
				if !ok || seen[s] {
					fail("required entries must be unique strings, got %v", r)
				}
				seen[s] = true
			}
		case "enum":
			if list, ok := val.([]any); !ok || len(list) == 0 {
				fail("enum must be a non-empty array")
			}
		case "pattern":
			s, ok := val.(string)
			if !ok {
				fail("pattern must be a string")
			} else if _, err := regexp.Compile(s); err != nil {
				fail("pattern %q does not compile: %v", s, err)
			}
		case "uniqueItems", "deprecated", "readOnly", "writeOnly":
			if _, ok := val.(bool); !ok {
				fail("%s must be a boolean", kw)
			}
		case "minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum", "multipleOf":
			if _, ok := val.(float64); !ok {
				fail("%s must be a number", kw)
			}
		case "title", "description", "$comment", "format", "contentEncoding", "contentMediaType", "$id", "$schema", "$anchor":
			if _, ok := val.(string); !ok {
				fail("%s must be a string", kw)
			}
		}
	}
}

// resolveSchemaRef resolves ref (an absolute schema $id or a local "#/..."
// pointer, optionally with a fragment) against the loaded schemas.
func resolveSchemaRef(root map[string]any, ref string, docs map[string]map[string]any) error {
	base, frag, _ := strings.Cut(ref, "#")
	target := root
	if base != "" {
		doc, ok := docs[base]
		if !ok {
			return fmt.Errorf("$ref %q: no schema with $id %q", ref, base)
		}
		target = doc
	}
	if _, err := jsonPointer(target, frag); err != nil {
		return fmt.Errorf("$ref %q: %v", ref, err)
	}
	return nil
}

// jsonPointer resolves an RFC 6901 pointer (with ~0/~1 escapes) inside doc.
func jsonPointer(doc any, ptr string) (any, error) {
	if ptr == "" {
		return doc, nil
	}
	if !strings.HasPrefix(ptr, "/") {
		return nil, fmt.Errorf("fragment %q is not a JSON pointer", ptr)
	}
	cur := doc
	for _, tok := range strings.Split(ptr[1:], "/") {
		tok = strings.ReplaceAll(strings.ReplaceAll(tok, "~1", "/"), "~0", "~")
		m, ok := cur.(map[string]any)
		if !ok {
			return nil, fmt.Errorf("pointer %q: %q is not inside an object", ptr, tok)
		}
		if cur, ok = m[tok]; !ok {
			return nil, fmt.Errorf("pointer %q: %q not found", ptr, tok)
		}
	}
	return cur, nil
}

func embeddedSchemas(t *testing.T) map[string][]byte {
	t.Helper()
	names, err := fs.Glob(FS, "jsonschema/*.json")
	if err != nil || len(names) == 0 {
		t.Fatalf("no schemas embedded: %v", err)
	}
	files := map[string][]byte{}
	for _, n := range names {
		raw, err := FS.ReadFile(n)
		if err != nil {
			t.Fatal(err)
		}
		files[n] = raw
	}
	return files
}

// TestAllJSONSchemasCompile reads every schemas/jsonschema/*.json through the
// embed glob, so a newly added schema is covered without editing the test.
func TestAllJSONSchemasCompile(t *testing.T) {
	files := embeddedSchemas(t)
	for _, e := range compileSchemas(files) {
		t.Error(e)
	}
	refs := 0
	for _, raw := range files {
		refs += strings.Count(string(raw), `"$ref"`)
	}
	if refs == 0 {
		t.Error("no $ref found across the schemas; the reference check would be vacuous")
	}
}

// The checker must reject what a strict draft 2020-12 compiler rejects.
func TestAllJSONSchemasCompileRejectsBrokenSchemas(t *testing.T) {
	good := `{"$schema":"` + draft202012 + `","$id":"urn:sorosentinel:schema:v1:X","type":"object",` +
		`"$defs":{"a~/b":{"type":"string"}},"properties":{"p":{"$ref":"#/$defs/a~0~1b"}}}`
	if errs := compileSchemas(map[string][]byte{"jsonschema/X.json": []byte(good)}); len(errs) > 0 {
		t.Fatalf("valid schema rejected: %v", errs)
	}
	for name, doc := range map[string]string{
		"invalid JSON":      `{"$schema":`,
		"wrong draft":       strings.Replace(good, "2020-12", "2019-09", 1),
		"$id mismatch":      strings.Replace(good, "v1:X", "v1:Y", 1),
		"unknown keyword":   strings.Replace(good, `"type":"object"`, `"type":"object","requird":["p"]`, 1),
		"bad type":          strings.Replace(good, `"type":"object"`, `"type":"obj"`, 1),
		"dangling local":    strings.Replace(good, `#/$defs/a~0~1b`, `#/$defs/missing`, 1),
		"dangling remote":   strings.Replace(good, `#/$defs/a~0~1b`, `urn:sorosentinel:schema:v1:Nope`, 1),
		"bad pattern":       strings.Replace(good, `{"type":"string"}`, `{"type":"string","pattern":"(["}`, 1),
		"negative length":   strings.Replace(good, `{"type":"string"}`, `{"type":"string","maxLength":-1}`, 1),
		"duplicate require": strings.Replace(good, `"type":"object"`, `"type":"object","required":["p","p"]`, 1),
		"empty enum":        strings.Replace(good, `{"type":"string"}`, `{"enum":[]}`, 1),
	} {
		if errs := compileSchemas(map[string][]byte{"jsonschema/X.json": []byte(doc)}); len(errs) == 0 {
			t.Errorf("%s: accepted", name)
		}
	}
	dup := map[string][]byte{"jsonschema/X.json": []byte(good), "jsonschema/sub/X.json": []byte(good)}
	if errs := compileSchemas(dup); len(errs) == 0 {
		t.Error("duplicate $id: accepted")
	}
}

// --- #212: the OpenAPI document parses, every $ref resolves, and its public
// response prose passes the wording blocklist ---

// openAPIWalk walks a decoded YAML tree, records every $ref, and
// collects every response example and response description.
func openAPIWalk(node any, at string, inResponse bool, refs map[string]string, texts map[string]string) {
	switch n := node.(type) {
	case map[string]any:
		for k, v := range n {
			where := at + "/" + k
			switch k {
			case "$ref":
				if s, ok := v.(string); ok {
					refs[where] = s
				} else {
					refs[where] = fmt.Sprint(v)
				}
				continue
			case "example", "examples":
				if inResponse {
					raw, _ := json.Marshal(v)
					texts[where] = string(raw)
				}
			case "description":
				if s, ok := v.(string); ok && inResponse {
					texts[where] = s
				}
			}
			openAPIWalk(v, where, inResponse || k == "responses", refs, texts)
		}
	case []any:
		for i, v := range n {
			openAPIWalk(v, fmt.Sprintf("%s/%d", at, i), inResponse, refs, texts)
		}
	}
}

// resolveOpenAPIRef resolves a $ref from openapi/intel.v1.yaml: a local
// "#/..." pointer into the document, or a relative file in the embedded FS
// with an optional JSON pointer fragment.
func resolveOpenAPIRef(doc any, ref string) error {
	file, frag, _ := strings.Cut(ref, "#")
	target := doc
	if file != "" {
		p := path.Join("openapi", file)
		if !fs.ValidPath(p) || strings.HasPrefix(path.Clean("openapi/"+file), "..") {
			return fmt.Errorf("$ref %q leaves the embedded schemas", ref)
		}
		raw, err := FS.ReadFile(p)
		if err != nil {
			return fmt.Errorf("$ref %q: %v", ref, err)
		}
		var v any
		if err := json.Unmarshal(raw, &v); err != nil {
			return fmt.Errorf("$ref %q: %s is not JSON: %v", ref, p, err)
		}
		target = v
	}
	if _, err := jsonPointer(target, frag); err != nil {
		return fmt.Errorf("$ref %q: %v", ref, err)
	}
	return nil
}

// Internal verdict levels and assurance words never appear in public prose.
var internalWordRe = regexp.MustCompile(`(?i)\b(safe|benign|suspicious|malicious)\b`)

func TestOpenAPISpecValidAndRefsResolve(t *testing.T) {
	raw, err := FS.ReadFile("openapi/intel.v1.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var doc map[string]any
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		t.Fatalf("invalid YAML: %v", err)
	}
	if v, _ := doc["openapi"].(string); !strings.HasPrefix(v, "3.1.") {
		t.Errorf("openapi = %q, want 3.1.x", v)
	}
	info, _ := doc["info"].(map[string]any)
	if info["title"] == nil || info["version"] == nil {
		t.Error("info.title and info.version are required")
	}
	paths, _ := doc["paths"].(map[string]any)
	if len(paths) == 0 {
		t.Fatal("no paths defined")
	}
	opIDs := map[string]bool{}
	for p, item := range paths {
		if !strings.HasPrefix(p, "/") {
			t.Errorf("path %q must start with /", p)
		}
		ops, _ := item.(map[string]any)
		for method, op := range ops {
			o, _ := op.(map[string]any)
			id, _ := o["operationId"].(string)
			if id == "" || opIDs[id] {
				t.Errorf("%s %s: operationId %q missing or duplicated", method, p, id)
			}
			opIDs[id] = true
			if r, _ := o["responses"].(map[string]any); len(r) == 0 {
				t.Errorf("%s %s: no responses", method, p)
			}
		}
	}

	refs, texts := map[string]string{}, map[string]string{}
	openAPIWalk(doc, "#", false, refs, texts)
	if len(refs) == 0 {
		t.Fatal("no $ref found; the resolution check would be vacuous")
	}
	for where, ref := range refs {
		if err := resolveOpenAPIRef(doc, ref); err != nil {
			t.Errorf("%s: %v", where, err)
		}
	}

	reg, err := wording.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(texts) == 0 {
		t.Fatal("no response examples or descriptions found; the wordlint check would be vacuous")
	}
	for where, text := range texts {
		if blocked := reg.BlockedTerms(text); len(blocked) > 0 {
			t.Errorf("%s: blocklisted terms %v in %q", where, blocked, text)
		}
		if m := internalWordRe.FindString(text); m != "" {
			t.Errorf("%s: internal or assurance word %q in %q", where, m, text)
		}
	}
}

// The resolver and the prose check must fail on what they are meant to catch.
func TestOpenAPISpecRefsAndProseRejectBrokenInput(t *testing.T) {
	doc := map[string]any{"components": map[string]any{"schemas": map[string]any{"A": map[string]any{}}}}
	for _, ok := range []string{"#/components/schemas/A", "../jsonschema/common.json#/$defs/network", "../jsonschema/Snapshot.json"} {
		if err := resolveOpenAPIRef(doc, ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"#/components/schemas/B", "../jsonschema/Missing.json",
		"../jsonschema/common.json#/$defs/nope", "../../go.mod", "../jsonschema/common.json#nope"} {
		if err := resolveOpenAPIRef(doc, bad); err == nil {
			t.Errorf("%s: resolved", bad)
		}
	}
	reg, err := wording.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.BlockedTerms("This token is a scam.")) == 0 {
		t.Error("blocklist did not flag a blocklisted response example")
	}
	if internalWordRe.FindString("The asset is safe to hold.") == "" {
		t.Error("internal word check did not flag an assurance word")
	}
	refs, texts := map[string]string{}, map[string]string{}
	openAPIWalk(map[string]any{"paths": map[string]any{"/x": map[string]any{"get": map[string]any{
		"description": "operation prose is not a response",
		"responses": map[string]any{"200": map[string]any{
			"description": "ok", "content": map[string]any{"application/json": map[string]any{
				"schema":  map[string]any{"$ref": "#/a"},
				"example": map[string]any{"text": "fraud"}}}}}}}}}, "#", false, refs, texts)
	if len(refs) != 1 || len(texts) != 2 {
		t.Errorf("walk found refs %v texts %v; want 1 ref and the response description and example", refs, texts)
	}
}
