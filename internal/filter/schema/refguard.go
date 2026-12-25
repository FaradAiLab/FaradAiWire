package schema

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

const (
	// MaxSchemaNestingDepth caps recursive JSON Schema depth to prevent stack exhaustion.
	MaxSchemaNestingDepth = 64
	// MaxSchemaRefHops caps total $ref nodes inspected in a single schema.
	MaxSchemaRefHops = 512
)

var (
	// ErrExternalSchemaRef indicates a JSON Schema attempted to reference an external or non-local URI.
	ErrExternalSchemaRef = errors.New("external or non-local JSON Schema $ref is forbidden")
	// ErrSchemaDepthExceeded indicates a JSON Schema exceeded MaxSchemaNestingDepth.
	ErrSchemaDepthExceeded = errors.New("JSON Schema nesting depth exceeded")
	// ErrSchemaRefCycle indicates a circular local $ref chain was detected in a JSON Schema.
	ErrSchemaRefCycle = errors.New("circular JSON Schema $ref detected")
)

// ValidateSchemaSafety inspects a raw JSON Schema document prior to gojsonschema compilation.
// It hard-rejects any non-local $ref (anything other than "#" or "#/..."), enforces MaxSchemaNestingDepth,
// and detects local $ref cycles so gojsonschema v1.2.0 can never perform SSRF/LFI requests or hang.
func ValidateSchemaSafety(raw json.RawMessage) error {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return nil
	}

	dec := json.NewDecoder(bytes.NewReader(trimmed))
	dec.UseNumber()
	var root interface{}
	if err := dec.Decode(&root); err != nil {
		return fmt.Errorf("invalid JSON schema syntax: %w", err)
	}

	// edges maps pointer-source -> referenced local JSON pointers for cycle checking.
	edges := make(map[string][]string)
	refCount := 0

	var walk func(node interface{}, ptr string, depth int) error
	walk = func(node interface{}, ptr string, depth int) error {
		if depth > MaxSchemaNestingDepth {
			return fmt.Errorf("%w: depth > %d at %s", ErrSchemaDepthExceeded, MaxSchemaNestingDepth, ptr)
		}

		switch v := node.(type) {
		case map[string]interface{}:
			for k, child := range v {
				if k == "$ref" || k == "$dynamicRef" || k == "$recursiveRef" {
					refStr, ok := child.(string)
					if !ok {
						return fmt.Errorf("%w: non-string %s at %s", ErrExternalSchemaRef, k, ptr)
					}
					if err := validateLocalRef(refStr, ptr); err != nil {
						return err
					}
					refCount++
					if refCount > MaxSchemaRefHops {
						return fmt.Errorf("%w: exceeded %d $ref declarations", ErrSchemaRefCycle, MaxSchemaRefHops)
					}
					edges[ptr] = append(edges[ptr], refStr)
					continue
				}
				childPtr := ptr + "/" + escapeJSONPointerToken(k)
				if err := walk(child, childPtr, depth+1); err != nil {
					return err
				}
			}
		case []interface{}:
			for i, elem := range v {
				childPtr := fmt.Sprintf("%s/%d", ptr, i)
				if err := walk(elem, childPtr, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}

	if err := walk(root, "#", 0); err != nil {
		return err
	}

	return detectLocalRefCycles(edges)
}

func validateLocalRef(ref, atPtr string) error {
	trimmed := strings.TrimSpace(ref)
	if trimmed == "" || trimmed != ref {
		return fmt.Errorf("%w: invalid whitespace/empty $ref %q at %s", ErrExternalSchemaRef, ref, atPtr)
	}
	if trimmed == "#" {
		return nil
	}
	if !strings.HasPrefix(trimmed, "#/") {
		return fmt.Errorf("%w: %q at %s (only local '#/' JSON pointers are permitted)", ErrExternalSchemaRef, ref, atPtr)
	}
	return nil
}

func escapeJSONPointerToken(tok string) string {
	tok = strings.ReplaceAll(tok, "~", "~0")
	tok = strings.ReplaceAll(tok, "/", "~1")
	return tok
}

// detectLocalRefCycles verifies that local $ref edges do not form an infinite resolution loop
// (including direct self-reference or descendant-to-ancestor reference cycles).
func detectLocalRefCycles(edges map[string][]string) error {
	if len(edges) == 0 {
		return nil
	}

	// Build definition-level adjacency: if pointer A (or a descendant of A) references target B,
	// add edge defRoot(A) -> B; also flag immediate self-reference or target-is-ancestor cycles.
	adj := make(map[string][]string, len(edges))
	for src, targets := range edges {
		for _, tgt := range targets {
			if tgt == src || isJSONPointerAncestor(tgt, src) {
				return fmt.Errorf("%w: %s -> %s", ErrSchemaRefCycle, src, tgt)
			}
			adj[src] = append(adj[src], tgt)
		}
	}

	// Propagate containment edges: if a target T is an ancestor of another edge source S,
	// traversing into T can reach S's outgoing refs.
	for src := range edges {
		for otherSrc, targets := range edges {
			if otherSrc != src && isJSONPointerAncestor(src, otherSrc) {
				adj[src] = append(adj[src], targets...)
			}
		}
	}
	for _, targets := range edges {
		for _, tgt := range targets {
			for otherSrc, otherTargets := range edges {
				if otherSrc == tgt || isJSONPointerAncestor(tgt, otherSrc) {
					adj[tgt] = append(adj[tgt], otherTargets...)
				}
			}
		}
	}

	const (
		unvisited = 0
		visiting  = 1
		visited   = 2
	)
	state := make(map[string]int, len(adj))

	var dfs func(u string) error
	dfs = func(u string) error {
		state[u] = visiting
		for _, v := range adj[u] {
			if state[v] == visiting {
				return fmt.Errorf("%w: cycle involving %s -> %s", ErrSchemaRefCycle, u, v)
			}
			if state[v] == unvisited {
				if err := dfs(v); err != nil {
					return err
				}
			}
		}
		state[u] = visited
		return nil
	}

	for node := range adj {
		if state[node] == unvisited {
			if err := dfs(node); err != nil {
				return err
			}
		}
	}
	return nil
}

func isJSONPointerAncestor(ancestor, descendant string) bool {
	if ancestor == "#" && strings.HasPrefix(descendant, "#/") {
		return true
	}
	return strings.HasPrefix(descendant, ancestor+"/")
}
