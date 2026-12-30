package dlp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sort"
	"strings"
)

// ErrDuplicateJSONKey is returned fail-closed when a JSON payload contains duplicate keys in an object.
var ErrDuplicateJSONKey = errors.New("duplicate JSON object key")

// ErrJSONDepthExceeded is returned fail-closed when a JSON payload nests deeper than maxJSONDepth.
var ErrJSONDepthExceeded = errors.New("JSON nesting depth exceeded")

const maxJSONDepth = 128

type jsonSpan struct {
	start int
	end   int
}

type orderedJSONObject struct {
	fields []orderedJSONField
}

type orderedJSONField struct {
	key     string
	keySpan jsonSpan
	val     any
}

type jsonScalarLeaf struct {
	val      any // string or json.Number
	fieldKey string
	span     jsonSpan
}

// skipJSONSpace returns the byte offset of the first non-JSON-whitespace byte at or after pos.
func skipJSONSpace(s string, pos int) int {
	for pos < len(s) {
		switch s[pos] {
		case ' ', '\t', '\r', '\n':
			pos++
		default:
			return pos
		}
	}
	return pos
}

// scanJSONTokenEnd returns the exclusive byte offset right after the JSON token starting at start.
// Handles strings, numbers, true/false/null, assuming valid JSON syntax produced by encoding/json.
func scanJSONTokenEnd(s string, start int) int {
	if start >= len(s) {
		return start
	}
	if s[start] == '"' {
		i := start + 1
		for i < len(s) {
			if s[i] == '\\' {
				i += 2
				continue
			}
			if s[i] == '"' {
				return i + 1
			}
			i++
		}
		return len(s)
	}
	i := start
	for i < len(s) {
		switch s[i] {
		case ' ', '\t', '\r', '\n', ',', ']', '}':
			return i
		default:
			i++
		}
	}
	return i
}

func encodeJSONNoEscape(v any) ([]byte, error) {
	var tmp bytes.Buffer
	enc := json.NewEncoder(&tmp)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	b := tmp.Bytes()
	if len(b) > 0 && b[len(b)-1] == '\n' {
		b = b[:len(b)-1]
	}
	return b, nil
}

// parseStrictOrderedJSON parses input using UseNumber() while preserving raw byte spans of
// scalar leaves and rejecting duplicate keys fail-closed. Non-JSON inputs return (nil, false, nil)
// so callers fall back transparently to raw string scanning.
func parseStrictOrderedJSON(input string) (any, bool, error) {
	trimmed := strings.TrimSpace(input)
	if trimmed == "" {
		return nil, false, nil
	}
	first := trimmed[0]
	isCandidate := first == '{' || first == '[' || first == '"' || first == '-' || (first >= '0' && first <= '9')
	if !isCandidate {
		return nil, false, nil
	}
	dec := json.NewDecoder(strings.NewReader(input))
	dec.UseNumber()

	cursor := 0
	val, err := decodeOrderedJSONValue(input, dec, "", &cursor, 0)
	if err != nil {
		if errors.Is(err, ErrDuplicateJSONKey) || errors.Is(err, ErrJSONDepthExceeded) {
			return nil, true, err
		}
		return nil, false, nil
	}
	// Ensure no trailing garbage after root value.
	if _, err := dec.Token(); err != io.EOF {
		return nil, false, nil
	}
	return val, true, nil
}

func decodeOrderedJSONValue(input string, dec *json.Decoder, fieldKey string, cursor *int, depth int) (any, error) {
	if depth > maxJSONDepth {
		return nil, ErrJSONDepthExceeded
	}
	pos := skipJSONSpace(input, *cursor)
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	delim, isDelim := tok.(json.Delim)
	if !isDelim {
		end := scanJSONTokenEnd(input, pos)
		*cursor = end
		switch tok.(type) {
		case string, json.Number:
			return &jsonScalarLeaf{
				val:      tok,
				fieldKey: fieldKey,
				span:     jsonSpan{start: pos, end: end},
			}, nil
		default:
			return tok, nil
		}
	}
	switch delim {
	case '{':
		if depth+1 > maxJSONDepth {
			return nil, ErrJSONDepthExceeded
		}
		*cursor = pos + 1
		obj := &orderedJSONObject{}
		seen := make(map[string]struct{})
		for dec.More() {
			kPos := skipJSONSpace(input, *cursor)
			if kPos < len(input) && input[kPos] == ',' {
				kPos = skipJSONSpace(input, kPos+1)
			}
			keyTok, err := dec.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyTok.(string)
			if !ok {
				return nil, errors.New("expected JSON object key string")
			}
			if _, dup := seen[key]; dup {
				return nil, ErrDuplicateJSONKey
			}
			seen[key] = struct{}{}
			kEnd := scanJSONTokenEnd(input, kPos)
			vPos := skipJSONSpace(input, kEnd)
			if vPos < len(input) && input[vPos] == ':' {
				vPos++
			}
			*cursor = vPos

			val, err := decodeOrderedJSONValue(input, dec, key, cursor, depth+1)
			if err != nil {
				return nil, err
			}
			obj.fields = append(obj.fields, orderedJSONField{
				key:     key,
				keySpan: jsonSpan{start: kPos, end: kEnd},
				val:     val,
			})
		}
		endPos := skipJSONSpace(input, *cursor)
		if endPos < len(input) && input[endPos] == '}' {
			*cursor = endPos + 1
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return obj, nil
	case '[':
		if depth+1 > maxJSONDepth {
			return nil, ErrJSONDepthExceeded
		}
		*cursor = pos + 1
		var arr []any
		for dec.More() {
			ePos := skipJSONSpace(input, *cursor)
			if ePos < len(input) && input[ePos] == ',' {
				*cursor = ePos + 1
			}
			elem, err := decodeOrderedJSONValue(input, dec, fieldKey, cursor, depth+1)
			if err != nil {
				return nil, err
			}
			arr = append(arr, elem)
		}
		endPos := skipJSONSpace(input, *cursor)
		if endPos < len(input) && input[endPos] == ']' {
			*cursor = endPos + 1
		}
		if _, err := dec.Token(); err != nil {
			return nil, err
		}
		return arr, nil
	default:
		return nil, errors.New("unexpected JSON delimiter")
	}
}

type jsonScanCandidate struct {
	text           string
	fieldKey       string
	extraCanonical []string
	isVirtual      bool
	valOffset      int
	valByteLen     int
}

func appendScanCandidate(out *[]jsonScanCandidate, cand jsonScanCandidate) {
	if cand.text == "" {
		return
	}
	cand.extraCanonical = canonicalizeExtraVariants(cand.text)
	*out = append(*out, cand)
}

func collectJSONCandidates(v any, fieldKey string, out *[]jsonScanCandidate) {
	switch tv := v.(type) {
	case *orderedJSONObject:
		for _, f := range tv.fields {
			if f.key != "" {
				appendScanCandidate(out, jsonScanCandidate{text: f.key, fieldKey: f.key})
			}
			if leaf, ok := f.val.(*jsonScalarLeaf); ok {
				switch fv := leaf.val.(type) {
				case string:
					vPair := `"` + f.key + `": "` + fv + `"`
					appendScanCandidate(out, jsonScanCandidate{
						text:       vPair,
						fieldKey:   f.key,
						isVirtual:  true,
						valOffset:  len(f.key) + 5,
						valByteLen: len(fv),
					})
				case json.Number:
					numStr := fv.String()
					vPair := `"` + f.key + `": ` + numStr
					appendScanCandidate(out, jsonScanCandidate{
						text:       vPair,
						fieldKey:   f.key,
						isVirtual:  true,
						valOffset:  len(f.key) + 4,
						valByteLen: len(numStr),
					})
				}
			}
			collectJSONCandidates(f.val, f.key, out)
		}
	case []any:
		for _, elem := range tv {
			collectJSONCandidates(elem, fieldKey, out)
		}
	case *jsonScalarLeaf:
		switch sv := tv.val.(type) {
		case string:
			if sv != "" {
				appendScanCandidate(out, jsonScanCandidate{text: sv, fieldKey: tv.fieldKey})
			}
		case json.Number:
			numStr := sv.String()
			if numStr != "" {
				appendScanCandidate(out, jsonScanCandidate{text: numStr, fieldKey: tv.fieldKey})
			}
		}
	}
}

func candidateMatches(p *CompiledPattern, cand jsonScanCandidate) bool {
	if p == nil || p.Regex == nil || cand.text == "" {
		return false
	}
	if _, ok := firstValidMatch(p, cand.text, cand.fieldKey); ok {
		return true
	}
	for _, t := range cand.extraCanonical {
		if _, ok := firstValidMatch(p, t, cand.fieldKey); ok {
			return true
		}
	}
	return false
}

// SanitizeJSONHybrid executes structure-preserving Hybrid JSON Leaf Sanitization (ADR-0075).
// Duplicate JSON object keys return ErrDuplicateJSONKey fail-closed.
// Non-JSON inputs fall back transparently to raw SanitizeForDirection.
// Only modified leaf token spans are spliced back into the original bytes, preserving all
// surrounding formatting, whitespace, key order, 64-bit integer precision, and raw HTML characters.
func SanitizeJSONHybrid(input string, patterns []CompiledPattern, dir RuleDirection) (SanitizeResult, error) {
	if len(patterns) == 0 || input == "" {
		return SanitizeResult{Output: input}, nil
	}

	root, isJSON, err := parseStrictOrderedJSON(input)
	if err != nil {
		return SanitizeResult{Output: input}, err
	}
	if !isJSON {
		return SanitizeForDirection(input, patterns, dir), nil
	}

	var candidates []jsonScanCandidate
	collectJSONCandidates(root, "", &candidates)

	// Pass 1: Block rules take absolute precedence.
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action != ActionBlock {
			continue
		}
		for _, cand := range candidates {
			if candidateMatches(p, cand) {
				return SanitizeResult{
					Blocked:      true,
					BlockingRule: p.Name,
					Output:       input,
				}, nil
			}
		}
	}

	// Pass 1.5: Consolidated HITL escalation across all leaves/keys/virtual pairs.
	var hitlRules []string
	var hitlDetails []CompiledPattern
	var hitlSeen map[string]struct{}
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action != ActionHITL {
			continue
		}
		for _, cand := range candidates {
			if candidateMatches(p, cand) {
				if hitlSeen == nil {
					hitlSeen = make(map[string]struct{})
				}
				if _, dup := hitlSeen[p.Name]; !dup {
					hitlSeen[p.Name] = struct{}{}
					hitlRules = append(hitlRules, p.Name)
					hitlDetails = append(hitlDetails, *p)
				}
				break
			}
		}
	}
	if len(hitlRules) > 0 {
		first := hitlDetails[0]
		return SanitizeResult{
			RequiresHITL:    true,
			HITLRule:        hitlRules[0],
			HITLRuleDetail:  &first,
			HITLRules:       hitlRules,
			HITLRuleDetails: hitlDetails,
			Output:          input,
		}, nil
	}

	return applyAuditAndMaskParsedJSON(input, root, candidates, patterns, dir), nil
}

// applyAuditAndMaskJSONHybrid runs Pass 2 (audit) and Pass 3 (mask) via Hybrid JSON Leaf Sanitization
// (used after human approval grants a consolidated multi-HITL call).
func applyAuditAndMaskJSONHybrid(input string, patterns []CompiledPattern, dir RuleDirection) SanitizeResult {
	if len(patterns) == 0 || input == "" {
		return SanitizeResult{Output: input}
	}
	root, isJSON, err := parseStrictOrderedJSON(input)
	if err != nil || !isJSON {
		return applyAuditAndMaskForDirection(input, nil, patterns, dir)
	}
	var candidates []jsonScanCandidate
	collectJSONCandidates(root, "", &candidates)
	return applyAuditAndMaskParsedJSON(input, root, candidates, patterns, dir)
}

type jsonSpanPatch struct {
	span        jsonSpan
	replacement []byte
}

func applyAuditAndMaskParsedJSON(
	rawInput string,
	root any,
	candidates []jsonScanCandidate,
	patterns []CompiledPattern,
	dir RuleDirection,
) SanitizeResult {
	// Pass 2: Audit rules (non-mutating).
	var auditedRules []string
	var auditedSet map[string]struct{}
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action != ActionAudit {
			continue
		}
		for _, cand := range candidates {
			if candidateMatches(p, cand) {
				if auditedSet == nil {
					auditedSet = make(map[string]struct{})
				}
				if _, seen := auditedSet[p.Name]; !seen {
					auditedSet[p.Name] = struct{}{}
					auditedRules = append(auditedRules, p.Name)
				}
				break
			}
		}
	}

	// Pass 3: Leaf-level mask redaction via exact token span patches.
	var maskedSet map[string]struct{}
	var maskedRules []string
	recordMasked := func(name string) {
		if maskedSet == nil {
			maskedSet = make(map[string]struct{})
		}
		if _, dup := maskedSet[name]; !dup {
			maskedSet[name] = struct{}{}
			maskedRules = append(maskedRules, name)
		}
	}

	var patches []jsonSpanPatch
	collectJSONMaskPatches(root, patterns, dir, recordMasked, &patches)

	if len(patches) == 0 {
		return SanitizeResult{
			Modified:     false,
			Audited:      len(auditedRules) > 0,
			AuditedRules: auditedRules,
			Output:       rawInput,
		}
	}

	sort.Slice(patches, func(i, j int) bool {
		return patches[i].span.start < patches[j].span.start
	})
	var out strings.Builder
	out.Grow(len(rawInput))
	last := 0
	for _, p := range patches {
		if p.span.start < last || p.span.end > len(rawInput) {
			continue
		}
		out.WriteString(rawInput[last:p.span.start])
		out.Write(p.replacement)
		last = p.span.end
	}
	out.WriteString(rawInput[last:])

	return SanitizeResult{
		Modified:     true,
		MaskedRules:  maskedRules,
		Audited:      len(auditedRules) > 0,
		AuditedRules: auditedRules,
		Output:       out.String(),
	}
}

func collectJSONMaskPatches(
	v any,
	patterns []CompiledPattern,
	dir RuleDirection,
	onMask func(string),
	patches *[]jsonSpanPatch,
) {
	switch tv := v.(type) {
	case *orderedJSONObject:
		var usedKeys map[string]struct{}
		var maskedKeyIndices []struct {
			idx int
			key string
		}
		for i := range tv.fields {
			f := &tv.fields[i]
			newKey, keyMod := maskStringLeaf(f.key, f.key, patterns, dir, onMask)
			if keyMod {
				if usedKeys == nil {
					usedKeys = make(map[string]struct{}, len(tv.fields))
					for j := range tv.fields {
						if j != i {
							usedKeys[tv.fields[j].key] = struct{}{}
						}
					}
				}
				maskedKeyIndices = append(maskedKeyIndices, struct {
					idx int
					key string
				}{idx: i, key: newKey})
			} else if usedKeys != nil {
				usedKeys[f.key] = struct{}{}
			}
			collectJSONMaskPatches(f.val, patterns, dir, onMask, patches)
		}
		for _, mk := range maskedKeyIndices {
			finalKey := mk.key
			if _, exists := usedKeys[finalKey]; exists {
				for suffix := 2; ; suffix++ {
					cand := fmt.Sprintf("%s_%d", mk.key, suffix)
					if _, dup := usedKeys[cand]; !dup {
						finalKey = cand
						break
					}
				}
			}
			usedKeys[finalKey] = struct{}{}
			encoded, err := encodeJSONNoEscape(finalKey)
			if err == nil {
				*patches = append(*patches, jsonSpanPatch{span: tv.fields[mk.idx].keySpan, replacement: encoded})
			}
		}
	case []any:
		for i := range tv {
			collectJSONMaskPatches(tv[i], patterns, dir, onMask, patches)
		}
	case *jsonScalarLeaf:
		switch sv := tv.val.(type) {
		case string:
			updated, mod := maskStringLeaf(sv, tv.fieldKey, patterns, dir, onMask)
			if mod {
				encoded, err := encodeJSONNoEscape(updated)
				if err == nil {
					*patches = append(*patches, jsonSpanPatch{span: tv.span, replacement: encoded})
				}
			}
		case json.Number:
			numStr := sv.String()
			for i := range patterns {
				p := &patterns[i]
				if !p.Direction.AppliesTo(dir) || p.Action == ActionBlock || p.Action == ActionHITL || p.Action == ActionAudit || p.Regex == nil {
					continue
				}
				matched := false
				if _, ok := firstValidMatch(p, numStr, tv.fieldKey); ok {
					matched = true
				} else if tv.fieldKey != "" {
					vPair := `"` + tv.fieldKey + `": ` + numStr
					if _, ok := firstValidMatch(p, vPair, tv.fieldKey); ok {
						matched = true
					}
				}
				if matched {
					placeholder := p.resolvedPlaceholder()
					encoded, err := encodeJSONNoEscape(placeholder)
					if err == nil {
						onMask(p.Name)
						*patches = append(*patches, jsonSpanPatch{span: tv.span, replacement: encoded})
					}
					break
				}
			}
		}
	}
}

func maskStringLeaf(
	val string,
	fieldKey string,
	patterns []CompiledPattern,
	dir RuleDirection,
	onMask func(string),
) (string, bool) {
	if val == "" {
		return val, false
	}
	result := val
	modified := false
	vPair := ""
	vPairValid := false
	valOffset := len(fieldKey) + 5
	for i := range patterns {
		p := &patterns[i]
		if !p.Direction.AppliesTo(dir) || p.Action == ActionBlock || p.Action == ActionHITL || p.Action == ActionAudit || p.Regex == nil {
			continue
		}
		placeholder := p.resolvedPlaceholder()
		var pred func(fullStart, valueStart, fullEnd int) bool
		if p.ValidatorFn != nil || len(p.ContextKeywords) > 0 {
			pat := p
			cur := result
			fk := fieldKey
			pred = func(_, valueStart, fullEnd int) bool {
				return MatchPassesPattern(pat, cur, valueStart, fullEnd, fk)
			}
		}
		if updated, changed := replaceLiteralPreservingPrefixIndexed(p.Regex, p.prefixIndex(), result, placeholder, pred); changed {
			result = updated
			modified = true
			vPairValid = false
			onMask(p.Name)
			continue
		}
		if fieldKey != "" {
			if !vPairValid {
				vPair = `"` + fieldKey + `": "` + result + `"`
				vPairValid = true
			}
			if updated, changed := maskCrossKeyInsideValue(p, vPair, result, valOffset, fieldKey, placeholder); changed {
				result = updated
				modified = true
				vPairValid = false
				onMask(p.Name)
			}
		}
	}
	return result, modified
}

func maskCrossKeyInsideValue(
	p *CompiledPattern,
	vPair string,
	origVal string,
	valOffset int,
	fieldKey string,
	placeholder string,
) (string, bool) {
	matches := p.Regex.FindAllStringSubmatchIndex(vPair, -1)
	if len(matches) == 0 {
		return origVal, false
	}
	prefixIdx := p.prefixIndex()
	valEnd := valOffset + len(origVal)
	var b strings.Builder
	b.Grow(len(origVal))
	last := 0
	changed := false
	for _, m := range matches {
		fullStart, fullEnd := m[0], m[1]
		valueStart := fullStart
		if prefixIdx > 0 && 2*prefixIdx+1 < len(m) && m[2*prefixIdx] >= 0 {
			valueStart = m[2*prefixIdx+1]
		}
		if !MatchPassesPattern(p, vPair, valueStart, fullEnd, fieldKey) {
			continue
		}
		relStart := valueStart - valOffset
		if relStart < 0 {
			relStart = 0
		}
		relEnd := fullEnd - valOffset
		if relEnd > valEnd-valOffset {
			relEnd = valEnd - valOffset
		}
		if relStart >= relEnd || relStart < last {
			continue
		}
		b.WriteString(origVal[last:relStart])
		b.WriteString(placeholder)
		last = relEnd
		changed = true
	}
	if !changed {
		return origVal, false
	}
	b.WriteString(origVal[last:])
	return b.String(), true
}
