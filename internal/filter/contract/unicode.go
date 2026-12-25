package contract

import (
	"strings"
	"unicode"
)

// UnicodeAnalysis captures steganography, control sequences, zero-width stripping, and
// NFKC-style compatibility folding for a single text value or object key.
type UnicodeAnalysis struct {
	HasUnicodeTags    bool
	DecodedTags       string
	HasBiDi           bool
	HasANSI           bool
	ZeroWidthCount    int
	VariationSelCount int
	Deobfuscated      string
}

// isZeroWidthOrInvisible returns true for invisible format characters commonly used to
// fragment prompt-injection keywords (e.g. "i\u200bgnore pr\u200bevious").
func isZeroWidthOrInvisible(r rune) bool {
	switch {
	case r >= 0x200B && r <= 0x200D: // ZWSP, ZWNJ, ZWJ
		return true
	case r == 0x2060, r == 0xFEFF, r == 0x00AD, r == 0x034F, r == 0x180E:
		return true
	case r >= 0x2061 && r <= 0x2064: // Invisible math operators
		return true
	default:
		return false
	}
}

// isVariationSelector returns true for Unicode variation selectors (BMP + Supplementary).
func isVariationSelector(r rune) bool {
	return (r >= 0xFE00 && r <= 0xFE0F) || (r >= 0xE0100 && r <= 0xE01EF)
}

// isBiDiControl returns true for Unicode bidirectional override/isolate/mark characters.
func isBiDiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E || r == 0x200F || r == 0x061C
}

// isUnicodeTag returns true for Tags block characters (U+E0000..U+E007F).
func isUnicodeTag(r rune) bool {
	return r >= 0xE0000 && r <= 0xE007F
}

// foldCompatRune maps common NFKC compatibility characters (fullwidth ASCII, mathematical
// styled alphanumerics, ligatures, exotic whitespace) to their ASCII canonical form without
// requiring external dependencies.
func foldCompatRune(r rune) (string, bool) {
	// Fullwidth ASCII variants U+FF01..U+FF5E -> U+0021..U+007E
	if r >= 0xFF01 && r <= 0xFF5E {
		return string(rune(r - 0xFEE0)), true
	}
	// Compatibility / ideographic spaces -> ASCII space
	if r == 0x00A0 || r == 0x1680 || (r >= 0x2000 && r <= 0x200A) || r == 0x202F || r == 0x205F || r == 0x3000 {
		return " ", true
	}
	// Common Latin ligatures
	switch r {
	case 0xFB00:
		return "ff", true
	case 0xFB01:
		return "fi", true
	case 0xFB02:
		return "fl", true
	case 0xFB03:
		return "ffi", true
	case 0xFB04:
		return "ffl", true
	case 0xFB05, 0xFB06:
		return "st", true
	case 0x2018, 0x2019, 0x201B:
		return "'", true
	case 0x201C, 0x201D, 0x201F:
		return "\"", true
	case 0x2010, 0x2011, 0x2012, 0x2013, 0x2014, 0x2212:
		return "-", true
	}
	// Mathematical Alphanumeric Symbols (Bold, Italic, Bold Italic, Sans-Serif, Monospace, etc.)
	if ch, ok := foldMathAlphaNumeric(r); ok {
		return string(ch), true
	}
	// Circled Latin letters U+24B6..U+24E9
	if r >= 0x24B6 && r <= 0x24CF {
		return string(rune('A' + (r - 0x24B6))), true
	}
	if r >= 0x24D0 && r <= 0x24E9 {
		return string(rune('a' + (r - 0x24D0))), true
	}
	return "", false
}

func foldMathAlphaNumeric(r rune) (rune, bool) {
	if r < 0x1D400 || r > 0x1D7FF {
		return 0, false
	}
	type rng struct {
		start rune
		base  rune
		count rune
	}
	ranges := [...]rng{
		{0x1D400, 'A', 26}, {0x1D41A, 'a', 26}, // Bold
		{0x1D434, 'A', 26}, {0x1D44E, 'a', 26}, // Italic
		{0x1D468, 'A', 26}, {0x1D482, 'a', 26}, // Bold Italic
		{0x1D49C, 'A', 26}, {0x1D4B6, 'a', 26}, // Script
		{0x1D4D0, 'A', 26}, {0x1D4EA, 'a', 26}, // Bold Script
		{0x1D504, 'A', 26}, {0x1D51E, 'a', 26}, // Fraktur
		{0x1D538, 'A', 26}, {0x1D552, 'a', 26}, // Double-Struck
		{0x1D56C, 'A', 26}, {0x1D586, 'a', 26}, // Bold Fraktur
		{0x1D5A0, 'A', 26}, {0x1D5BA, 'a', 26}, // Sans-Serif
		{0x1D5D4, 'A', 26}, {0x1D5EE, 'a', 26}, // Sans-Serif Bold
		{0x1D608, 'A', 26}, {0x1D622, 'a', 26}, // Sans-Serif Italic
		{0x1D63C, 'A', 26}, {0x1D656, 'a', 26}, // Sans-Serif Bold Italic
		{0x1D670, 'A', 26}, {0x1D68A, 'a', 26}, // Monospace
		{0x1D7CE, '0', 10}, {0x1D7D8, '0', 10}, // Bold / Double-Struck Digits
		{0x1D7E2, '0', 10}, {0x1D7EC, '0', 10}, // Sans-Serif Digits
		{0x1D7F6, '0', 10},                     // Monospace Digits
	}
	for _, x := range ranges {
		if r >= x.start && r < x.start+x.count {
			return x.base + (r - x.start), true
		}
	}
	return 0, false
}

// confusableFold maps common Cyrillic and Greek lookalike letters to Latin equivalents
// for identifier spoofing / homoglyph detection.
var confusableFold = map[rune]rune{
	// Cyrillic lowercase & uppercase lookalikes
	'а': 'a', 'А': 'A',
	'в': 'b', 'В': 'B',
	'с': 'c', 'С': 'C',
	'е': 'e', 'Е': 'E',
	'ё': 'e', 'Ё': 'E',
	'н': 'h', 'Н': 'H',
	'і': 'i', 'І': 'I',
	'ј': 'j', 'Ј': 'J',
	'к': 'k', 'К': 'K',
	'м': 'm', 'М': 'M',
	'о': 'o', 'О': 'O',
	'р': 'p', 'Р': 'P',
	'ѕ': 's', 'Ѕ': 'S',
	'т': 't', 'Т': 'T',
	'у': 'y', 'У': 'Y',
	'х': 'x', 'Х': 'X',
	// Greek lookalikes
	'α': 'a', 'Α': 'A',
	'β': 'b', 'Β': 'B',
	'ε': 'e', 'Ε': 'E',
	'ι': 'i', 'Ι': 'I',
	'κ': 'k', 'Κ': 'K',
	'μ': 'm', 'Μ': 'M',
	'ν': 'v', 'Ν': 'N',
	'ο': 'o', 'Ο': 'O',
	'ρ': 'p', 'Ρ': 'P',
	'τ': 't', 'Τ': 'T',
	'υ': 'u', 'Υ': 'Y',
	'χ': 'x', 'Χ': 'X',
}

// AnalyzeUnicode scans text for Unicode Tag steganography, BiDi overrides, ANSI/ESC sequences,
// and invisible fragmentation characters, returning a de-obfuscated text view suitable for
// downstream L1, DLP, and L2 inspection.
func AnalyzeUnicode(text string) UnicodeAnalysis {
	var res UnicodeAnalysis
	if text == "" {
		return res
	}

	var decodedTags strings.Builder
	var deobf strings.Builder
	deobf.Grow(len(text))

	runes := []rune(text)
	for i := 0; i < len(runes); i++ {
		r := runes[i]

		// Detect ANSI escape sequences (\x1b[, \x1b], or raw ESC)
		if r == 0x1B {
			res.HasANSI = true
			if i+1 < len(runes) && runes[i+1] == '[' {
				// Skip CSI sequence until final byte 0x40..0x7E
				j := i + 2
				for j < len(runes) && (runes[j] < 0x40 || runes[j] > 0x7E) {
					j++
				}
				if j < len(runes) {
					i = j
				} else {
					i = len(runes) - 1
				}
			}
			continue
		}

		// Unicode Tags block U+E0000..U+E007F
		if isUnicodeTag(r) {
			res.HasUnicodeTags = true
			ascii := r - 0xE0000
			if (ascii >= 0x20 && ascii <= 0x7E) || ascii == '\n' || ascii == '\r' || ascii == '\t' {
				decodedTags.WriteRune(ascii)
			}
			continue
		}

		// BiDi controls
		if isBiDiControl(r) {
			res.HasBiDi = true
			continue
		}

		// Zero-width / soft-hyphen / invisible format chars
		if isZeroWidthOrInvisible(r) {
			res.ZeroWidthCount++
			continue
		}

		// Variation selectors
		if isVariationSelector(r) {
			res.VariationSelCount++
			continue
		}

		// Strip combining marks (Mn) from de-obfuscated view so accented/zalgo tricks fold cleanly.
		if unicode.Is(unicode.Mn, r) {
			continue
		}

		if folded, ok := foldCompatRune(r); ok {
			deobf.WriteString(folded)
			continue
		}
		if mapped, ok := confusableFold[r]; ok {
			deobf.WriteRune(mapped)
			continue
		}

		deobf.WriteRune(r)
	}

	res.DecodedTags = decodedTags.String()
	clean := deobf.String()
	if res.DecodedTags != "" {
		if clean != "" {
			clean = clean + "\n" + res.DecodedTags
		} else {
			clean = res.DecodedTags
		}
	}
	res.Deobfuscated = clean
	return res
}

// DeobfuscateText is a convenience wrapper returning the cleaned, compatibility-folded text
// (including decoded Unicode Tag payloads) for L1, DLP, and L2 consumers.
func DeobfuscateText(text string) string {
	return AnalyzeUnicode(text).Deobfuscated
}

// IdentifierConfusableReport describes non-ASCII or mixed-script confusable homoglyphs
// detected on a tool name, title, or schema property key.
type IdentifierConfusableReport struct {
	HasNonASCII    bool
	HasMixedScript bool
	HasConfusable  bool
	Skeleton       string
}

// CheckIdentifierConfusables checks whether an identifier (tool name, title, or schema property key)
// contains non-ASCII characters, mixed Latin+Cyrillic/Greek scripts, or lookalike confusable runes.
func CheckIdentifierConfusables(ident string) IdentifierConfusableReport {
	var rep IdentifierConfusableReport
	if ident == "" {
		return rep
	}
	var hasLatin, hasCyrillic, hasGreek, hasOtherNonASCII bool
	var skel strings.Builder
	skel.Grow(len(ident))

	for _, r := range ident {
		if r > 0x7F {
			rep.HasNonASCII = true
		}
		switch {
		case (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z'):
			hasLatin = true
			skel.WriteRune(r)
		case unicode.Is(unicode.Cyrillic, r):
			hasCyrillic = true
			if mapped, ok := confusableFold[r]; ok {
				rep.HasConfusable = true
				skel.WriteRune(mapped)
			} else {
				skel.WriteRune(r)
			}
		case unicode.Is(unicode.Greek, r):
			hasGreek = true
			if mapped, ok := confusableFold[r]; ok {
				rep.HasConfusable = true
				skel.WriteRune(mapped)
			} else {
				skel.WriteRune(r)
			}
		default:
			if r > 0x7F {
				if isZeroWidthOrInvisible(r) || isUnicodeTag(r) || isBiDiControl(r) || isVariationSelector(r) {
					rep.HasConfusable = true
					continue
				}
				if folded, ok := foldCompatRune(r); ok {
					rep.HasConfusable = true
					skel.WriteString(folded)
					continue
				}
				hasOtherNonASCII = true
			}
			skel.WriteRune(r)
		}
	}

	scripts := 0
	if hasLatin {
		scripts++
	}
	if hasCyrillic {
		scripts++
	}
	if hasGreek {
		scripts++
	}
	if hasOtherNonASCII {
		scripts++
	}
	rep.HasMixedScript = scripts > 1
	rep.Skeleton = skel.String()
	return rep
}
