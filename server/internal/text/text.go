// Package text normalises user-supplied strings before they are stored.
// Rendering safety (no HTML, link schemes) is enforced again in the client.
package text

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/google/uuid"
)

// dangerous runes: bidi overrides/isolates and invisible formatting characters
// that enable spoofing (e.g. U+202E reverses the text after it).
func dangerous(r rune) bool {
	switch {
	case r >= 0x202A && r <= 0x202E, r >= 0x2066 && r <= 0x2069, r == 0x200E, r == 0x200F, r == 0x061C:
		return true
	case r == 0xFEFF, r == 0x2060, r == 0x180E:
		return true
	}
	return false
}

// Clean removes control and bidi-override characters, keeping newlines and
// tabs, and limits zero-width joiners (needed for some emoji) to sane runs.
func Clean(s string, keepNewlines bool) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	var b strings.Builder
	zw := 0
	for _, r := range s {
		if r == '\n' && keepNewlines {
			b.WriteRune(r)
			zw = 0
			continue
		}
		if r == '\t' && keepNewlines {
			b.WriteRune(r)
			continue
		}
		if unicode.IsControl(r) || dangerous(r) {
			continue
		}
		if r == 0x200B || r == 0x200C || r == 0x200D {
			zw++
			if zw > 3 {
				continue
			}
		} else {
			zw = 0
		}
		b.WriteRune(r)
	}
	out := b.String()
	if keepNewlines {
		// Collapse absurd vertical spam.
		for strings.Contains(out, "\n\n\n\n") {
			out = strings.ReplaceAll(out, "\n\n\n\n", "\n\n\n")
		}
	}
	return strings.TrimSpace(out)
}

// Only the Latin alphabet (with the accents of Portuguese, Spanish, French...),
// digits 0-9 and '_' '.' '-'. Letters from other alphabets are refused because
// many look exactly like ours: "dоno" with a Cyrillic "о" would pass for "dono".
var nameRe = regexp.MustCompile(`^[A-Za-z0-9_.\-\x{00C0}-\x{00D6}\x{00D8}-\x{00F6}\x{00F8}-\x{00FF}]{2,32}$`)

// Username accepts 2-32 Latin letters (accents allowed), digits, '_', '.', '-'.
func Username(s string) (string, bool) {
	s = Clean(s, false)
	return s, nameRe.MatchString(s)
}

// DisplayName is for server, channel and role names: 1-100 visible characters.
func DisplayName(s string, max int) (string, bool) {
	s = Clean(s, false)
	n := utf8.RuneCountInString(s)
	return s, n >= 1 && n <= max
}

var mentionRe = regexp.MustCompile(`<@([0-9a-fA-F-]{36})>`)

// Mentions extracts unique user mentions written as <@uuid> and whether the
// text contains @everyone or @here.
func Mentions(s string) (users []uuid.UUID, everyone bool) {
	seen := map[uuid.UUID]bool{}
	for _, m := range mentionRe.FindAllStringSubmatch(s, -1) {
		if id, err := uuid.Parse(m[1]); err == nil && !seen[id] {
			seen[id] = true
			users = append(users, id)
		}
	}
	everyone = strings.Contains(s, "@everyone") || strings.Contains(s, "@here")
	return users, everyone
}
