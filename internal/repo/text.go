package repo

import (
	"regexp"
	"strings"
)

// IgnoreMarker on a line makes repo mode skip that line.
const IgnoreMarker = "keydra:ignore"

// SkipMarkedLines blanks every line that carries IgnoreMarker and returns how
// many there were. Blanking keeps byte offsets, and so line numbers, intact.
func SkipMarkedLines(files []File) int {
	n := 0
	for i := range files {
		if !strings.Contains(files[i].Body, IgnoreMarker) {
			continue
		}
		lines := strings.SplitAfter(files[i].Body, "\n")
		for j, l := range lines {
			if strings.Contains(l, IgnoreMarker) {
				lines[j] = blank(l)
				n++
			}
		}
		files[i].Body = strings.Join(lines, "")
	}
	return n
}

// blank replaces everything except newlines with spaces, byte for byte.
func blank(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] != '\n' {
			b[i] = ' '
		}
	}
	return string(b)
}

// blankRulesComments blanks // and /* */ comments in Firebase security rules,
// leaving quoted strings (which may contain either sequence) alone.
func blankRulesComments(s string) string {
	b := []byte(s)
	for i := 0; i < len(b); {
		end := i + 1
		switch {
		case b[i] == '\'' || b[i] == '"':
			for end < len(b) && b[end] != b[i] && b[end] != '\n' {
				if b[end] == '\\' {
					end++
				}
				end++
			}
			i = end + 1
			continue
		case strings.HasPrefix(s[i:], "//"):
			if n := strings.IndexByte(s[i:], '\n'); n >= 0 {
				end = i + n
			} else {
				end = len(b)
			}
		case strings.HasPrefix(s[i:], "/*"):
			if n := strings.Index(s[i+2:], "*/"); n >= 0 {
				end = i + 2 + n + 2
			} else {
				end = len(b)
			}
		default:
			i = end
			continue
		}
		copy(b[i:end], blank(s[i:end]))
		i = end
	}
	return string(b)
}

// hit is one regex match with its submatches and byte offset.
type hit struct {
	groups []string
	offset int
}

func findAll(re *regexp.Regexp, s string) []hit {
	var out []hit
	for _, loc := range re.FindAllStringSubmatchIndex(s, -1) {
		h := hit{offset: loc[0]}
		for i := 0; i < len(loc); i += 2 {
			g := ""
			if loc[i] >= 0 {
				g = s[loc[i]:loc[i+1]]
			}
			h.groups = append(h.groups, g)
		}
		out = append(out, h)
	}
	return out
}
