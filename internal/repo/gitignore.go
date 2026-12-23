package repo

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type ignorePattern struct {
	re      *regexp.Regexp // matches a path relative to the .gitignore's directory
	negate  bool
	dirOnly bool
}

// ignoreTree holds the .gitignore patterns of every visited directory, keyed
// by its slash-separated path relative to the root ("." for the root itself).
type ignoreTree map[string][]ignorePattern

// load reads dir/.gitignore, if any, and registers it under rel.
func (t ignoreTree) load(dir, rel string) {
	b, err := os.ReadFile(filepath.Join(dir, ".gitignore"))
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(b), "\n") {
		if p, ok := parseIgnore(line); ok {
			t[rel] = append(t[rel], p)
		}
	}
}

func parseIgnore(line string) (ignorePattern, bool) {
	var p ignorePattern
	line = strings.TrimSpace(line)
	if line == "" || strings.HasPrefix(line, "#") {
		return p, false
	}
	if strings.HasPrefix(line, "!") {
		p.negate = true
		line = line[1:]
	}
	if strings.HasSuffix(line, "/") {
		p.dirOnly = true
		line = strings.TrimSuffix(line, "/")
	}
	// A slash anywhere but the end ties the pattern to this directory;
	// otherwise it matches at any depth below it.
	prefix := `^(?:.*/)?`
	if strings.Contains(line, "/") {
		prefix = `^`
		line = strings.TrimPrefix(line, "/")
	}
	if line == "" {
		return p, false
	}
	re, err := regexp.Compile(prefix + globToRegexp(line) + `$`)
	p.re = re
	return p, err == nil
}

// globToRegexp translates gitignore wildcards, where * and ? stop at a slash
// and ** does not.
func globToRegexp(glob string) string {
	var sb strings.Builder
	for i := 0; i < len(glob); i++ {
		switch c := glob[i]; {
		case strings.HasPrefix(glob[i:], "**/") && (i == 0 || glob[i-1] == '/'):
			sb.WriteString(`(?:.*/)?`)
			i += 2
		case strings.HasPrefix(glob[i:], "**"):
			sb.WriteString(`.*`)
			i++
		case c == '*':
			sb.WriteString(`[^/]*`)
		case c == '?':
			sb.WriteString(`[^/]`)
		case c == '[' && strings.IndexByte(glob[i+1:], ']') > 0:
			end := i + 1 + strings.IndexByte(glob[i+1:], ']')
			class := glob[i+1 : end]
			if class[0] == '!' {
				class = "^" + class[1:]
			}
			sb.WriteString("[" + class + "]")
			i = end
		case c == '\\' && i+1 < len(glob):
			i++
			sb.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		default:
			sb.WriteString(regexp.QuoteMeta(glob[i : i+1]))
		}
	}
	return sb.String()
}

// matches reports whether git would ignore the file rel. As in git, the
// deepest .gitignore wins, then the last matching line, and nothing inside an
// ignored directory can be re-included.
func (t ignoreTree) matches(rel string) bool {
	parts := strings.Split(rel, "/")
	for n := 1; n < len(parts); n++ {
		if t.matchOne(parts[:n], true) {
			return true
		}
	}
	return t.matchOne(parts, false)
}

func (t ignoreTree) matchOne(parts []string, isDir bool) bool {
	ignored := false
	for depth := 0; depth < len(parts); depth++ {
		dir := "."
		if depth > 0 {
			dir = strings.Join(parts[:depth], "/")
		}
		sub := strings.Join(parts[depth:], "/")
		for _, p := range t[dir] {
			if (isDir || !p.dirOnly) && p.re.MatchString(sub) {
				ignored = !p.negate
			}
		}
	}
	return ignored
}
