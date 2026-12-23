package repo

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/noerarief23/keydra/internal/model"
)

var (
	createFuncRe  = regexp.MustCompile(`(?i)\bcreate\s+(?:or\s+replace\s+)?function\s+(?:"?([a-z0-9_]+)"?\.)?"?([a-z0-9_]+)"?\s*\(`)
	dollarTagRe   = regexp.MustCompile(`\$[A-Za-z0-9_]*\$`)
	secDefinerRe  = regexp.MustCompile(`(?i)\bsecurity\s+definer\b`)
	triggerFuncRe = regexp.MustCompile(`(?i)\breturns\s+(?:event_)?trigger\b`)
	callerCheckRe = regexp.MustCompile(`(?i)\bauth\.(?:uid|jwt|role|email)\s*\(|request\.jwt`)
	revokeOneRe   = regexp.MustCompile(`(?is)\brevoke\s+(?:all|execute)(?:\s+privileges)?\s+on\s+(?:function|routine)\s+(?:"?([a-z0-9_]+)"?\.)?"?([a-z0-9_]+)"?[^;]*?\bfrom\b[^;]*\b(?:public|anon)\b`)
	revokeAllRe   = regexp.MustCompile(`(?is)\brevoke\s+(?:all|execute)(?:\s+privileges)?\s+on\s+(?:all\s+)?(?:functions|routines)\b[^;]*?\bfrom\b[^;]*\b(?:public|anon)\b`)
)

// supabaseFunctions reports SECURITY DEFINER functions in the public schema
// that anyone can call. Such a function runs with its owner's rights, so it
// skips Row Level Security, and Postgres lets everyone execute new functions
// unless that is revoked. Trigger functions cannot be called through the API,
// and functions that look at the caller's identity are assumed to use it.
func supabaseFunctions(files []File) []model.Finding {
	found := map[string]place{}
	for _, f := range files {
		if !strings.HasSuffix(strings.ToLower(f.Rel), ".sql") {
			continue
		}
		sql := sqlLineComment.ReplaceAllStringFunc(f.Body, blank)
		sql = sqlBlockComment.ReplaceAllStringFunc(sql, blank)

		for _, m := range findAll(createFuncRe, sql) {
			if !publicTable(m.groups[1]) {
				continue
			}
			name := strings.ToLower(m.groups[2])
			header, body := functionParts(sql[m.offset:])
			if secDefinerRe.MatchString(header) && !triggerFuncRe.MatchString(header) && !callerCheckRe.MatchString(body) {
				found[name] = place{f.Rel, model.LineAt(sql, m.offset)}
			} else {
				delete(found, name) // a later migration replaced it with a safe version
			}
		}
		if revokeAllRe.MatchString(sql) {
			// Covers existing functions, or future ones via default privileges;
			// either way the project manages these grants deliberately.
			return nil
		}
		for _, m := range findAll(revokeOneRe, sql) {
			if publicTable(m.groups[1]) {
				delete(found, strings.ToLower(m.groups[2]))
			}
		}
	}

	names := make([]string, 0, len(found))
	for n := range found {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []model.Finding
	for _, n := range names {
		out = append(out, model.Finding{
			ID:       "supabase-function-exposed",
			Title:    fmt.Sprintf("Function %q bypasses RLS and anyone may be able to call it", n),
			Severity: model.Medium,
			Category: "Supabase",
			Detail:   "A SECURITY DEFINER function runs with its owner's rights and ignores Row Level Security. Your migrations never revoke public access to it, and it does not check who is calling. (Heuristic: only SQL files in this repo were checked.)",
			Location: found[n].file,
			Line:     found[n].line,
			Fix: fmt.Sprintf("revoke execute on function public.%s from public, anon;\n"+
				"-- then grant it only to the roles that need it, e.g.\n"+
				"grant execute on function public.%s to authenticated;\n"+
				"-- or use \"security invoker\", or move it to a schema the API does not expose", n, n),
		})
	}
	return out
}

// functionParts splits a CREATE FUNCTION statement at the start of s into its
// options and its body. Options may come before or after a $$-quoted body.
func functionParts(s string) (header, body string) {
	open := dollarTagRe.FindStringIndex(s)
	semi := strings.IndexByte(s, ';')
	if open == nil || (semi >= 0 && semi < open[0]) {
		if semi >= 0 {
			s = s[:semi]
		}
		return s, s // single-quoted or SQL-standard body
	}
	tag := s[open[0]:open[1]]
	n := strings.Index(s[open[1]:], tag)
	if n < 0 {
		return s[:open[0]], s[open[1]:]
	}
	body = s[open[1] : open[1]+n]
	rest := s[open[1]+n+len(tag):]
	if i := strings.IndexByte(rest, ';'); i >= 0 {
		rest = rest[:i]
	}
	return s[:open[0]] + " " + rest, body
}
