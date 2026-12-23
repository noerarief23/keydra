package repo

import (
	"fmt"
	"path"
	"regexp"
	"sort"
	"strings"

	"github.com/noerarief23/keydra/internal/model"
)

// Check runs all repository-level checks. These are heuristics over source
// text; they complement (not replace) scanning the deployed app.
func Check(files []File) []model.Finding {
	var out []model.Finding
	out = append(out, envFiles(files)...)
	out = append(out, publicEnvVars(files)...)
	if usesSupabase(files) {
		out = append(out, supabaseSQL(files)...)
		out = append(out, supabaseFunctions(files)...)
	}
	out = append(out, firebaseRules(files)...)
	out = append(out, convexFunctions(files)...)
	return out
}

// ---- .env files ----

func envFiles(files []File) []model.Finding {
	var out []model.Finding
	for _, f := range files {
		if !f.IsEnv || f.Ignored {
			continue
		}
		out = append(out, model.Finding{
			ID:       "env-file-not-ignored",
			Title:    fmt.Sprintf("%s is not covered by .gitignore", path.Base(f.Rel)),
			Severity: model.High,
			Category: "Repository",
			Detail:   "Environment files normally hold server secrets. If this file is committed, every secret in it is in your git history.",
			Location: f.Rel,
			Fix:      "Add \".env*\" and \"!.env.example\" to .gitignore. If it was already committed: `git rm --cached " + f.Rel + "`, then rotate every key inside and purge history.",
		})
	}
	return out
}

// ---- secrets behind browser-exposed env prefixes ----

var publicEnvRe = regexp.MustCompile(`\b(?:NEXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|NUXT_PUBLIC)_[A-Z0-9_]*?(?:SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|OPENAI|ANTHROPIC|STRIPE_SK|DEEPSEEK|GEMINI|SENDGRID|RESEND)[A-Z0-9_]*`)

// placeholderValueRe matches values that document a variable instead of
// carrying a real key ("your_key_here", "<token>", "changeme", ...).
var placeholderValueRe = regexp.MustCompile(`(?i)^(?:your[-_ ]|<[^>]*>|changeme|change[-_ ]?me|placeholder|example|sample|dummy|fake|todo|replace[-_ ]?me|xxx+|\.{3}|redacted|\$\{?[a-z_])`)

// place is where a named thing was first seen.
type place struct {
	file string
	line int
}

func publicEnvVars(files []File) []model.Finding {
	first := map[string]place{}
	for _, f := range files {
		base := path.Base(f.Rel)
		if isEnvTemplateName(base) || isDocName(base) {
			continue
		}
		for _, m := range findAll(publicEnvRe, f.Body) {
			name, line := m.groups[0], model.LineAt(f.Body, m.offset)
			// A real .env file only counts when it assigns a real value. This
			// keeps empty or placeholder entries and comments from firing.
			if f.IsEnv {
				if line = envRealValueLine(f.Body, name); line == 0 {
					continue
				}
			}
			if _, ok := first[name]; !ok {
				first[name] = place{f.Rel, line}
			}
		}
	}
	names := make([]string, 0, len(first))
	for n := range first {
		names = append(names, n)
	}
	sort.Strings(names)

	var out []model.Finding
	for _, n := range names {
		out = append(out, model.Finding{
			ID:       "secret-in-public-env",
			Title:    fmt.Sprintf("%s will be bundled into the browser", n),
			Severity: model.High,
			Category: "Repository",
			Detail:   "Variables with this prefix are inlined into client-side JavaScript at build time, so anything secret stored in them is public.",
			Evidence: n,
			Location: first[n].file,
			Line:     first[n].line,
			Fix:      "Rename it without the public prefix, read it only in server code (API route, server action, edge function), and rotate the key if it was ever deployed.",
		})
	}
	return out
}

func isDocName(base string) bool {
	switch strings.ToLower(path.Ext(base)) {
	case ".md", ".markdown", ".mdx", ".rst", ".txt":
		return true
	}
	return false
}

// envRealValueLine returns the line on which the env file assigns name a
// non-empty, non-placeholder value, or 0 if it does not. A mention in a comment
// does not count.
func envRealValueLine(body, name string) int {
	for i, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		line = strings.TrimPrefix(line, "export ")
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != name {
			continue
		}
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		if value == "" || placeholderValueRe.MatchString(value) {
			return 0
		}
		return i + 1
	}
	return 0
}

// ---- Supabase SQL migrations ----

var (
	sqlLineComment  = regexp.MustCompile(`--[^\n]*`)
	sqlBlockComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	createTableRe   = regexp.MustCompile(`(?i)\bcreate\s+table\s+(?:if\s+not\s+exists\s+)?(?:"?([a-z0-9_]+)"?\.)?"?([a-z0-9_]+)"?`)
	enableRLSRe     = regexp.MustCompile(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:"?([a-z0-9_]+)"?\.)?"?([a-z0-9_]+)"?\s+enable\s+row\s+level\s+security`)
	disableRLSRe    = regexp.MustCompile(`(?i)\balter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?(?:"?([a-z0-9_]+)"?\.)?"?([a-z0-9_]+)"?\s+disable\s+row\s+level\s+security`)
	policyRe        = regexp.MustCompile(`(?is)^\s*create\s+policy\s+("[^"]*"|\S+)\s+on\s+(?:"?([a-z0-9_]+)"?\.)?"?([a-z0-9_]+)"?(.*)$`)
	alwaysTrueRe    = regexp.MustCompile(`(?is)\b(?:using|with\s+check)\s*\(\s*true\s*\)`)
	writeClauseRe   = regexp.MustCompile(`(?is)\bfor\s+(?:insert|update|delete|all)\b`)
	forClauseRe     = regexp.MustCompile(`(?is)\bfor\s+(?:select|insert|update|delete|all)\b`)
	withCheckTrueRe = regexp.MustCompile(`(?is)\bwith\s+check\s*\(\s*true\s*\)`)
	rolesRe         = regexp.MustCompile(`(?is)\bto\s+([a-z_"]+(?:\s*,\s*[a-z_"]+)*)`)
	anonOrPublicRe  = regexp.MustCompile(`(?i)\b(?:anon|public)\b`)
)

func usesSupabase(files []File) bool {
	for _, f := range files {
		if strings.Contains(f.Rel, "supabase/") ||
			strings.Contains(f.Body, "@supabase/") ||
			strings.Contains(f.Body, "supabase.co") ||
			strings.Contains(f.Body, "auth.uid()") {
			return true
		}
	}
	return false
}

func publicTable(schema string) bool { return schema == "" || strings.EqualFold(schema, "public") }

func supabaseSQL(files []File) []model.Finding {
	created := map[string]place{}
	enabled := map[string]bool{}
	var out []model.Finding

	for _, f := range files {
		if !strings.HasSuffix(strings.ToLower(f.Rel), ".sql") {
			continue
		}
		// Comments become spaces so offsets still map to the original lines.
		sql := sqlLineComment.ReplaceAllStringFunc(f.Body, blank)
		sql = sqlBlockComment.ReplaceAllStringFunc(sql, blank)

		for _, m := range findAll(createTableRe, sql) {
			if table := strings.ToLower(m.groups[2]); publicTable(m.groups[1]) {
				if _, ok := created[table]; !ok {
					created[table] = place{f.Rel, model.LineAt(sql, m.offset)}
				}
			}
		}
		for _, m := range enableRLSRe.FindAllStringSubmatch(sql, -1) {
			if publicTable(m[1]) {
				enabled[strings.ToLower(m[2])] = true
			}
		}
		for _, m := range findAll(disableRLSRe, sql) {
			if publicTable(m.groups[1]) {
				out = append(out, model.Finding{
					ID:       "supabase-rls-disabled",
					Title:    fmt.Sprintf("Row Level Security is explicitly disabled on %q", m.groups[2]),
					Severity: model.High,
					Category: "Supabase",
					Detail:   "With RLS off, the public anon key can read and write this table through the API.",
					Location: f.Rel,
					Line:     model.LineAt(sql, m.offset),
					Fix:      fmt.Sprintf("alter table public.%s enable row level security;", m.groups[2]),
				})
			}
		}

		next := 0
		for _, stmt := range strings.Split(sql, ";") {
			start := next
			next += len(stmt) + 1
			m := policyRe.FindStringSubmatch(stmt)
			if m == nil || !publicTable(m[2]) {
				continue
			}
			start += len(stmt) - len(strings.TrimLeft(stmt, " \t\r\n"))
			rest := m[4]
			if !alwaysTrueRe.MatchString(rest) {
				continue
			}
			if r := rolesRe.FindStringSubmatch(rest); r != nil && !anonOrPublicRe.MatchString(r[1]) {
				continue // limited to authenticated / service_role
			}
			write := writeClauseRe.MatchString(rest) || withCheckTrueRe.MatchString(rest) || !forClauseRe.MatchString(rest)
			sev, what := model.Medium, "read"
			if write {
				sev, what = model.High, "read and write"
			}
			out = append(out, model.Finding{
				ID:       "supabase-policy-open",
				Title:    fmt.Sprintf("Policy on %q lets anyone %s", m[3], what),
				Severity: sev,
				Category: "Supabase",
				Detail:   "The policy condition is always true and is not limited to logged-in users. Fine for genuinely public data, dangerous otherwise.",
				Evidence: "policy " + m[1],
				Location: f.Rel,
				Line:     model.LineAt(sql, start),
				Fix:      "Restrict the role (`to authenticated`) and scope rows, e.g. `using (auth.uid() = user_id)`.",
			})
		}
	}

	tables := make([]string, 0, len(created))
	for t := range created {
		tables = append(tables, t)
	}
	sort.Strings(tables)
	for _, t := range tables {
		if enabled[t] {
			continue
		}
		out = append(out, model.Finding{
			ID:       "supabase-rls-missing",
			Title:    fmt.Sprintf("Table %q has no Row Level Security in your migrations", t),
			Severity: model.SeverityForName(t),
			Category: "Supabase",
			Detail:   "Supabase exposes public tables through its API. Without RLS the anon key can read and write every table it has been granted. Tables created under the 2026 defaults need an explicit GRANT first; older ones were granted automatically. (Heuristic: only SQL files in this repo were checked.)",
			Location: created[t].file,
			Line:     created[t].line,
			Fix:      fmt.Sprintf("alter table public.%s enable row level security;\n-- then add explicit policies, e.g.\ncreate policy \"own rows\" on public.%s for all to authenticated using (auth.uid() = user_id);", t, t),
		})
	}
	return out
}

// ---- Firebase security rules ----

var (
	fsAllowTrueRe = regexp.MustCompile(`(?i)allow\s+([a-z, ]+?)\s*:\s*if\s+true\b`)
	fsAllowAnyRe  = regexp.MustCompile(`\ballow\s+((?:read|write|get|list|create|update|delete)(?:\s*,\s*(?:read|write|get|list|create|update|delete))*)\s*;`)
	fsTestModeRe  = regexp.MustCompile(`(?i)request\.time\s*<\s*timestamp\.date\(`)
	rtdbOpenRe    = regexp.MustCompile(`(?i)"\.(read|write)"\s*:\s*(?:true|"true")`)
	writeOpsRe    = regexp.MustCompile(`(?i)write|create|update|delete`)
)

func firebaseRules(files []File) []model.Finding {
	var out []model.Finding
	for _, f := range files {
		base := strings.ToLower(path.Base(f.Rel))
		switch {
		case strings.HasSuffix(base, ".rules"):
			rules := blankRulesComments(f.Body)
			// "allow read;" with no condition means the same as "if true".
			open := append(findAll(fsAllowTrueRe, rules), findAll(fsAllowAnyRe, rules)...)
			for _, m := range open {
				ops := strings.Join(strings.Fields(m.groups[1]), " ")
				sev, what := model.High, "read"
				if writeOpsRe.MatchString(ops) {
					sev, what = model.Critical, "write"
				}
				out = append(out, model.Finding{
					ID:       "firebase-rules-open",
					Title:    fmt.Sprintf("%s rule allows anyone to %s (%s)", base, what, ops),
					Severity: sev,
					Category: "Firebase",
					Detail:   "A rule with `if true`, or with no condition at all, grants access to every visitor on the internet, logged in or not.",
					Location: f.Rel,
					Line:     model.LineAt(rules, m.offset),
					Fix:      "Require login and ownership, e.g. `allow read, write: if request.auth != null && request.auth.uid == resource.data.userId;`",
				})
			}
			if loc := fsTestModeRe.FindStringIndex(rules); loc != nil {
				out = append(out, model.Finding{
					ID:       "firebase-rules-test-mode",
					Title:    fmt.Sprintf("%s still uses time-limited test-mode rules", base),
					Severity: model.High,
					Category: "Firebase",
					Detail:   "Test-mode rules are fully open until the given date, and many projects forget to replace them.",
					Location: f.Rel,
					Line:     model.LineAt(rules, loc[0]),
					Fix:      "Replace the `request.time < timestamp.date(...)` rule with authentication- and ownership-based rules.",
				})
			}
		case base == "database.rules.json":
			for _, m := range findAll(rtdbOpenRe, f.Body) {
				op := strings.ToLower(m.groups[1])
				sev := model.High
				if op == "write" {
					sev = model.Critical
				}
				out = append(out, model.Finding{
					ID:       "firebase-rules-open",
					Title:    fmt.Sprintf("Realtime Database rules set .%s to true", op),
					Severity: sev,
					Category: "Firebase",
					Detail:   "Anyone can access the data without logging in.",
					Location: f.Rel,
					Line:     model.LineAt(f.Body, m.offset),
					Fix:      "Use `\"auth != null\"` at minimum, and per-user rules such as `\"auth.uid === $uid\"`.",
				})
			}
		}
	}
	return out
}

// ---- Convex functions ----

var convexFnRe = regexp.MustCompile(`export\s+const\s+(\w+)\s*=\s*(?:query|mutation|action)\(`)

func convexFunctions(files []File) []model.Finding {
	var out []model.Finding
	for _, f := range files {
		parts := strings.Split(f.Rel, "/")
		inConvex := false
		for _, p := range parts[:len(parts)-1] {
			if p == "convex" {
				inConvex = true
			}
			if p == "_generated" {
				inConvex = false
				break
			}
		}
		ext := strings.ToLower(path.Ext(f.Rel))
		if !inConvex || (ext != ".ts" && ext != ".js" && ext != ".tsx" && ext != ".mts") {
			continue
		}
		var names []string
		line := 0
		for _, m := range findAll(convexFnRe, f.Body) {
			if line == 0 {
				line = model.LineAt(f.Body, m.offset)
			}
			names = append(names, m.groups[1])
		}
		if len(names) == 0 || strings.Contains(f.Body, "getUserIdentity") || strings.Contains(f.Body, "getAuthUserId") {
			continue
		}
		shown := names
		if len(shown) > 8 {
			shown = shown[:8]
		}
		out = append(out, model.Finding{
			ID:       "convex-public-functions-no-auth",
			Title:    fmt.Sprintf("Public Convex functions in %s never check the caller's identity", path.Base(f.Rel)),
			Severity: model.Medium,
			Category: "Convex",
			Detail:   "query/mutation/action functions are callable by anyone with your deployment URL. (Heuristic: confirm whether this data is meant to be public.)",
			Evidence: strings.Join(shown, ", "),
			Location: f.Rel,
			Line:     line,
			Fix:      "Add `const identity = await ctx.auth.getUserIdentity(); if (!identity) throw new Error(\"Not authenticated\");`, scope data by identity.subject, and use internalQuery/internalMutation for server-only logic.",
		})
	}
	return out
}
