package repo

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noerarief23/keydra/internal/model"
)

func TestIgnoreMatching(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, ".gitignore"), []byte(".env*\n!.env.example\nnode_modules/\n/dist\n# comment\n"), 0o644)
	ig := ignoreTree{}
	ig.load(dir, ".")

	cases := map[string]bool{
		".env":                 true,
		".env.local":           true,
		"apps/web/.env":        true,
		".env.example":         false,
		"node_modules/x/y.js":  true,
		"src/node_modules":     false, // dir-only pattern must not match a file
		"dist/app.js":          true,
		"packages/dist/app.js": false, // anchored to the root
		"src/main.ts":          false,
	}
	for rel, want := range cases {
		if got := ig.matches(rel); got != want {
			t.Errorf("matches(%q) = %v, want %v", rel, got, want)
		}
	}
}

func write(t *testing.T, root, rel, body string) {
	t.Helper()
	p := filepath.Join(root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func idSet(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.ID+"|"+f.Title] = f
	}
	return m
}

func has(fs []model.Finding, id string) bool {
	for _, f := range fs {
		if f.ID == id {
			return true
		}
	}
	return false
}

func TestChecks(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".env.production", "SOMETHING=1\n") // no .gitignore: not ignored
	write(t, root, "src/config.ts", "const k = process.env.NEXT_PUBLIC_OPENAI_API_KEY;\n")
	write(t, root, "supabase/migrations/001.sql", `
-- create table public.commented_out (id int);
create table public.profiles (id uuid primary key);
create table if not exists public.posts (id int);
alter table public.posts enable row level security;
create policy "everyone reads" on public.posts for select using (true);
create policy "authed all" on public.posts for all to authenticated using (true);
create policy "anyone writes" on public.posts for insert to anon with check (true);
create table auth_helper.sessions (id int);
`)
	write(t, root, "firestore.rules", "service cloud.firestore { match /{d=**} { allow read, write: if true; } }")
	write(t, root, "database.rules.json", `{"rules":{".read":true,".write":false}}`)
	write(t, root, "convex/tasks.ts", "export const list = query({ handler: async (ctx) => [] });\nexport const secure = internalQuery({});")
	write(t, root, "convex/safe.ts", "export const me = query({ handler: async (ctx) => ctx.auth.getUserIdentity() });")
	write(t, root, "convex/_generated/api.ts", "export const x = query(")

	files, _, err := Walk(root, WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	got := Check(files)

	for _, id := range []string{
		"env-file-not-ignored", "secret-in-public-env", "supabase-rls-missing",
		"supabase-policy-open", "firebase-rules-open", "convex-public-functions-no-auth",
	} {
		if !has(got, id) {
			t.Errorf("missing finding %s", id)
		}
	}

	set := idSet(got)
	if f, ok := set[`supabase-rls-missing|Table "profiles" has no Row Level Security in your migrations`]; !ok || f.Severity != model.Critical {
		t.Errorf("profiles should be missing RLS at critical severity: %+v", f)
	}
	for _, f := range got {
		switch {
		case f.ID == "supabase-rls-missing" && (f.Title == `Table "posts" has no Row Level Security in your migrations` ||
			f.Title == `Table "commented_out" has no Row Level Security in your migrations` ||
			f.Title == `Table "sessions" has no Row Level Security in your migrations`):
			t.Errorf("false positive: %s", f.Title)
		case f.ID == "convex-public-functions-no-auth" && f.Location != "convex/tasks.ts":
			t.Errorf("unexpected convex finding at %s", f.Location)
		}
	}
	// open read policy = medium, open insert policy = high; authenticated-only policy is ignored.
	var policies []model.Severity
	for _, f := range got {
		if f.ID == "supabase-policy-open" {
			policies = append(policies, f.Severity)
		}
	}
	if len(policies) != 2 {
		t.Errorf("expected 2 open policies, got %v", policies)
	}
}

func TestCleanRepo(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", ".env*\n")
	write(t, root, ".env", "STRIPE=1\n")
	write(t, root, "src/app.ts", "console.log('hello')\n")
	files, _, _ := Walk(root, WalkOptions{})
	if got := Check(files); len(got) != 0 {
		t.Fatalf("expected no findings, got %+v", got)
	}
}

func TestPublicEnvIgnoresTemplatesDocsAndPlaceholders(t *testing.T) {
	files := []File{
		{Rel: ".env.example", Body: "VITE_STRIPE_SECRET_KEY=your_stripe_key_here\n"},
		{Rel: ".env.sample", Body: "NEXT_PUBLIC_OPENAI_KEY=<your-token>\n"},
		{Rel: "README.md", Body: "Never use VITE_STRIPE_SECRET_KEY in the browser.\n"},
		{Rel: ".env", IsEnv: true, Body: "VITE_STRIPE_SECRET_KEY=\n"},
		{Rel: ".env.local", IsEnv: true, Body: "VITE_STRIPE_SECRET_KEY=changeme\n"},
	}
	if got := publicEnvVars(files); len(got) != 0 {
		t.Fatalf("placeholder/template findings = %+v", got)
	}
}

func TestPublicEnvFlagsRealUse(t *testing.T) {
	stripe := "sk_" + "live_" + strings.Repeat("a", 24)
	key := "VITE_STRIPE_SECRET_KEY"
	files := []File{
		{Rel: ".env", IsEnv: true, Body: key + "=" + stripe + "\n"},
		{Rel: "src/app.js", Body: "const k = import.meta.env." + key + ";\n"},
	}
	got := publicEnvVars(files)
	if len(got) != 1 || got[0].Evidence != key || got[0].Location != ".env" {
		t.Fatalf("findings = %+v", got)
	}
}

func TestNestedGitignore(t *testing.T) {
	root := t.TempDir()
	write(t, root, ".gitignore", "*.local\nlogs/**\ndocs/**/secret.txt\n/build/\nfile[0-9].txt\n")
	write(t, root, "apps/web/.gitignore", ".env\n!keep.local\n/only-here.txt\n")
	write(t, root, "build/.gitignore", "!out.js\n")
	want := map[string]bool{
		"apps/web/.env":              true, // only the nested file covers it
		"apps/web/src/.env":          true,
		"apps/api/.env":              false,
		"x.local":                    true,
		"apps/web/keep.local":        false, // re-included by the deeper file
		"apps/web/only-here.txt":     true,
		"apps/web/src/only-here.txt": false,
		"logs/a/b.txt":               true,
		"docs/secret.txt":            true,
		"docs/a/b/secret.txt":        true,
		"build/out.js":               true, // parent directory is excluded
		"file1.txt":                  true,
		"filex.txt":                  false,
	}
	for rel := range want {
		write(t, root, rel, "x\n")
	}
	files, _, err := Walk(root, WalkOptions{})
	if err != nil {
		t.Fatal(err)
	}
	seen := 0
	for _, f := range files {
		if w, ok := want[f.Rel]; ok {
			seen++
			if f.Ignored != w {
				t.Errorf("%s: ignored = %v, want %v", f.Rel, f.Ignored, w)
			}
		}
	}
	if seen != len(want) {
		t.Errorf("saw %d of %d files", seen, len(want))
	}
}

func TestFindingsCarryLineNumbers(t *testing.T) {
	files := []File{
		{Rel: ".env", IsEnv: true, Body: "# VITE_ADMIN_PASSWORD goes here\nA=1\nVITE_ADMIN_PASSWORD=s3cr3t-value\n"},
		{Rel: "supabase/migrations/1.sql", Body: "/* two\nlines */ -- note\ncreate table public.orders (id int);\n\n" +
			"alter table public.old disable row level security;\n\n\n  create policy \"p1\" on public.old\n  for select using (true);\n"},
		{Rel: "firestore.rules", Body: "// allow write: if true;\n/* allow read;\n*/\nmatch /a/{b} {\n  allow read, write;\n  allow get: if true;\n}\n"},
		{Rel: "database.rules.json", Body: "{\n \"rules\": {\n  \".read\": true\n}}"},
		{Rel: "convex/a.ts", Body: "import x\n\nexport const list = query({})\n"},
	}
	want := map[string]int{
		"env-file-not-ignored .env":                       0,
		"secret-in-public-env .env":                       3,
		"supabase-rls-missing supabase/migrations/1.sql":  3,
		"supabase-rls-disabled supabase/migrations/1.sql": 5,
		"supabase-policy-open supabase/migrations/1.sql":  8,
		"firebase-rules-open firestore.rules read, write": 5,
		"firebase-rules-open firestore.rules get":         6,
		"firebase-rules-open database.rules.json":         3,
		"convex-public-functions-no-auth convex/a.ts":     3,
	}
	got := Check(files)
	if len(got) != len(want) {
		t.Errorf("got %d findings, want %d: %+v", len(got), len(want), got)
	}
	for _, f := range got {
		key := f.ID + " " + f.Location
		if f.Location == "firestore.rules" {
			key += " " + f.Title[strings.Index(f.Title, "(")+1:len(f.Title)-1]
		}
		if line, ok := want[key]; !ok || f.Line != line {
			t.Errorf("%s: line %d, want %d (known: %v)", key, f.Line, line, ok)
		}
	}
}

func TestRulesCommentsRespectStrings(t *testing.T) {
	in := `allow write: if x.matches('image/*') && y == "http://a"; // allow read;` + "\n" + `allow get; /* c */`
	got := blankRulesComments(in)
	if len(got) != len(in) || !strings.Contains(got, `'image/*') && y == "http://a";`) || !strings.Contains(got, "allow get;") {
		t.Errorf("code was altered: %q", got)
	}
	if strings.Contains(got, "allow read") || strings.Contains(got, "/* c") {
		t.Errorf("comment survived: %q", got)
	}
}
