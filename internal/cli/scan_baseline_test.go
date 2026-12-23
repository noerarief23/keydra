package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noerarief23/keydra/internal/model"
)

func scanRepo(t *testing.T, args ...string) (int, model.Report, string) {
	t.Helper()
	var out, errOut bytes.Buffer
	code := runScan(context.Background(), append(args, "--json"), &out, &errOut)
	var rep model.Report
	if out.Len() > 0 {
		if err := json.Unmarshal(out.Bytes(), &rep); err != nil {
			t.Fatalf("%v\n%s", err, out.String())
		}
	}
	return code, rep, errOut.String()
}

func TestBaselineWorkflow(t *testing.T) {
	key := func(c string) string { return "sk_" + "live_" + strings.Repeat(c, 24) }
	dir := t.TempDir()
	src := filepath.Join(dir, "pay.js")
	put := func(body string) {
		if err := os.WriteFile(src, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	base := filepath.Join(dir, "keydra-baseline.json")

	put("const a = '" + key("a") + "';\n")
	if code, _, _ := scanRepo(t, "--repo", dir); code != ExitFindings {
		t.Fatalf("before baseline: exit %d", code)
	}
	if code, _, msg := scanRepo(t, "--repo", dir, "--write-baseline", base); code != ExitOK || !strings.Contains(msg, "recorded 1 finding") {
		t.Fatalf("write: exit %d, stderr %q", code, msg)
	}

	// Shifted down and joined by an ignored line: still nothing new. --redact
	// must not change what the baseline matches.
	put("\n\n// moved\nconst a = '" + key("a") + "';\nconst t = '" + key("t") + "'; // keydra:ignore test fixture\n")
	code, rep, _ := scanRepo(t, "--repo", dir, "--baseline", base, "--redact")
	if code != ExitOK || len(rep.Findings) != 0 || rep.Suppressed != 1 {
		t.Fatalf("with baseline: exit %d, %+v", code, rep)
	}
	if !strings.Contains(strings.Join(rep.Warnings, "|"), "1 line(s) marked keydra:ignore") {
		t.Errorf("skipped line not reported: %v", rep.Warnings)
	}

	put("const a = '" + key("a") + "';\n\nconst b = '" + key("b") + "';\n")
	code, rep, _ = scanRepo(t, "--repo", dir, "--baseline", base)
	if code != ExitFindings || len(rep.Findings) != 1 || rep.Findings[0].Line != 3 {
		t.Fatalf("new secret: exit %d, %+v", code, rep.Findings)
	}
}

func TestBaselineFlagErrors(t *testing.T) {
	dir := t.TempDir()
	for _, args := range [][]string{
		{"https://example.com", "--baseline", "x"},
		{"--repo", dir, "--baseline", "x", "--write-baseline", "y"},
		{"--repo", dir, "--baseline", filepath.Join(dir, "missing.json")},
	} {
		if code, _, msg := scanRepo(t, args...); code != ExitError || msg == "" {
			t.Errorf("%v: exit %d, stderr %q", args, code, msg)
		}
	}
}
