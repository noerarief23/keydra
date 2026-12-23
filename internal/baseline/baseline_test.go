package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/noerarief23/keydra/internal/model"
)

func report(fs ...model.Finding) *model.Report {
	return &model.Report{Mode: "repo", Target: "/tmp/app", Findings: fs}
}

func TestRoundTripHidesOnlyAcceptedFindings(t *testing.T) {
	secret := "hunter2-" + strings.Repeat("q", 20)
	old := model.Finding{ID: "a", Title: "A", Evidence: secret, Location: "x.js", Line: 3}
	gone := model.Finding{ID: "b", Title: "B", Location: "y.js"}
	path := filepath.Join(t.TempDir(), "base.json")
	if err := Write(path, report(old, gone)); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), secret) {
		t.Fatalf("baseline contains the secret:\n%s", raw)
	}
	set, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}

	moved := old
	moved.Line = 99 // unrelated edits above must not resurface it
	fresh := model.Finding{ID: "a", Title: "A", Evidence: "other", Location: "x.js", Line: 4}
	rep := report(moved, moved, fresh)
	set.Apply(rep)

	// The second copy of an accepted finding is new and must stay visible.
	if rep.Suppressed != 1 || len(rep.Findings) != 2 {
		t.Fatalf("suppressed=%d findings=%+v", rep.Suppressed, rep.Findings)
	}
	if len(rep.Warnings) != 2 || !strings.Contains(rep.Warnings[1], "1 baseline entries no longer match") {
		t.Errorf("warnings = %v", rep.Warnings)
	}
}

func TestLoadRejectsOtherFiles(t *testing.T) {
	for _, body := range []string{"not json", `{"name":"package"}`, `{"version":2,"findings":[]}`} {
		path := filepath.Join(t.TempDir(), "f.json")
		os.WriteFile(path, []byte(body), 0o600)
		if _, err := Load(path); err == nil {
			t.Errorf("%q was accepted", body)
		}
	}
}
