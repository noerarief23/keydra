// Package baseline records findings a team has already reviewed, so later
// scans only report what is new.
package baseline

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"

	"github.com/noerarief23/keydra/internal/model"
)

const formatVersion = 1

type entry struct {
	Fingerprint string `json:"fingerprint"`
	ID          string `json:"id"`
	Location    string `json:"location"`
}

type file struct {
	Version  int     `json:"version"`
	Findings []entry `json:"findings"`
}

// Set counts accepted findings by fingerprint. Counting (rather than a plain
// set) means a second identical problem in the same file is still reported.
type Set map[string]int

// Write saves every finding in r. Only a hash of the evidence is stored, never
// the secret itself, so the file can be committed.
func Write(path string, r *model.Report) error {
	f := file{Version: formatVersion, Findings: []entry{}}
	for _, x := range r.Findings {
		f.Findings = append(f.Findings, entry{r.Fingerprint(x), x.ID, r.URI(x)})
	}
	// Sorted so that regenerating the file gives a readable diff.
	sort.Slice(f.Findings, func(i, j int) bool {
		a, b := f.Findings[i], f.Findings[j]
		if a.Location != b.Location {
			return a.Location < b.Location
		}
		if a.ID != b.ID {
			return a.ID < b.ID
		}
		return a.Fingerprint < b.Fingerprint
	})
	b, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o644)
}

// Load reads a file created by Write.
func Load(path string) (Set, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var f file
	if err := json.Unmarshal(b, &f); err != nil {
		return nil, fmt.Errorf("%s is not a keydra baseline: %w", path, err)
	}
	if f.Version != formatVersion {
		return nil, fmt.Errorf("%s: unsupported baseline version %d", path, f.Version)
	}
	set := Set{}
	for _, e := range f.Findings {
		set[e.Fingerprint]++
	}
	return set, nil
}

// Apply removes accepted findings from r and records how many were hidden.
func (s Set) Apply(r *model.Report) {
	left := make(Set, len(s))
	stale := 0
	for k, n := range s {
		left[k] = n
		stale += n
	}
	kept := []model.Finding{}
	for _, f := range r.Findings {
		if fp := r.Fingerprint(f); left[fp] > 0 {
			left[fp]--
			stale--
			r.Suppressed++
			continue
		}
		kept = append(kept, f)
	}
	r.Findings = kept
	if r.Suppressed > 0 {
		r.Warnings = append(r.Warnings, fmt.Sprintf("%d finding(s) hidden by the baseline", r.Suppressed))
	}
	if stale > 0 {
		r.Warnings = append(r.Warnings, fmt.Sprintf("%d baseline entries no longer match anything; refresh the file with --write-baseline", stale))
	}
}
