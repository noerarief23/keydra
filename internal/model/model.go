// Package model defines the shared data types passed between packages.
package model

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

// Severity ranks how bad a finding is.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// MarshalText makes severities render as words in JSON output.
func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

// UnmarshalText makes JSON output round-trip back into a Severity.
func (s *Severity) UnmarshalText(text []byte) error {
	v, ok := ParseSeverity(strings.ToLower(string(text)))
	if !ok {
		return fmt.Errorf("unknown severity %q", text)
	}
	*s = v
	return nil
}

// ParseSeverity converts a name such as "high" into a Severity.
func ParseSeverity(name string) (Severity, bool) {
	for i, n := range severityNames {
		if n == name {
			return Severity(i), true
		}
	}
	return Info, false
}

// Finding is a single issue discovered during a scan.
type Finding struct {
	ID       string   `json:"id"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	Detail   string   `json:"detail"`
	Evidence string   `json:"evidence,omitempty"` // matched value; may be a live credential
	Secret   bool     `json:"-"`                  // Evidence is a credential and must be redacted in shared output
	Location string   `json:"location,omitempty"`
	Line     int      `json:"line,omitempty"` // 1-based line in Location; repo mode only
	Fix      string   `json:"fix,omitempty"`
	// Verified is set by opt-in live key validation: "active" (the provider
	// confirmed the credential works), "rejected" (revoked or fake) or
	// "unverified" (provider unreachable or unexpected answer).
	Verified string `json:"verified,omitempty"`
}

// Report is the full result of scanning one target.
type Report struct {
	Mode         string        `json:"mode"` // "web" or "repo"
	Target       string        `json:"target"`
	ScannedAt    time.Time     `json:"scanned_at"`
	Duration     time.Duration `json:"duration_ns"`
	PagesScanned int           `json:"pages_scanned,omitempty"`
	FilesScanned int           `json:"files_scanned"`
	Probed       bool          `json:"probed"`
	Suppressed   int           `json:"suppressed,omitempty"` // findings hidden by --baseline
	Warnings     []string      `json:"warnings,omitempty"`
	Findings     []Finding     `json:"findings"`
}

// URI returns where f was found, falling back to the scan target for findings
// that have no location of their own.
func (r *Report) URI(f Finding) string {
	switch {
	case f.Location != "":
		return f.Location
	case r.Mode == "repo":
		return "."
	default:
		return r.Target
	}
}

// Fingerprint identifies a finding across scans. It leaves the line number out
// on purpose, so unrelated edits above a finding do not make it look new. The
// evidence only goes in as part of the hash.
func (r *Report) Fingerprint(f Finding) string {
	sum := sha256.Sum256([]byte(f.ID + "|" + r.URI(f) + "|" + f.Title + "|" + f.Evidence))
	return hex.EncodeToString(sum[:16])
}

// LineAt converts a byte offset in body to a 1-based line number.
func LineAt(body string, offset int) int {
	return 1 + strings.Count(body[:offset], "\n")
}
